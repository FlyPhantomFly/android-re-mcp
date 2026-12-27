"""
handlers/device_extra.py — the opt-in `device-extra` tool group.

Convenience device tools that an existing tool or a one-line `adb_shell`
recipe can also express; they stay out of tools/list unless the group is
enabled (ANDROID_RE_MCP_TOOL_GROUPS=device-extra).

Tools: ui_scroll, ui_long_press, ui_double_tap, ui_drag, adb_open_uri,
       adb_apps, ui_open_panel, ui_dismiss_keyboard, adb_power,
       ui_screenshot_annotated, ui_node_screenshot (these two need Pillow),
       ui_node_action, ui_node_info (these two need the resident UI service)
"""

from __future__ import annotations

import io
import json
import random
import re
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import Optional

from android_re_mcp.config import ui_resident_service
from android_re_mcp.handlers import device as dev
from android_re_mcp.handlers import uitree
from android_re_mcp.paths import scratch_dir

_SCROLL_FRACTION = {"small": 0.25, "medium": 0.50, "large": 0.75}
_MIN_SCROLL_PX = 25
_SCROLL_DURATION_MS = 350
# Two `input tap` processes started 100 ms apart in one shell, so the gap does
# not depend on how long each `input` call takes to start (older builds boot a
# JVM per call; Android 16 measured 99 ms between the two downs).
_DOUBLE_TAP_GAP_S = "0.1"
_IME_POLLS = 5
_IME_POLL_S = 0.2
_URI_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_STATUSBAR = {"notifications": "expand-notifications", "quick_settings": "expand-settings",
              "collapse": "collapse"}
_VERSION_NAME = re.compile(r"versionName=(\S+)")
_VERSION_CODE = re.compile(r"versionCode=(\d+)")
_BOUNDS = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")
_MARK_CAP = 80
_MARK_LABEL = 40
# Elements covering more of the screen than this are containers, not targets.
_MARK_MAX_AREA = 0.6
_CROP_MAX = 700
_RED = (230, 30, 30)
_NODE_ACTION_TIMEOUT_S = 20.0
_CROP_QUALITY = 80
_NODE_HTTP_STATUS = {404: "ui_element_not_found", 409: "ui_element_ambiguous", 400: "invalid_argument"}


def _pillow():
    """(Image, ImageDraw, ImageFont), or None when Pillow is not installed."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None
    return Image, ImageDraw, ImageFont


def _missing_pillow(tool: str) -> dict:
    return {"status": "missing_tool", "tool": tool, "reason": "missing_tool",
            "error": "Pillow is not installed: pip install Pillow (the android-re-mcp[ui] extra) "
                     "(reason=missing_tool)"}


def _font(image_font, size: int):
    try:
        return image_font.load_default(size=size)
    except TypeError:  # Pillow < 10.1 has one fixed-size bitmap font
        return image_font.load_default()


def _dashed_rect(draw, box, width: int, dash: int) -> None:
    l, t, r, b = box
    for x0, y0, x1, y1 in ((l, t, r, t), (r, t, r, b), (l, b, r, b), (l, t, l, b)):
        length = max(abs(x1 - x0), abs(y1 - y0))
        for start in range(0, length, dash * 2):
            end = min(start + dash, length)
            if x0 == x1:
                draw.line((x0, y0 + start, x1, y0 + end), fill=_RED, width=width)
            else:
                draw.line((x0 + start, y0, x0 + end, y1), fill=_RED, width=width)


def _run(tool: str, *args: str, serial: Optional[str], timeout: int = 30):
    """`adb shell <args>`; returns (proc, error_result)."""
    try:
        return dev._adb("shell", *args, serial=serial, timeout=timeout), None
    except subprocess.TimeoutExpired:
        return None, dev._ui_error(tool, f"adb shell timed out after {timeout}s", reason="adb_timeout")
    except Exception as exc:  # noqa: BLE001
        return None, dev._ui_error(tool, str(exc), reason="adb_failed")


def _ok(tool: str, **output) -> dict:
    return {"status": "ok", "tool": tool, "output": output}


def reencode_screenshot(png_bytes: bytes, target: Path, max_size, quality):
    """Scale (down only) and/or JPEG-encode a captured PNG for scrcpy_screenshot.

    Returns (bytes, extra output fields, error result).
    """
    pil = _pillow()
    if pil is None:
        return png_bytes, None, _missing_pillow("scrcpy_screenshot")
    image = pil[0].open(io.BytesIO(png_bytes))
    image.load()
    width, height = image.size
    extra: dict = {}
    if max_size is not None and max(width, height) > int(max_size):
        ratio = int(max_size) / max(width, height)
        image = image.resize((max(1, round(width * ratio)), max(1, round(height * ratio))))
        extra["image_size"] = list(image.size)
        extra["coordinates"] = (f"scaled from {width}x{height}: device x = image x * "
                                f"{width / image.width:.4f}, device y = image y * {height / image.height:.4f}")
    buffer = io.BytesIO()
    if target.suffix.lower() in (".jpg", ".jpeg"):
        image.convert("RGB").save(buffer, format="JPEG", quality=int(quality or 90))
        extra["note"] = "Open the JPEG to review the current UI state of the device."
    else:
        image.save(buffer, format="PNG")
    return buffer.getvalue(), extra, None


class DeviceExtraHandler:
    # Queue behind the device handler, so calls never interleave on a device.
    _SERIALIZE = True

    def __init__(self, device: "dev.DeviceHandler") -> None:
        self.device = device
        self._serial_owner = device

    # ── gestures ──────────────────────────────────────────────────────────

    def ui_scroll(self, args: dict) -> dict:
        """Scroll the screen centre one step in a content direction (WP11)."""
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        direction = args["direction"]
        amount = args.get("amount") or "medium"
        variance = args.get("variance_pct")
        variance = 5 if variance is None else int(variance)
        rect = self.device._screen_rect(serial, self.device._display_rotation(serial))
        if rect is None:
            return dev._ui_error("ui_scroll", "could not read the screen size (wm size)",
                                 reason="screen_size_unknown")
        _, _, width, height = rect
        span = height if direction in ("up", "down") else width
        jitter = (lambda: 1 + random.uniform(-variance, variance) / 100) if variance else (lambda: 1.0)
        half = max(_MIN_SCROLL_PX, int(span * _SCROLL_FRACTION[amount] / 2 * jitter()))
        cx = int(width / 2 * jitter())
        cy = int(height / 2 * jitter())
        x1, y1, x2, y2 = (int(v) for v in self.device._swipe_argv_for_direction(direction, cx, cy, half))
        x1, x2 = (min(max(v, 0), width - 1) for v in (x1, x2))
        y1, y2 = (min(max(v, 0), height - 1) for v in (y1, y2))
        result = self.device._input("swipe", str(x1), str(y1), str(x2), str(y2),
                                    str(_SCROLL_DURATION_MS), serial=serial, tool="ui_scroll")
        if result.get("status") != "ok":
            return result
        return _ok("ui_scroll", direction=direction, amount=amount,
                   swipe=[x1, y1, x2, y2], duration_ms=_SCROLL_DURATION_MS,
                   serial=serial or "(auto)",
                   note="direction names where the content moves; verify with a fresh dump")

    def ui_long_press(self, args: dict) -> dict:
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        x, y = int(args["x"]), int(args["y"])
        duration = args.get("duration_ms")
        duration = 1000 if duration is None else int(duration)
        result = self.device._input("swipe", str(x), str(y), str(x), str(y), str(duration),
                                    serial=serial, tool="ui_long_press")
        if result.get("status") != "ok":
            return result
        return _ok("ui_long_press", x=x, y=y, duration_ms=duration, serial=serial or "(auto)")

    def ui_double_tap(self, args: dict) -> dict:
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        x, y = int(args["x"]), int(args["y"])
        tap = f"input tap {x} {y}"
        # `wait $p` carries the first tap's exit status; a bare `wait` exits 0
        # whatever the taps did (checked on Android 16's shell).
        script = f"{tap} & p=$!; sleep {_DOUBLE_TAP_GAP_S}; {tap} || exit $?; wait $p"
        with self.device._sync_ui_lock:
            proc, error = _run("ui_double_tap", script, serial=serial)
        if error:
            return error
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or f"exited {proc.returncode}").strip()[:200]
            return dev._ui_error("ui_double_tap", detail, reason="adb_input_failed")
        return _ok("ui_double_tap", x=x, y=y, gap_ms=100, serial=serial or "(auto)")

    def ui_drag(self, args: dict) -> dict:
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        coords = [int(args["x1"]), int(args["y1"]), int(args["x2"]), int(args["y2"])]
        duration = args.get("duration_ms")
        duration = 500 if duration is None else int(duration)
        hold = int(args.get("hold_ms") or 0)
        if hold:
            # A same-point press at the start first, in the same shell so no
            # adb round trip separates it from the drag; `&&` skips the drag
            # when the press failed and keeps that exit status.
            script = (f"input swipe {coords[0]} {coords[1]} {coords[0]} {coords[1]} {hold} && "
                      f"input draganddrop {' '.join(map(str, coords))} {duration}")
            with self.device._sync_ui_lock:
                proc, error = _run("ui_drag", script, serial=serial, timeout=30 + (hold + duration) // 1000)
            if error:
                return error
            out = ((proc.stdout or "") + (proc.stderr or "")).strip()
            if proc.returncode != 0 and "Unknown command" not in out:
                # `input` exits 0 even on an unknown command, so a non-zero
                # exit is the shell failing (input not found, killed, ...).
                return dev._ui_error("ui_drag", (out or f"exited {proc.returncode}")[:200],
                                     reason="adb_input_failed")
        else:
            result = self.device._input("draganddrop", *map(str, coords), str(duration),
                                        serial=serial, tool="ui_drag")
            if result.get("status") != "ok":
                return result
            out = result.get("stdout", "")
        if "Unknown command" in out or "Error:" in out:
            return dev._ui_error("ui_drag", f"`input draganddrop` is not supported here: {out[:200]}"
                                 " (needs Android 8 or later); nothing moved",
                                 reason="draganddrop_unsupported")
        return _ok("ui_drag", x1=coords[0], y1=coords[1], x2=coords[2], y2=coords[3],
                   duration_ms=duration, hold_ms=hold, serial=serial or "(auto)")

    # ── intents and apps ──────────────────────────────────────────────────

    def adb_open_uri(self, args: dict) -> dict:
        """VIEW intent for a URI: the convenience form of adb_send_intent."""
        uri = args["uri"]
        match = _URI_SCHEME.match(uri)
        scheme = match.group(1).lower()
        if scheme not in ("http", "https") and args.get("allow_any_scheme") is not True:
            return dev._ui_error("adb_open_uri", f"scheme '{scheme}' needs allow_any_scheme: true "
                                 "(only http and https open by default)", reason="scheme_not_allowed")
        # Android resolves intent schemes case-sensitively: HTTPS:// finds no browser.
        data = scheme + uri[len(match.group(1)):]
        intent = {"type": "activity", "action": "android.intent.action.VIEW", "data": data}
        package, mime_type, serial = args.get("package"), args.get("mime_type"), args.get("serial")
        if package:
            intent["package"] = package
        if mime_type:
            intent["mime_type"] = mime_type
        if serial:
            intent["serial"] = serial
        result = self.device.adb_send_intent(intent)
        result = dict(result, tool="adb_open_uri")
        if isinstance(result.get("output"), dict):
            result["output"] = dict(result["output"], uri=data)
        return result

    def adb_apps(self, args: dict) -> dict:
        """List installed packages (`pm list packages`), optionally with versions."""
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        which = args.get("filter") or "all"
        query = (args.get("name_query") or "").lower()
        max_details = args.get("max_details")
        max_details = 50 if max_details is None else int(max_details)
        flag = {"all": [], "user": ["-3"], "system": ["-s"]}[which]
        proc, error = _run("adb_apps", "pm", "list", "packages", *flag, serial=serial)
        if error:
            return error
        if proc.returncode != 0:
            detail = ((proc.stdout or "") + (proc.stderr or "")).strip()[:200]
            return dev._ui_error("adb_apps", f"pm list packages failed: {detail}", reason="pm_failed")
        packages = sorted(line[len("package:"):].strip() for line in (proc.stdout or "").splitlines()
                          if line.startswith("package:"))
        if query:
            packages = [p for p in packages if query in p.lower()]
        out: dict = {"filter": which, "count": len(packages)}
        if query and 0 < len(packages) <= max_details:
            details = []
            for package in packages:
                info = {"package": package}
                p, err = _run("adb_apps", "dumpsys", "package", package, serial=serial)
                text = (p.stdout or "") if p is not None and err is None else ""
                # An updated system app lists the installed entry first.
                if m := _VERSION_NAME.search(text):
                    info["version_name"] = m.group(1)
                if m := _VERSION_CODE.search(text):
                    info["version_code"] = int(m.group(1))
                details.append(info)
            out["packages"] = details
        else:
            out["packages"] = packages
            if query and len(packages) > max_details:
                out["note"] = (f"{len(packages)} matches; versions are read only for at most "
                               f"max_details ({max_details}) matches, so narrow name_query")
            elif not query:
                out["note"] = "versions are read only with a name_query (one dumpsys call per match)"
        return _ok("adb_apps", **out)

    # ── system UI ─────────────────────────────────────────────────────────

    def ui_open_panel(self, args: dict) -> dict:
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        panel = args["panel"]
        proc, error = _run("ui_open_panel", "cmd", "statusbar", _STATUSBAR[panel], serial=serial)
        if error:
            return error
        text = ((proc.stdout or "") + (proc.stderr or "")).strip()
        # An unknown subcommand prints the usage text and still exits 0.
        if proc.returncode != 0 or "Usage:" in text or "known commands" in text:
            return dev._ui_error("ui_open_panel", f"cmd statusbar {_STATUSBAR[panel]} is not supported "
                                 f"on this build: {text[:200]}", reason="statusbar_unsupported")
        return _ok("ui_open_panel", panel=panel, serial=serial or "(auto)")

    def _keyboard_shown(self, serial: Optional[str]) -> "bool | None":
        proc, error = _run("ui_dismiss_keyboard", "dumpsys", "input_method", serial=serial)
        if error or proc.returncode != 0:
            return None
        # mInputShown is the system's view; mIsInputViewShown is the IME's own flag.
        match = re.search(r"\bmInputShown=(true|false)\b", proc.stdout or "")
        return None if match is None else match.group(1) == "true"

    def ui_dismiss_keyboard(self, args: dict) -> dict:
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        shown = self._keyboard_shown(serial)
        if shown is None:
            return dev._ui_error("ui_dismiss_keyboard", "could not read mInputShown from dumpsys input_method",
                                 reason="ime_state_unknown")
        if not shown:
            return _ok("ui_dismiss_keyboard", keyboard_visible=False, dismissed=False,
                       note="no keyboard shown; BACK not sent (it would navigate)")
        result = self.device._input("keyevent", "4", serial=serial, tool="ui_dismiss_keyboard")
        if result.get("status") != "ok":
            return result
        # The keyboard still reports shown while it animates away.
        after = self._keyboard_shown(serial)
        for _ in range(_IME_POLLS):
            if after is not True:
                break
            time.sleep(_IME_POLL_S)
            after = self._keyboard_shown(serial)
        return _ok("ui_dismiss_keyboard", keyboard_visible=bool(after), dismissed=after is False)

    def _keyguard_showing(self, serial: Optional[str]) -> "bool | None":
        proc, error = _run("adb_power", "dumpsys", "window", serial=serial)
        if error or proc.returncode != 0:
            return None
        match = re.search(r"\bisKeyguardShowing=(true|false)\b", proc.stdout or "")
        return None if match is None else match.group(1) == "true"

    def _screen_on(self, serial: Optional[str]) -> "bool | None":
        proc, error = _run("adb_power", "dumpsys", "power", serial=serial)
        if error or proc.returncode != 0:
            return None
        match = re.search(r"\bmWakefulness=(\w+)", proc.stdout or "")
        return None if match is None else match.group(1) == "Awake"

    def adb_power(self, args: dict) -> dict:
        """Wake (and dismiss a keyguard that needs no credentials) or sleep."""
        if not dev._check_adb():
            return dev._missing_adb()
        serial = args.get("serial")
        action = args["action"]
        key = "KEYCODE_WAKEUP" if action == "wake" else "KEYCODE_SLEEP"
        result = self.device._input("keyevent", key, serial=serial, tool="adb_power")
        if result.get("status") != "ok":
            return result
        out: dict = {"action": action}
        if action == "wake":
            keyguard = "unknown"
            before = self._keyguard_showing(serial)
            if before is True:
                # Never enters credentials: a secure lock screen stays locked.
                _run("adb_power", "wm", "dismiss-keyguard", serial=serial)
                after = self._keyguard_showing(serial)
                keyguard = {True: "locked", False: "dismissed"}.get(after, "unknown")
            elif before is False:
                keyguard = "none"
            out["keyguard"] = keyguard
        out["screen_on"] = self._screen_on(serial)
        return _ok("adb_power", **out, serial=serial or "(auto)")

    # ── screenshots (Pillow) ──────────────────────────────────────────────

    def _capture(self, tool: str, serial: Optional[str]):
        """(PIL image, error): a fresh screencap through scrcpy_screenshot."""
        image_mod = _pillow()[0]
        scratch = scratch_dir("screenshots") / f"{tool}_{time.time_ns()}.png"
        args = {"output_path": str(scratch)}
        if serial:
            args["serial"] = serial
        shot = self.device.scrcpy_screenshot(args)
        if shot.get("status") != "ok":
            return None, dict(shot, tool=tool)
        try:
            data = scratch.read_bytes()
        finally:
            scratch.unlink(missing_ok=True)
        image = image_mod.open(io.BytesIO(data))
        image.load()
        return image.convert("RGB"), None

    def _save(self, image, output_path: Optional[str], tool: str, suffix: str = ".png",
              quality: Optional[int] = None) -> Path:
        target = Path(output_path) if output_path else scratch_dir("screenshots") / f"{tool}_{int(time.time())}{suffix}"
        target.parent.mkdir(parents=True, exist_ok=True)
        buffer = io.BytesIO()
        if target.suffix.lower() in (".jpg", ".jpeg"):
            image.save(buffer, format="JPEG", quality=int(quality or _CROP_QUALITY))
        else:
            image.save(buffer, format="PNG")
        self.device._atomic_write(target, buffer.getvalue())
        return target

    def ui_screenshot_annotated(self, args: dict) -> dict:
        """A screenshot with a numbered box on each on-screen element (Set-of-Mark)."""
        return self.annotated_screenshot("ui_screenshot_annotated", {
            "output_path": args.get("output_path"), "max_size": args.get("max_size"),
            "serial": args.get("serial")})

    def annotated_screenshot(self, tool: str, args: dict) -> dict:
        """The Set-of-Mark capture behind ui_screenshot_annotated and scrcpy_screenshot annotate."""
        if not dev._check_adb():
            return dev._missing_adb()
        pil = _pillow()
        if pil is None:
            return _missing_pillow(tool)
        _image, image_draw, image_font = pil
        serial = args.get("serial")
        max_size = args.get("max_size")
        dumped = self.device._dump_ui(serial, tool)
        if dumped.get("status") != "ok":
            return dumped
        image, error = self._capture(tool, serial)
        if error:
            return error
        width, height = image.size
        marks = []
        for element in dumped["elements"]:
            match = _BOUNDS.fullmatch(element.get("bounds") or "")
            if not match:
                continue
            l, t, r, b = (int(v) for v in match.groups())
            l, t, r, b = max(l, 0), max(t, 0), min(r, width), min(b, height)
            if r - l < 4 or b - t < 4:
                continue  # off screen or zero area
            # Layout containers (an id but no label or action) would bury
            # the real targets under stacked labels.
            actionable = any(element.get(k) == "true" for k in ("clickable", "long_clickable", "checkable"))
            if not (element.get("text") or element.get("desc") or actionable):
                continue
            if (r - l) * (b - t) > _MARK_MAX_AREA * width * height:
                continue
            marks.append((element, (l, t, r, b)))
        shown = marks[:_MARK_CAP]
        draw = image_draw.Draw(image, "RGBA")
        line = max(2, width // 540)
        font = _font(image_font, max(14, width // 45))
        legend = []
        for index, (element, box) in enumerate(shown, start=1):
            _dashed_rect(draw, box, line, line * 4)
            label = str(index)
            tl, tt, tr, tb = draw.textbbox((0, 0), label, font=font)
            pad = line * 2
            pill_w, pill_h = tr - tl + pad * 2, tb - tt + pad * 2
            px = min(max(box[0], 0), width - pill_w)
            py = min(max(box[1], 0), height - pill_h)
            draw.rounded_rectangle((px, py, px + pill_w, py + pill_h), radius=pill_h // 2,
                                   fill=(*_RED, 190))
            draw.text((px + pad - tl, py + pad - tt), label, fill=(255, 255, 255), font=font)
            name = element.get("text") or element.get("desc") or element.get("id") or element.get("class", "")
            legend.append({"i": index, "label": name[:_MARK_LABEL],
                           "center": [(box[0] + box[2]) // 2, (box[1] + box[3]) // 2]})
        scale = 1.0
        if max_size and max(width, height) > int(max_size):
            scale = int(max_size) / max(width, height)
            image = image.resize((round(width * scale), round(height * scale)))
        suffix = ".jpg" if args.get("quality") is not None else ".png"
        target = self._save(image, args.get("output_path"), tool, suffix=suffix, quality=args.get("quality"))
        out = {"screenshot_path": str(target), "image_size": list(image.size),
               "marks": legend, "mark_count": len(marks)}
        if len(marks) > len(shown):
            out["note"] = f"{len(marks) - len(shown)} more elements were not marked (cap {_MARK_CAP})"
        if scale != 1.0:
            out["coordinates"] = (f"the image is scaled by {scale:.4f}; legend centers are device "
                                  f"coordinates, image x,y map to device x/{scale:.4f}, y/{scale:.4f}")
        return _ok(tool, **dev._with_caution(out))

    def ui_node_screenshot(self, args: dict) -> dict:
        """Crop a fresh screenshot to one element's visible bounds."""
        tool = "ui_node_screenshot"
        if not dev._check_adb():
            return dev._missing_adb()
        if _pillow() is None:
            return _missing_pillow(tool)
        serial = args.get("serial")
        text, desc = args.get("text"), args.get("desc")
        resource_id, class_name = args.get("resource_id"), args.get("class_name")
        exact = args.get("exact", True) is not False
        bounds_arg = args.get("bounds")
        node = None
        if bounds_arg:
            bounds = uitree.parse_bounds_str(bounds_arg)
        else:
            dumped = self.device._dump_ui(serial, tool)
            if dumped.get("status") != "ok":
                return dumped
            nodes = uitree.find_nodes(dumped.get("_tree") or [], text=text, desc=desc,
                                      resource_id=resource_id, class_name=class_name, exact=exact)
            if not nodes:
                return dev._ui_error(tool, "no UI element matches the selector", reason="ui_element_not_found")
            if len(nodes) > 1:
                return dev._ui_error(tool, f"{len(nodes)} elements match; narrow the selector",
                                     reason="ui_element_ambiguous",
                                     output=dev._with_caution({"candidates": [n.element() for n in nodes[:5]]}))
            node = nodes[0]
            bounds = node.bounds
        image, error = self._capture(tool, serial)
        if error:
            return error
        width, height = image.size
        l, t, r, b = bounds
        box = (max(l, 0), max(t, 0), min(r, width), min(b, height))
        if box[2] - box[0] < 1 or box[3] - box[1] < 1:
            return dev._ui_error(tool, f"the bounds {list(bounds)} are off screen or empty",
                                 reason="ui_element_bounds_invalid")
        crop = image.crop(box)
        if max(crop.size) > _CROP_MAX:
            ratio = _CROP_MAX / max(crop.size)
            crop = crop.resize((max(1, round(crop.width * ratio)), max(1, round(crop.height * ratio))))
        target = self._save(crop, args.get("output_path"), tool, suffix=".jpg")
        out = {"screenshot_path": str(target), "image_size": list(crop.size), "bounds": list(box)}
        if node is not None:
            out["element"] = node.element()
        if box != tuple(bounds):
            out["note"] = "the element extends past the screen edge; only its visible part is shown"
        return _ok(tool, **dev._with_caution(out))

    # ── node actions through the resident service (WP12) ─────────────────

    def _node_request(self, tool: str, args: dict, action: str) -> dict:
        if not dev._check_adb():
            return dev._missing_adb()
        if not ui_resident_service():
            return dev._ui_error(tool, "node actions need the resident UI service: set [ui] "
                                 "resident_service = true or ANDROID_RE_MCP_UI_RESIDENT_SERVICE=1",
                                 reason="resident_required")
        serial = args.get("serial")
        deadline = time.monotonic() + _NODE_ACTION_TIMEOUT_S
        # A dump starts the service when needed and proves it answers.
        xml, error = self.device._resident_dump_sync(serial, tool, deadline)
        if error is not None:
            return error
        record = self.device._ui_services.get(self.device._ui_service_key(serial))
        if xml is None or record is None:
            return dev._ui_error(tool, "the resident UI service did not start", reason="resident_unavailable")
        query = {"action": action, "exact": "0" if args.get("exact") is False else "1"}
        for key in ("text", "desc", "resource_id", "class_name"):
            value = args.get(key)
            if value:
                query[key] = value
        if action == "set_text":
            query["value"] = args.get("value") or ""
        if action == "custom":
            query["label"] = args.get("label") or ""
        path = "/action?" + urllib.parse.urlencode(query)
        # UiDumpService caps the whole request line at 4096 bytes ("GET " + path + " HTTP/1.1").
        if len(path) > 4080:
            return dev._ui_error(tool, "the selector and value are too long for the resident service's "
                                 "URL limit; use a shorter value (ui_text types long text) or narrow the selector",
                                 reason="value_too_long")
        status, _headers, body, http_error = dev._http_get_sync(
            record["port"], path, max(1.0, deadline - time.monotonic()), record.get("token"))
        if http_error:
            return dev._ui_error(tool, f"resident service request failed: {http_error}",
                                 reason="resident_unavailable")
        try:
            payload = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            if status == 404:
                # A service from before /action answers a plain-text 404.
                return dev._ui_error(tool, "the running UI service has no /action endpoint; restart the "
                                     "server so it pushes the current service", reason="resident_outdated")
            snippet = body.decode("utf-8", "replace").strip()[:200]
            return dev._ui_error(tool, f"resident service answered HTTP {status}: {snippet or 'non-JSON response'}",
                                 reason="resident_error")
        if not isinstance(payload, dict):
            return dev._ui_error(tool, f"resident service returned a non-object JSON answer (HTTP {status})",
                                 reason="resident_error")
        if status == 200 and payload.get("status") == "ok":
            payload.pop("status", None)
            return _ok(tool, **dev._with_caution(payload))
        reason = payload.get("reason") or _NODE_HTTP_STATUS.get(status, "resident_error")
        extra = {"output": dev._with_caution({"candidates": payload["candidates"]})} if "candidates" in payload else {}
        return dev._ui_error(tool, payload.get("error") or reason.replace("_", " "), reason=reason, **extra)

    @staticmethod
    def _selector(args: dict) -> dict:
        return {"text": args.get("text"), "desc": args.get("desc"),
                "resource_id": args.get("resource_id"), "class_name": args.get("class_name"),
                "exact": args.get("exact"), "serial": args.get("serial")}

    def ui_node_action(self, args: dict) -> dict:
        """Act on one node through AccessibilityNodeInfo.performAction."""
        request = dict(self._selector(args), value=args.get("value"), label=args.get("label"))
        return self._node_request("ui_node_action", request, args["action"])

    def ui_node_info(self, args: dict) -> dict:
        """One node's full text, flags and actions (no report truncation)."""
        return self._node_request("ui_node_info", self._selector(args), "info")

    # ── the original work order's separate tools (WP5, WP6) ──────────────

    @staticmethod
    def _renamed(tool: str, result: dict) -> dict:
        return dict(result, tool=tool)

    def adb_connect(self, args: dict) -> dict:
        """`adb connect` with the output checked (adb_transport connect)."""
        return self._renamed("adb_connect", self.device.adb_transport(
            {"action": "connect", "address": args["address"]}))

    def adb_disconnect(self, args: dict) -> dict:
        """`adb disconnect` (adb_transport disconnect)."""
        return self._renamed("adb_disconnect", self.device.adb_transport(
            {"action": "disconnect", "address": args["address"]}))

    def adb_mdns_connect(self, args: dict) -> dict:
        """Connect every wireless-debugging peer mDNS finds (adb_transport mdns)."""
        return self._renamed("adb_mdns_connect", self.device.adb_transport({"action": "mdns"}))

    def adb_switch_transport(self, args: dict) -> dict:
        """Move the device between USB and Wi-Fi adb (adb_transport to_wifi/to_usb)."""
        request = {"action": "to_wifi" if args["to"] == "wifi" else "to_usb", "serial": args.get("serial")}
        if args.get("port") is not None:
            request["port"] = args["port"]
        return self._renamed("adb_switch_transport", self.device.adb_transport(request))

    def ui_find(self, args: dict) -> dict:
        """Every element matching the selector, read-only (ui_tap_selector dry_run)."""
        request = {"text": args.get("text"), "desc": args.get("desc"),
                   "resource_id": args.get("resource_id"), "class_name": args.get("class_name"),
                   "exact": args.get("exact"), "visible_only": args.get("visible_only"),
                   "max_results": args.get("max_results"), "serial": args.get("serial"),
                   "dry_run": True}
        result = self.device.ui_tap_selector({k: v for k, v in request.items() if v is not None})
        if result.get("reason") == "ui_element_not_found":
            # Finding nothing is an answer here, not a failure.
            output = dict(result.get("output") or {}, matches=[], match_count=0)
            return _ok("ui_find", **dev._with_caution(output))
        return self._renamed("ui_find", result)

