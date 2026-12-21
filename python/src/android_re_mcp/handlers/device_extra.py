"""
handlers/device_extra.py — the opt-in `device-extra` tool group.

Convenience device tools that an existing tool or a one-line `adb_shell`
recipe can also express; they stay out of tools/list unless the group is
enabled (ANDROID_RE_MCP_TOOL_GROUPS=device-extra).

Tools: ui_scroll, ui_long_press, ui_double_tap, ui_drag, adb_open_uri,
       adb_apps, ui_open_panel, ui_dismiss_keyboard, adb_power
"""

from __future__ import annotations

import random
import re
import subprocess
import time
from typing import Optional

from android_re_mcp.handlers import device as dev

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
        rect = self.device._screen_rect(serial)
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
        script = f"{tap} & sleep {_DOUBLE_TAP_GAP_S}; {tap}; wait"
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
                   duration_ms=duration, serial=serial or "(auto)")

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

