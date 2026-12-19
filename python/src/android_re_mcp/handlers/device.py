"""
handlers/device.py — ADB device control + UI mirroring handlers.

Tools: adb_devices, adb_shell, adb_install, adb_pull, adb_push,
       adb_logcat_start, adb_logcat_read, adb_logcat_stop,
       adb_ui_dump, hermes_decode, scrcpy_start, scrcpy_screenshot,
       ui_tap, ui_swipe, ui_text, ui_key, ui_tap_text, ui_tap_id, ui_wait_for
"""

from __future__ import annotations

import asyncio
import base64
import http.client
import json
import logging
import math
import os
import queue
import re
import secrets
import signal
import subprocess
import threading
import time
import weakref
import zipfile
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import AsyncIterator, Optional
from xml.etree import ElementTree

import anyio

logger = logging.getLogger(__name__)

from android_re_mcp.config import ui_resident_service
from android_re_mcp.guard import (
    HBC_MODULES_PATTERN, UI_COORD_MAX, UI_KEYCODE_PATTERN, ui_key_name,
)
from android_re_mcp.keycodes import KEYCODE_NAMES
from android_re_mcp.handlers.apkscan import _read_entry, entry_cap_mb
from android_re_mcp.handlers.caps import output_cap
from android_re_mcp.handlers.signing import is_fresh, snapshot_dir
from android_re_mcp.clitools import find_cli
from android_re_mcp.paths import scratch_dir

_TIMEOUT = 120
# Full-bundle decompile of large HBC bundles (e.g. IRS v99, 50k functions) takes >7 min;
# give hermes-decomp a longer budget than the hbc-decompiler/hbctool fallbacks.
_HERMES_DECOMP_TIMEOUT = 900
_KEYCODE_RE = re.compile(UI_KEYCODE_PATTERN)
_MODULES_RE = re.compile(HBC_MODULES_PATTERN)
_BOUNDS_RE = re.compile(r"^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$")

# One asyncio lock per running event loop: sync handlers hold a thread-level
# RLock (not task-aware), so same-loop async UI tasks must also exclude each
# other with an asyncio.Lock before acquiring that RLock.
_ASYNC_UI_LOCKS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock]" = (
    weakref.WeakKeyDictionary()
)


def _ui_async_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _ASYNC_UI_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _ASYNC_UI_LOCKS[loop] = lock
    return lock


# ADBKeyboard (senzhk/ADBKeyBoard) package + IME component, and the broadcast
# actions it listens for once its input view has been created.
_ADBKEYBOARD_PACKAGE = "com.android.adbkeyboard"
_ADBKEYBOARD_IME = "com.android.adbkeyboard/.AdbIME"
_ADBKEYBOARD_INPUT_ACTION = "ADB_INPUT_TEXT"
_ADBKEYBOARD_B64_ACTION = "ADB_INPUT_B64"
_ADBKEYBOARD_READY_TIMEOUT = 2.0
_ADBKEYBOARD_RESTORE_TIMEOUT = 2.0
_UI_CLEANUP_TIMEOUT = 5.0
# Clipboard paste is offered only after probing `cmd clipboard set` on the
# connected device (never inferred from the API level); KEYCODE_PASTE (279)
# pastes into a focused editable field.
_CLIPBOARD_PASTE_KEYCODE = "279"
_CLIPBOARD_UNSUPPORTED_MARKERS = (
    "no shell command implementation",
    "unknown command",
    "unknown",
    "not found",
    "can't find service",
    "cannot find service",
    "inaccessible or not found",
    "no such",
    "not implemented",
    "not supported",
    "unsupported",
)
_CLIPBOARD_UNAVAILABLE_MARKERS = _CLIPBOARD_UNSUPPORTED_MARKERS + (
    "permission denied",
    "error",
    "exception",
    "failed",
    "failure",
)
_ADB_TRANSPORT_MARKERS = (
    "device offline",
    "no devices",
    "device unauthorized",
    "device not found",
    "error: device",
    "error: closed",
    "cannot connect",
    "connection reset",
    "protocol fault",
    "no route to host",
)
# Characters that make a shell/broadcast argument awkward, and the Oreo/Pie
# API levels (8.0/8.1/9, API 26-28) whose ADBKeyboard broadcast path has
# UTF-8/quoting trouble; those non-ASCII texts use ADB_INPUT_B64 instead of
# ADB_INPUT_TEXT.
_ADBKEYBOARD_B64_RISKY = set("'\"`$\\;&|<>()*?[]{}!~")
_ADBKEYBOARD_B64_API_MIN = 26
_ADBKEYBOARD_B64_API_MAX = 28

# Resident on-device UI Automator service (assets/ui_service.jar). It listens on
# loopback inside the device; the host reaches it through a per-serial adb
# forward. Every request is bounded by the caller's deadline and falls back to
# the one-shot uiautomator path when startup or the service fails.
_UI_SERVICE_PORT = 19876
# Everything lives in one owner-only directory: the device shell's umask is 000
# and /data/local/tmp is traversable by every uid, so files placed there
# directly would be world-readable and world-writable (a writable jar would let
# another app run code as shell). The service also keeps its dump file here.
_UI_SERVICE_DEVICE_DIR = "/data/local/tmp/android_re_mcp_ui"
_UI_SERVICE_DEVICE_JAR = f"{_UI_SERVICE_DEVICE_DIR}/ui_service.jar"
_UI_SERVICE_DEVICE_LOG = f"{_UI_SERVICE_DEVICE_DIR}/service.log"
_UI_SERVICE_DEVICE_PID = f"{_UI_SERVICE_DEVICE_DIR}/service.pid"
_UI_SERVICE_CLASS = "com.androidremcp.uidump.UiDumpService"
_UI_SERVICE_NAME = "android-re-ui-resident"
_UI_SERVICE_JAR_PATH = Path(__file__).resolve().parent.parent / "assets" / "ui_service.jar"
_UI_SERVICE_START_TIMEOUT = 3.0
_UI_SERVICE_HEALTH_TIMEOUT = 0.4
_UI_SERVICE_POLL_INTERVAL = 0.1
_UI_SERVICE_SHUTDOWN_TIMEOUT = 0.3
_UI_SERVICE_CLEANUP_TIMEOUT = 1.0
_UI_SERVICE_MAX_RESPONSE = 16 * 1024 * 1024
# Device loopback is shared by every app, so the service only answers requests
# that carry this launch's random token (it refuses to start without one). The
# token is on the service's command line, which apps cannot read: /proc is
# mounted hidepid=invisible and apps lack the readproc group.
_UI_SERVICE_TOKEN_HEADER = "X-Android-RE-MCP-Token"
# A service left by an earlier server session holds the port with a token this
# session does not know; kill it first. The bracketed pattern does not match
# the pkill command's own shell.
_UI_SERVICE_PREPARE = (
    "pkill -f 'com[.]androidremcp[.]uidump[.]UiDumpService'; "
    f"mkdir -p {_UI_SERVICE_DEVICE_DIR} && chmod 700 {_UI_SERVICE_DEVICE_DIR}"
)


def _ui_service_launch(token: str) -> str:
    return (
        f"umask 077; chmod 600 {_UI_SERVICE_DEVICE_JAR}; "
        "ANDROID_DATA=/data/local/tmp "
        f"CLASSPATH={_UI_SERVICE_DEVICE_JAR}:/system/framework/uiautomator.jar "
        f"nohup app_process /system/bin {_UI_SERVICE_CLASS} --port {_UI_SERVICE_PORT} "
        f"--token {token} "
        f">{_UI_SERVICE_DEVICE_LOG} 2>&1 </dev/null & "
        f"echo $! > {_UI_SERVICE_DEVICE_PID}; cat {_UI_SERVICE_DEVICE_PID}"
    )


def _service_health_ok(status, headers, body, error) -> bool:  # noqa: ARG001
    if error or status != 200:
        return False
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return False
    return (
        isinstance(payload, dict)
        and payload.get("status") == "ok"
        and payload.get("service") == _UI_SERVICE_NAME
    )


def _http_get_sync(port: int, path: str, timeout: float, token: Optional[str] = None):
    """GET ``path`` from a loopback port; returns (status, headers, body, error)."""
    if timeout <= 0:
        return None, {}, b"", "timed out"
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
        conn.request("GET", path, headers={_UI_SERVICE_TOKEN_HEADER: token} if token else {})
        response = conn.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        body = response.read(_UI_SERVICE_MAX_RESPONSE + 1)
        if len(body) > _UI_SERVICE_MAX_RESPONSE:
            return response.status, headers, b"", "response too large"
        return response.status, headers, body, ""
    except Exception as exc:  # noqa: BLE001 — transient service/network failure
        return None, {}, b"", f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


def _parse_http_response(data: bytes):
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return None, {}, b"", "malformed HTTP response"
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    parts = lines[0].split()
    if len(parts) < 2 or not parts[1].isdigit():
        return None, {}, b"", "malformed HTTP status line"
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return int(parts[1]), headers, body, ""


async def _http_read_all(reader, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await reader.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("response too large")
        chunks.append(chunk)
    return b"".join(chunks)


async def _http_exchange_async(port: int, path: str, token: Optional[str] = None) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", int(port))
    try:
        request = (
            f"GET {path} HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            + (f"{_UI_SERVICE_TOKEN_HEADER}: {token}\r\n" if token else "")
            + 
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(request)
        await writer.drain()
        return await _http_read_all(reader, _UI_SERVICE_MAX_RESPONSE)
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass


async def _http_get_async(port: int, path: str, timeout: float, token: Optional[str] = None):
    """Non-blocking loopback GET; returns (status, headers, body, error)."""
    if timeout <= 0:
        return None, {}, b"", "timed out"
    try:
        data = await asyncio.wait_for(_http_exchange_async(port, path, token), timeout=timeout)
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, {}, b"", "timed out"
    except Exception as exc:  # noqa: BLE001
        return None, {}, b"", f"{type(exc).__name__}: {exc}"
    return _parse_http_response(data)


def _parse_forward_port(stdout: Optional[str]) -> Optional[int]:
    for line in reversed((stdout or "").splitlines()):
        value = line.strip()
        if value.isdigit():
            port = int(value)
            if 0 < port < 65536:
                return port
    return None


def _parse_pid(stdout: Optional[str]) -> Optional[str]:
    for line in reversed((stdout or "").splitlines()):
        value = line.strip()
        if value.isdigit():
            return value
    return None

def _kill_process_group(proc) -> None:
    """Kill an asyncio subprocess and its process group without awaiting.

    The adb client is started with ``start_new_session=True`` so its group id
    equals its pid. Killed on dump timeouts and client cancellation.
    """
    if proc is None:
        return
    if getattr(proc, "returncode", None) is not None:
        return
    pid = getattr(proc, "pid", None)
    if pid:
        try:
            os.killpg(pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except (ProcessLookupError, OSError, AttributeError):
        pass


def _schedule_reap(proc) -> None:
    """Reap a killed child in the background so cancellation stays prompt."""
    try:
        loop = asyncio.get_running_loop()

        async def reap() -> None:
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:  # noqa: BLE001 — best effort
                pass

        loop.create_task(reap())
    except Exception:  # noqa: BLE001
        pass


@contextmanager
def _shielded_cleanup():
    """Let short cleanup awaits finish while an MCP cancel scope is active.

    AnyIO cancellation is level-triggered: once a request's cancel scope
    fires, every checkpoint would abort cleanup too. An inner shielded scope
    keeps the event loop free while bounding cleanup by its own timeouts.
    Plain asyncio tests work the same way.
    """
    with anyio.CancelScope(shield=True):
        yield


def _text_plan(text: str) -> Optional[list[str]]:
    """Split ``text`` so no ``input text`` call carries a literal ``%s``.

    Android's `input text` turns every ``%s`` into a space, so a literal
    ``%s`` in the requested text must not be passed to a single invocation.
    Splitting between ``%`` and ``s`` preserves it across calls; each segment
    later has spaces encoded as ``%s``. Returns ``None`` when the decoded
    segments would not reproduce ``text`` exactly.
    """
    if "%s" not in text:
        segments = [text]
    else:
        segments: list[str] = []
        start = 0
        index = 0
        while True:
            found = text.find("%s", index)
            if found == -1:
                break
            segments.append(text[start:found + 1])  # keep the '%' in this call
            start = found + 1                       # the 's' starts the next call
            index = start
        segments.append(text[start:])
    # Validate the exact decoding each call on the device will perform.
    for segment in segments:
        payload = segment.replace(" ", "%s")
        if not segment or payload.replace("%s", " ") != segment:
            return None
    return [segment.replace(" ", "%s") for segment in segments]


def _non_ascii(text: str) -> bool:
    return any(ord(ch) > 127 for ch in text)


def _adbkeyboard_uses_b64(text: str, api: Optional[int] = None) -> bool:
    if any(ch in _ADBKEYBOARD_B64_RISKY for ch in text):
        return True
    return (
        api is not None
        and _ADBKEYBOARD_B64_API_MIN <= api <= _ADBKEYBOARD_B64_API_MAX
    )


def _ui_error(tool: str, message: str, reason: Optional[str] = None, **extra) -> dict:
    if reason is not None and f"reason={reason}" not in message:
        message = f"{message} (reason={reason})"
    result = {"status": "error", "tool": tool, "error": message}
    if reason is not None:
        result["reason"] = reason
    result.update(extra)
    return result


def _parse_int_arg(value, name: str, lo: int, hi: int) -> tuple[Optional[int], Optional[str]]:
    """Coerce a handler argument to an int in [lo, hi], or explain the refusal."""
    if value is None:
        return None, f"'{name}' is required"
    if isinstance(value, bool):
        return None, f"'{name}' must be an integer"
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip()):
        number = int(value.strip())
    else:
        return None, f"'{name}' must be an integer"
    if not lo <= number <= hi:
        return None, f"'{name}' must be between {lo} and {hi}"
    return number, None


def _parse_number_arg(value, name: str, lo: float, hi: float,
                      exclusive_min: bool = False) -> tuple[Optional[float], Optional[str]]:
    if value is None:
        return None, f"'{name}' is required"
    if isinstance(value, bool):
        return None, f"'{name}' must be a number"
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None, f"'{name}' must be a number"
    else:
        return None, f"'{name}' must be a number"
    if not math.isfinite(number):
        return None, f"'{name}' must be a finite number"
    above = number > lo if exclusive_min else number >= lo
    if not above or number > hi:
        op = ">" if exclusive_min else ">="
        return None, f"'{name}' must be {op} {lo} and <= {hi}"
    return number, None


def _normalize_keycode(value) -> tuple[Optional[str], Optional[str]]:
    if not isinstance(value, str) or not value:
        return None, "'key' must be a non-empty string (KEYCODE_HOME, HOME, or a numeric keycode)"
    if not _KEYCODE_RE.fullmatch(value):
        return None, "'key' must be KEYCODE_HOME, a bare key name like HOME, or a numeric keycode"
    if value.isdigit():
        return value, None
    name = ui_key_name(value)
    if name not in KEYCODE_NAMES:
        # `input keyevent` exits 0 and does nothing for a name it does not know
        return None, f"'key' {value!r} is not an Android KeyEvent name (KEYCODE_ENTER, HOME, BACK, ...)"
    return name, None


def _sh_quote(value: str) -> str:
    """Single-quote for the device sh, escaping embedded single quotes."""
    return "'" + value.replace("'", "'\\''") + "'"


def _parse_bounds(bounds) -> Optional[tuple[int, int, int, int]]:
    if not isinstance(bounds, str):
        return None
    match = _BOUNDS_RE.fullmatch(bounds)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def _ui_xml_text(raw) -> str:
    """Return the XML document from a uiautomator dump output, or "".

    Some devices print a notice after the document on /dev/tty
    (e.g. "UI hierchary dumped to: /dev/tty"), which made ElementTree fail
    with "junk after document element". Trim to the <hierarchy> root.
    """
    if not isinstance(raw, str):
        return ""
    stripped = raw.lstrip()
    if not (stripped.startswith("<?xml") or stripped.startswith("<hierarchy")):
        return ""
    end = stripped.rfind("</hierarchy>")
    if end != -1:
        return stripped[:end + len("</hierarchy>")]
    return stripped


def _check_adb() -> bool:
    return find_cli("adb") is not None


def _missing_adb() -> dict:
    return {
        "status": "missing_tool",
        "tool": "adb",
        "reason": "missing_tool",
        "error": "adb not found on PATH. Install Android SDK platform-tools. "
                 "(reason=missing_tool)",
    }


def _adb(*args: str, serial: Optional[str] = None, timeout: int = _TIMEOUT) -> subprocess.CompletedProcess:
    cmd = [find_cli("adb") or "adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          timeout=timeout, stdin=subprocess.DEVNULL)


def _adb_cmd(*args: str, serial: Optional[str] = None) -> list[str]:
    cmd = [find_cli("adb") or "adb"]
    if serial:
        cmd += ["-s", serial]
    return cmd + list(args)


async def _adb_async(*args: str, serial: Optional[str] = None,
                     timeout: Optional[float] = _TIMEOUT) -> subprocess.CompletedProcess:
    """Async adb runner with process-group kill on timeout/cancellation."""
    cmd = _adb_cmd(*args, serial=serial)
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        _kill_process_group(proc)
        try:
            await asyncio.wait_for(proc.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            _schedule_reap(proc)
        raise
    except BaseException:
        _kill_process_group(proc)
        _schedule_reap(proc)
        raise
    return subprocess.CompletedProcess(
        cmd,
        proc.returncode,
        (out or b"").decode("utf-8", "replace"),
        (err or b"").decode("utf-8", "replace"),
    )


def _parse_ui_xml(xml_text: str, tool: str) -> dict:
    """Parse a uiautomator XML hierarchy into the structured dump shape."""
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError as exc:
        return {
            "status": "error",
            "tool": tool,
            "reason": "ui_xml_parse_error",
            "error": f"UI XML parse error: {exc} (reason=ui_xml_parse_error)",
            "raw": xml_text[:2000],
        }

    hierarchy = root if root.tag == "hierarchy" else (root.find("hierarchy") or root)
    package = None
    rotation = hierarchy.get("rotation")

    elements: list[dict] = []

    def walk(node) -> None:
        nonlocal package
        if node.tag != "node":
            return
        attrs = node.attrib
        pkg = attrs.get("package")
        if pkg and package is None:
            package = pkg
        interesting = (
            attrs.get("text")
            or attrs.get("content-desc")
            or attrs.get("resource-id")
            or attrs.get("clickable") == "true"
            or attrs.get("scrollable") == "true"
            or attrs.get("checked") == "true"
        )
        if interesting:
            cls = (attrs.get("class") or "").split(".")[-1]
            element = {
                "class": cls,
                "bounds": attrs.get("bounds", ""),
            }
            for src, dst in (
                ("text", "text"), ("content-desc", "desc"), ("resource-id", "id"),
                ("clickable", "clickable"), ("scrollable", "scrollable"),
                ("checked", "checked"), ("enabled", "enabled"),
            ):
                value = attrs.get(src)
                if value not in (None, "", "false"):
                    element[dst] = value
            elements.append(element)
        for child in node:
            walk(child)

    for child in hierarchy:
        walk(child)

    return {
        "status": "ok",
        "package": package,
        "rotation": rotation,
        "element_count": len(elements),
        "elements": elements,
    }


class DeviceHandler:
    """Stateful ADB device handler.

    logcat_thread and logcat_queue are instance-level so we can safely
    start / stop / read without global state.
    """

    # Single-worker executor: concurrent device calls queue rather than
    # racing on the logcat reader (see server._run_tool).
    _SERIALIZE = True

    def __init__(self) -> None:
        self._logcat_proc: Optional[subprocess.Popen] = None
        self._logcat_queue: queue.Queue[str] = queue.Queue(maxsize=50_000)
        self._logcat_thread: Optional[threading.Thread] = None
        self._logcat_running = False
        self._sync_ui_lock = threading.RLock()
        self._ui_services: dict[str, dict] = {}
        # Per-serial result of the `cmd clipboard set` capability probe:
        # ``(available, detail, probe_error)`` lives for this server instance's
        # session and is dropped on disconnects/transport errors or serial
        # changes.
        self._clipboard_probe_cache: dict[str, tuple[bool, str, Optional[str]]] = {}

    @asynccontextmanager
    async def _ui_guard(self) -> AsyncIterator[None]:
        """Serialize sync-thread and event-loop UI/adb operations.

        The same ``threading.RLock`` guards sync handlers on worker threads;
        async paths poll-acquire it without blocking the event loop and
        without the cancellation leak of awaiting a worker-thread acquire.
        """
        async with _ui_async_lock():
            while not self._sync_ui_lock.acquire(blocking=False):
                await asyncio.sleep(0.005)
            try:
                yield
            finally:
                self._sync_ui_lock.release()

    # ── adb_devices ────────────────────────────────────────────────────────

    def adb_devices(self, args: dict) -> dict:  # noqa: ARG002
        if not _check_adb():
            return _missing_adb()
        try:
            proc = _adb("devices", "-l")
            lines = proc.stdout.strip().splitlines()
            devices = []
            online: set[str] = set()
            for line in lines[1:]:  # skip header
                parts = line.split()
                if len(parts) >= 2 and parts[1] != "offline":
                    info = {"serial": parts[0], "state": parts[1]}
                    if parts[1] == "device":
                        online.add(parts[0])
                    # Parse extra key=value tokens
                    for token in parts[2:]:
                        if "=" in token:
                            k, v = token.split("=", 1)
                            info[k] = v
                    devices.append(info)
            for key in list(self._clipboard_probe_cache):
                # Drop explicit serials that are gone/offline and any auto
                # entry (its default device can change between calls).
                if not key or key not in online:
                    self._clipboard_probe_cache.pop(key, None)
            return {
                "status": "ok",
                "tool": "adb",
                "output": {"devices": devices, "count": len(devices)},
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_shell ──────────────────────────────────────────────────────────

    def adb_shell(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        command = args.get("command", "")
        serial = args.get("serial")
        if not command or not command.strip():
            return {"status": "error", "tool": "adb",
                    "error": "command is empty — adb shell with no command opens an interactive shell"}
        try:
            # one argument: adb joins its shell arguments with spaces on the
            # device, so splitting here loses the command's own quoting
            proc = _adb("shell", command, serial=serial)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "adb",
                "output": {"stdout": proc.stdout, "stderr": proc.stderr},
                "raw": proc.stdout,
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "adb", "error": "Timeout after 120s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_install ────────────────────────────────────────────────────────

    def adb_install(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        apk_path = args.get("apk_path", "")
        serial = args.get("serial")
        try:
            proc = _adb("install", "-r", "-t", apk_path, serial=serial, timeout=180)
            success = "Success" in proc.stdout
            return {
                "status": "ok" if success else "error",
                "tool": "adb",
                "output": {"apk_path": apk_path, "installed": success},
                "raw": proc.stdout,
                "error": proc.stderr if not success else None,
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "adb", "error": "Timeout after 180s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_pull ───────────────────────────────────────────────────────────

    def adb_pull(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        remote = args.get("remote", "")
        local = args.get("local", "")
        serial = args.get("serial")
        if remote.startswith("-") and len(remote) > 1:
            return {"status": "error", "tool": "adb",
                    "error": f"remote '{remote}' starts with '-' — adb would parse it as "
                             "its own flag; use a device path"}
        try:
            proc = _adb("pull", remote, local, serial=serial)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "adb",
                "output": {"remote": remote, "local": local},
                "raw": proc.stdout,
                "error": proc.stderr if proc.returncode != 0 else None,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_push ───────────────────────────────────────────────────────────

    def adb_push(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        local = args.get("local", "")
        remote = args.get("remote", "")
        serial = args.get("serial")
        if remote.startswith("-") and len(remote) > 1:
            return {"status": "error", "tool": "adb",
                    "error": f"remote '{remote}' starts with '-' — adb would parse it as "
                             "its own flag; use a device path"}
        try:
            proc = _adb("push", local, remote, serial=serial)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "adb",
                "output": {"local": local, "remote": remote},
                "raw": proc.stdout,
                "error": proc.stderr if proc.returncode != 0 else None,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_logcat_start ───────────────────────────────────────────────────

    def adb_logcat_start(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        if self._logcat_running:
            return {"status": "ok", "tool": "adb", "output": {"message": "logcat already running"}}

        filter_str = args.get("filter", "*:V")
        serial = args.get("serial")

        cmd = [find_cli("adb") or "adb"]
        if serial:
            cmd += ["-s", serial]
        cmd += ["logcat", *filter_str.split()]

        try:
            # stderr rides the same pipe as stdout: adb's own diagnostics ("device
            # offline", "no devices/emulators found") then reach the caller as log
            # lines, and an unread stderr pipe can never fill up and stall adb.
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",  # one invalid UTF-8 byte must not kill the reader
                stdin=subprocess.DEVNULL,
            )
            time.sleep(0.5)  # a bad serial or no device makes adb exit at once
            if proc.poll() is not None:
                tail = ""
                try:
                    tail = (proc.stdout.read() or "").strip()[-300:]  # type: ignore[union-attr]
                except Exception:  # noqa: BLE001
                    pass
                return {"status": "error", "tool": "adb",
                        "error": f"adb logcat exited during startup (rc {proc.returncode}): {tail}"}

            self._logcat_proc = proc
            self._logcat_running = True
            self._logcat_queue = queue.Queue(maxsize=50_000)

            def _reader():
                try:
                    for line in proc.stdout:  # type: ignore[union-attr]
                        if self._logcat_proc is not proc:
                            return  # stopped, or replaced by a newer capture
                        if not self._logcat_queue.full():
                            self._logcat_queue.put(line.rstrip("\n"))
                except Exception:  # noqa: BLE001 — a decode/pipe failure ends this capture
                    pass
                finally:
                    # EOF (adb went away) OR a reader failure: clear the flag so
                    # the next start does not answer "already running" forever.
                    if self._logcat_proc is proc:
                        self._logcat_running = False

            self._logcat_thread = threading.Thread(target=_reader, daemon=True)
            self._logcat_thread.start()

            return {
                "status": "ok",
                "tool": "adb",
                "output": {"logcat_started": True, "filter": filter_str},
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_logcat_read ────────────────────────────────────────────────────

    def adb_logcat_read(self, args: dict) -> dict:
        lines_wanted = int(args.get("lines", 100))
        # E-PY-15: clamp oversized reads to the server-wide output cap
        # (ANDROID_RE_MCP_MAX_OUTPUT_LINES, default 200); the buffer holds
        # the rest and the report says how much is still queued.
        cap = output_cap()
        clamped = bool(cap and lines_wanted > cap)
        if clamped:
            lines_wanted = cap
        lines: list[str] = []
        while len(lines) < lines_wanted:
            try:
                lines.append(self._logcat_queue.get_nowait())
            except queue.Empty:
                break
        out: dict = {"lines": lines, "count": len(lines)}
        if clamped:
            out["truncated"] = True
            out["buffered"] = self._logcat_queue.qsize()
            out["hint"] = (
                f"Request exceeded the {cap}-line output cap and was truncated "
                f"to {cap}. Narrow the capture with the adb_logcat_start filter, "
                "or raise ANDROID_RE_MCP_MAX_OUTPUT_LINES."
            )
        return {
            "status": "ok",
            "tool": "adb",
            "output": out,
        }

    # ── adb_logcat_stop ────────────────────────────────────────────────────

    def adb_logcat_stop(self, args: dict) -> dict:  # noqa: ARG002
        self._logcat_running = False
        if self._logcat_proc:
            try:
                self._logcat_proc.terminate()
                self._logcat_proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    self._logcat_proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            self._logcat_proc = None

        # Drain remaining buffer
        remaining: list[str] = []
        while True:
            try:
                remaining.append(self._logcat_queue.get_nowait())
            except queue.Empty:
                break

        out: dict = {"logcat_stopped": True, "remaining_lines": remaining}
        # E-PY-15: cap the final buffer too — lines beyond the cap are
        # dropped (unrecoverable once capture stops), so the report counts
        # them honestly instead of flooding the model context.
        cap = output_cap()
        if cap and len(remaining) > cap:
            dropped = len(remaining) - cap
            out["remaining_lines"] = remaining[:cap]
            out["remaining_count"] = len(remaining)
            out["dropped"] = dropped
            out["truncated"] = True
            out["hint"] = (
                f"Final buffer exceeded the {cap}-line output cap; {dropped} lines "
                "dropped (unrecoverable after stop). Call adb_logcat_read before "
                "stopping next time."
            )
        return {
            "status": "ok",
            "tool": "adb",
            "output": out,
        }

    # ── hermes_decode ─────────────────────────────────────────────────────

    def hermes_decode(self, args: dict) -> dict:
        """Decode a Hermes bytecode bundle (.hbc) from a React Native APK.

        React Native apps ship with a pre-compiled Hermes bytecode file
        (typically assets/index.android.bundle or similar). This tool
        extracts and decompiles it.

        Strategy:
          1. Extract the .bundle file from the APK
          2. Run hermes-decomp (the Rust HBC 40-99 CLI) to produce readable JS
          3. Fall back to hbc-decompiler (the pip `hermes-dec` package's
             console script)
          4. Fall back to hbctool disassembly

        Args:
            apk_path:     path to the APK
            bundle_path:  explicit path to a .bundle/.hbc file (alternative to apk_path)
            output_dir:   where to write the decompiled JS (optional)
            function:     target one Hermes function ID (hermes-decomp only; exclusive with modules)
            modules:      target Metro module IDs/ranges like "100-150,200" (hermes-decomp only; exclusive with function)
        """
        apk_path = args.get("apk_path", "")
        bundle_path_arg = args.get("bundle_path", "")
        output_dir = args.get("output_dir", "")
        function = args.get("function")
        modules = args.get("modules")

        function_id: Optional[int] = None
        if function is not None:
            function_id, error = _parse_int_arg(function, "function", 0, 4294967295)
            if error:
                return {"status": "error", "tool": "hermes_decode", "error": error}
        if modules is not None:
            if not isinstance(modules, str) or not _MODULES_RE.fullmatch(modules):
                return {
                    "status": "error", "tool": "hermes_decode",
                    "error": "'modules' must be comma-separated Metro module IDs/ranges like '100-150,200'",
                }
        if function_id is not None and modules is not None:
            return {
                "status": "error", "tool": "hermes_decode",
                "error": "'function' and 'modules' are mutually exclusive",
            }
        selector = function_id is not None or modules is not None

        bundle_file: Optional[Path] = None

        # 1. Locate the bundle file
        if bundle_path_arg and Path(bundle_path_arg).exists():
            bundle_file = Path(bundle_path_arg)
        elif apk_path and Path(apk_path).exists():
            bundle_file = self._extract_hermes_bundle(Path(apk_path))
            if bundle_file is None:
                return {
                    "status": "error",
                    "tool": "hermes_decode",
                    "error": (
                        "No Hermes .bundle file found in APK. "
                        "Is this a React Native + Hermes app?"
                    ),
                    "hint": (
                        "Run apk_identify() first to confirm React Native framework. "
                        "The bundle is usually in assets/index.android.bundle."
                    ),
                }
        else:
            return {"status": "error", "tool": "hermes_decode",
                    "error": "Provide apk_path or bundle_path"}

        try:
            with open(bundle_file, "rb") as fh:
                head = fh.read(2048)
        except OSError:
            head = b""
        kind, bytecode_version = self._bundle_kind(head)
        if kind == "text":
            # React Native without Hermes (JSC) ships its JavaScript as is: nothing to decode
            return {
                "status": "error",
                "tool": "hermes_decode",
                "error": f"'{bundle_file.name}' is not Hermes bytecode: it is plain text, so this app ships its JavaScript uncompiled",
                "hint": "A plain JavaScript bundle needs no decoding: read it as text (a JS formatter helps if it is minified).",
                "bundle_found_at": str(bundle_file),
            }

        out_dir = Path(output_dir) if output_dir else bundle_file.parent / "hermes_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        suffix = f"_f{function_id}" if function_id is not None else ("_modules" if modules is not None else "")
        out_js = out_dir / f"{bundle_file.stem}{suffix}_decoded.js"

        # F-60: a found-but-failing decoder is not a missing decoder. Each
        # attempt is recorded so a bundle no decoder can read answers with
        # the actual failures instead of the "Neither found" lie.
        failures: list[str] = []

        # 2. Prefer the Rust hermes-decomp CLI (HBC 40-99, MIT). --no-cache
        #    keeps it from writing a <bundle>.hdcache next to the input.
        hermes_decomp = find_cli("hermes-decomp")
        if selector and not hermes_decomp:
            return {
                "status": "missing_tool",
                "tool": "hermes_decode",
                "error": "hermes-decomp is required for 'function' or 'modules' selection, but it is not on PATH",
                "hint": ("Install hermes-decomp from https://github.com/SymbioticSec/hermes-decomp "
                         "(v99 fix: https://github.com/FlyPhantomFly/hermes-decomp); the "
                         "hbc-decompiler and hbctool fallbacks only decode whole bundles."),
                "bundle_found_at": str(bundle_file),
            }
        if hermes_decomp:
            try:
                command = [hermes_decomp, "decompile", str(bundle_file)]
                if function_id is not None:
                    command += ["--function", str(function_id)]
                elif modules is not None:
                    command += ["--modules", modules]
                command += ["-o", str(out_js), "--no-cache"]
                # only a file this run writes counts: an earlier run's output must not pass
                before = snapshot_dir(out_dir)
                proc = subprocess.run(
                    command,
                    capture_output=True, text=True, errors="replace", timeout=_HERMES_DECOMP_TIMEOUT,
                    stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0 and out_js.exists() and is_fresh(out_js, before):
                    result = self._hermes_success(bundle_file, out_js, out_dir, "hermes-decomp", proc)
                    if function_id is not None:
                        result["output"]["function"] = function_id
                    elif modules is not None:
                        result["output"]["modules"] = modules
                    return result
                if proc.returncode != 0:
                    tail = (proc.stderr or "").strip()[-300:]
                    failures.append(f"hermes-decomp exit {proc.returncode}"
                                    + (f": {tail}" if tail else " (no stderr)"))
                else:
                    failures.append("hermes-decomp exit 0 but wrote no output file")
            except Exception as exc:  # noqa: BLE001  # timeout / spawn failure
                failures.append(f"hermes-decomp {type(exc).__name__}: {exc}")

        if selector:
            result = {
                "status": "error",
                "tool": "hermes_decode",
                "error": ("hermes-decomp could not decode the selected "
                          + ("function" if function_id is not None else "modules")
                          + " — " + "; ".join(failures)),
                "hint": ("hermes-decomp is required for 'function'/'modules' selection; check the "
                         "selector and the bundle (the fallback decoders cannot target functions or modules)."),
                "bundle_found_at": str(bundle_file),
            }
            if bytecode_version is not None:
                result["hermes_bytecode_version"] = bytecode_version
            return result

        # 3. Try hbc-decompiler (the pip `hermes-dec` package's console script;
        #    that package installs hbc-decompiler, hbc-disassembler and
        #    hbc-file-parser — no binary named `hermes-dec`, so resolving that
        #    name never found anything)
        hbc_decompiler = find_cli("hbc-decompiler")
        if hbc_decompiler:
            try:
                before = snapshot_dir(out_dir)
                proc = subprocess.run(
                    [hbc_decompiler, str(bundle_file), str(out_js)],
                    capture_output=True, text=True, errors="replace", timeout=120,
                           stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0 and out_js.exists() and is_fresh(out_js, before):
                    return self._hermes_success(bundle_file, out_js, out_dir, "hbc-decompiler", proc)
                # hbc-decompiler writes the decompiled JS to its output
                # argument; a run whose file is missing fails even on a
                # clean exit (1.10.0 treated ANY non-empty stdout as a
                # decode — the stdout is diagnostics, not a decode)
                tail = (proc.stderr or "").strip()[-300:]
                if proc.returncode == 0:
                    failures.append("hbc-decompiler exit 0 but wrote no output file")
                else:
                    failures.append(f"hbc-decompiler exit {proc.returncode}"
                                    + (f": {tail}" if tail else " (no stderr)"))
            except Exception as exc:  # noqa: BLE001  # timeout / spawn failure
                failures.append(f"hbc-decompiler {type(exc).__name__}: {exc}")

        # 4. Try hbctool (pip hbctool; npm installs a same-named tool)
        hbctool_cli = find_cli("hbctool")
        if hbctool_cli:
            try:
                proc = subprocess.run(
                    [hbctool_cli, "disasm", str(bundle_file), str(out_dir / "hbc_disasm")],
                    capture_output=True, text=True, errors="replace", timeout=120,
                           stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0:
                    return {
                        "status": "ok",
                        "tool": "hermes_decode",
                        "output": {
                            "bundle_file": str(bundle_file),
                            "output_dir": str(out_dir / "hbc_disasm"),
                            "decoder": "hbctool",
                            "note": "hbctool produces assembly-level output. For JS-level, install hermes-decomp (preferred) or hermes-dec (hbc-decompiler).",
                        },
                    }
                tail = (proc.stderr or "").strip()[-300:]
                failures.append(f"hbctool exit {proc.returncode}"
                                + (f": {tail}" if tail else " (no stderr)"))
            except Exception as exc:  # noqa: BLE001  # timeout / spawn failure
                failures.append(f"hbctool {type(exc).__name__}: {exc}")

        if failures:
            # F-66: the decoders that ran are installed, so "pip install" for them is the wrong advice
            hint = ("The decoder that ran failed on this bundle: it may be truncated or damaged, or use a "
                    "Hermes bytecode version the decoder does not support"
                    + (" (see hermes_bytecode_version)." if bytecode_version is not None else "."))
            absent: list[str] = []
            if not hermes_decomp:
                absent.append(
                    "hermes-decomp    # preferred — Rust HBC 40-99 decompiler; build from "
                    "https://github.com/SymbioticSec/hermes-decomp "
                    "(v99 fix: https://github.com/FlyPhantomFly/hermes-decomp)")
            absent.extend(
                f"pip install {pkg}    # {what}" for found, pkg, what in (
                    (hbc_decompiler, "hermes-dec", "installs hbc-decompiler, outputs readable JS"),
                    (hbctool_cli, "hbctool", "outputs HBC assembly")) if not found)
            if absent:
                hint += " Not installed, and worth trying as well:\n" + "\n".join(absent)
            result = {
                "status": "error",
                "tool": "hermes_decode",
                "error": ("The Hermes bundle was found but no decoder could "
                          "read it — " + "; ".join(failures)),
                "hint": hint,
                "bundle_found_at": str(bundle_file),
            }
            if bytecode_version is not None:
                result["hermes_bytecode_version"] = bytecode_version
            return result

        return {
            "status": "missing_tool",
            "tool": "hermes_decode",
            "error": "No Hermes decoder found: hermes-decomp, hbc-decompiler (pip hermes-dec) and hbctool are not installed",
            "hint": (
                "hermes-decomp    # preferred — Rust HBC 40-99 decompiler, outputs readable JS; "
                "build from https://github.com/SymbioticSec/hermes-decomp "
                "(v99 fix: https://github.com/FlyPhantomFly/hermes-decomp)\n"
                "pip install hermes-dec    # installs hbc-decompiler, outputs readable JS\n"
                "pip install hbctool       # alternative — outputs HBC assembly"
            ),
            "bundle_found_at": str(bundle_file),
        }

    # React Native's JSBundleType.cpp: a Hermes bytecode file starts with this 8-byte magic (little-endian
    # in the file), and a Metro HBC bundle with its own 4-byte one
    _HERMES_MAGIC = bytes.fromhex("c6 1f bc 03 c1 03 19 1f")  # 0x1F1903C103BC1FC6
    _METRO_HBC_MAGIC = bytes.fromhex("c3 c3 e7 ff")  # 0xFFE7C3C3

    @classmethod
    def _bundle_kind(cls, head: bytes) -> tuple[str, Optional[int]]:
        """``(kind, bytecode_version)`` from the first bytes of a bundle.

        kind is "hermes" (bytecode, version read from the header), "metro-hbc", "text" (no NUL in the
        first bytes and they decode as UTF-8: a plain JavaScript bundle) or "unknown".
        """
        if head.startswith(cls._HERMES_MAGIC):
            version = int.from_bytes(head[8:12], "little") if len(head) >= 12 else None
            return "hermes", version
        if head.startswith(cls._METRO_HBC_MAGIC):
            return "metro-hbc", None
        sample = head[:2048]
        if sample and b"\x00" not in sample:
            try:
                sample.decode("utf-8")
            except UnicodeDecodeError as exc:
                if exc.start < len(sample) - 3:  # a character cut by the slice is fine, anything else is not text
                    return "unknown", None
            return "text", None
        return "unknown", None

    def _extract_hermes_bundle(self, apk_path: Path) -> Optional[Path]:
        """Extract the Hermes .bundle file from an APK into a private scratch folder."""
        bundle_candidates = [
            "assets/index.android.bundle",
            "assets/index.bundle",
        ]
        try:
            with zipfile.ZipFile(str(apk_path)) as zf:
                names = zf.namelist()
                # Explicit candidates first
                for candidate in bundle_candidates:
                    if candidate in names:
                        data = _read_entry(zf, zf.getinfo(candidate), entry_cap_mb())
                        if data is None:
                            continue
                        dst = scratch_dir("hermes") / Path(candidate).name
                        dst.write_bytes(data)
                        return dst
                # Fallback: any .bundle or .hbc in assets
                for name in names:
                    if name.startswith("assets/") and (
                        name.endswith(".bundle") or name.endswith(".hbc")
                    ):
                        data = _read_entry(zf, zf.getinfo(name), entry_cap_mb())
                        if data is None:
                            continue
                        dst = scratch_dir("hermes") / Path(name).name
                        dst.write_bytes(data)
                        return dst
        except Exception:  # noqa: BLE001
            pass
        return None

    def _hermes_success(self, bundle: Path, out_js: Path, out_dir: Path,
                        decoder: str, proc: subprocess.CompletedProcess) -> dict:
        size = out_js.stat().st_size if out_js.exists() else 0
        return {
            "status": "ok",
            "tool": "hermes_decode",
            "output": {
                "bundle_file": str(bundle),
                "decoded_js": str(out_js),
                "output_dir": str(out_dir),
                "size_bytes": size,
                "decoder": decoder,
                "note": (
                    "Decoded JS is minified/obfuscated. "
                    "Use search_strings() or find_urls() on the output file for recon."
                ),
            },
        }

    # ── scrcpy_start ──────────────────────────────────────────────────────

    def scrcpy_start(self, args: dict) -> dict:
        """Start scrcpy to mirror the device screen on the host.

        scrcpy (https://github.com/Genymobile/scrcpy) provides real-time
        screen mirroring with optional recording. Useful for UI testing,
        verifying SSL bypass visually, and reproducing security flows.

        Args:
            serial:       device serial (optional, auto-selects if only one device)
            bitrate:      video bitrate in Mbps (default 4)
            max_fps:      max framerate (default 30)
            record_file:  path to record a .mp4 (optional)
            no_display:   if true, run headless (record only)
        """
        if not find_cli("scrcpy"):
            return {
                "status": "missing_tool",
                "tool": "scrcpy",
                "error": "scrcpy not found",
                "hint": (
                    "Windows: choco install scrcpy  OR  scoop install scrcpy\n"
                    "macOS:   brew install scrcpy\n"
                    "Linux:   sudo apt install scrcpy  OR  snap install scrcpy"
                ),
            }

        serial = args.get("serial", "")
        bitrate = int(args.get("bitrate", 4))
        max_fps = int(args.get("max_fps", 30))
        record_file = args.get("record_file", "")
        no_display = bool(args.get("no_display", False))

        cmd = [find_cli("scrcpy") or "scrcpy", f"--video-bit-rate={bitrate}M", f"--max-fps={max_fps}"]
        if serial:
            cmd += ["--serial", serial]
        if record_file:
            cmd += ["--record", record_file]
        if no_display:
            cmd += ["--no-display"]

        try:
            # Launch scrcpy as a detached background process
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
            )
            return {
                "status": "ok",
                "tool": "scrcpy",
                "output": {
                    "launched": True,
                    "pid": proc.pid,
                    "serial": serial or "(auto)",
                    "bitrate_mbps": bitrate,
                    "max_fps": max_fps,
                    "record_file": record_file or None,
                    "note": "scrcpy is running in the background; terminate the returned PID when done.",
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "scrcpy", "error": str(exc)}

    # ── scrcpy_screenshot ─────────────────────────────────────────────────

    def scrcpy_screenshot(self, args: dict) -> dict:
        """Capture a screenshot from the device via adb screencap.

        Does NOT require scrcpy — uses `adb exec-out screencap -p`.
        Returns the path of the saved PNG file.

        Args:
            output_path:  local path to save PNG (optional, defaults to a private scratch folder)
            serial:       device serial (optional)
        """
        if not _check_adb():
            return _missing_adb()

        output_path = args.get("output_path",
                               str(scratch_dir("screenshots") / f"screenshot_{int(time.time())}.png"))
        serial = args.get("serial", "")

        cmd = [find_cli("adb") or "adb"]
        if serial:
            cmd += ["-s", serial]
        cmd += ["exec-out", "screencap", "-p"]

        try:
            result = subprocess.run(cmd, capture_output=True, timeout=15, stdin=subprocess.DEVNULL)
            if result.returncode != 0:
                return {
                    "status": "error",
                    "tool": "scrcpy_screenshot",
                    "error": result.stderr.decode("utf-8", errors="ignore"),
                }

            # adb exec-out screencap -p returns raw PNG bytes
            png_bytes = result.stdout
            if not png_bytes or png_bytes[:4] != b"\x89PNG":
                # On Windows, adb may add \r to line endings; strip them
                png_bytes = png_bytes.replace(b"\r\n", b"\n")

            if not png_bytes or png_bytes[:4] != b"\x89PNG":
                return {
                    "status": "error",
                    "tool": "scrcpy_screenshot",
                    "error": "Received data is not a valid PNG. Try scrcpy_start() + manual screenshot instead.",
                    "hint": "Some devices need: adb shell screencap /sdcard/sc.png && adb pull /sdcard/sc.png",
                }

            Path(output_path).write_bytes(png_bytes)
            return {
                "status": "ok",
                "tool": "scrcpy_screenshot",
                "output": {
                    "screenshot_path": output_path,
                    "size_bytes": len(png_bytes),
                    "note": "Open the PNG to review the current UI state of the device.",
                },
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "scrcpy_screenshot", "error": "adb screencap timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "scrcpy_screenshot", "error": str(exc)}

    # ── UI dump + UI control ──────────────────────────────────────────────

    def _cleanup_uiautomator_sync(self, serial: Optional[str]) -> None:
        """Best-effort device-side cleanup of a killed/lost uiautomator dump."""
        try:
            _adb("shell", "pkill", "-x", "uiautomator", serial=serial,
                 timeout=_UI_CLEANUP_TIMEOUT)
        except Exception:  # noqa: BLE001 — cleanup must never mask the timeout
            pass

    async def _cleanup_uiautomator_async(self, serial: Optional[str]) -> None:
        """Best-effort async device cleanup, shielded from cancellation."""
        with _shielded_cleanup():
            try:
                await _adb_async("shell", "pkill", "-x", "uiautomator", serial=serial,
                                 timeout=_UI_CLEANUP_TIMEOUT)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _timeout_dump_result(tool: str, timeout_s: float) -> dict:
        return _ui_error(
            tool,
            (
                f"uiautomator dump exceeded the remaining {timeout_s:g}s deadline, "
                "was killed, and device-side uiautomator cleanup was attempted "
                "(reason=timeout_dump_killed)"
            ),
            reason="timeout_dump_killed",
        )

    @staticmethod
    def _deadline_result(tool: str) -> dict:
        return _ui_error(
            tool,
            "deadline reached before starting the next UI dump "
            "(reason=timeout_condition)",
            reason="timeout_condition",
        )

    @staticmethod
    def _resident_timeout_result(tool: str, timeout_s: float) -> dict:
        return _ui_error(
            tool,
            (
                f"resident UI dump exceeded the remaining {timeout_s:g}s deadline, "
                "was aborted, the resident service was reset, and device-side "
                "cleanup was attempted (reason=timeout_dump_killed)"
            ),
            reason="timeout_dump_killed",
        )

    # ── Resident UI Automator service ────────────────────────────────────

    @staticmethod
    def _ui_service_key(serial: Optional[str]) -> str:
        return serial or ""

    def _ui_service_dispose_sync(self, serial: Optional[str], record: dict, *,
                                 shutdown: bool = True) -> None:
        """Best-effort shutdown of one resident service record and its forward."""
        port = record.get("port")
        pid = record.get("pid")
        stopped = False
        if shutdown and port:
            status, _headers, _body, error = _http_get_sync(
                port, "/shutdown", _UI_SERVICE_SHUTDOWN_TIMEOUT, record.get("token"),
            )
            stopped = not error and status == 200
        if shutdown and pid and not stopped:
            try:
                _adb("shell", "kill", str(pid), serial=serial,
                     timeout=_UI_SERVICE_CLEANUP_TIMEOUT)
            except Exception:  # noqa: BLE001 — cleanup is best-effort
                pass
        if port:
            try:
                _adb("forward", "--remove", f"tcp:{port}", serial=serial,
                     timeout=_UI_SERVICE_CLEANUP_TIMEOUT)
            except Exception:  # noqa: BLE001
                pass
        key = self._ui_service_key(serial)
        current = self._ui_services.get(key)
        if current is record or (current is not None and current.get("port") == port):
            self._ui_services.pop(key, None)

    async def _ui_service_dispose_async(self, serial: Optional[str], record: dict, *,
                                        shutdown: bool = True) -> None:
        with _shielded_cleanup():
            port = record.get("port")
            pid = record.get("pid")
            stopped = False
            if shutdown and port:
                status, _headers, _body, error = await _http_get_async(
                    port, "/shutdown", _UI_SERVICE_SHUTDOWN_TIMEOUT, record.get("token"),
                )
                stopped = not error and status == 200
            if shutdown and pid and not stopped:
                try:
                    await _adb_async("shell", "kill", str(pid), serial=serial,
                                     timeout=_UI_SERVICE_CLEANUP_TIMEOUT)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001
                    pass
            if port:
                try:
                    await _adb_async("forward", "--remove", f"tcp:{port}", serial=serial,
                                     timeout=_UI_SERVICE_CLEANUP_TIMEOUT)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001
                    pass
            key = self._ui_service_key(serial)
            current = self._ui_services.get(key)
            if current is record or (current is not None and current.get("port") == port):
                self._ui_services.pop(key, None)

    def shutdown_ui_services(self) -> None:
        """Shut down every lazily started resident UI service and its forward."""
        with self._sync_ui_lock:
            records = list(self._ui_services.items())
            self._ui_services.clear()
            for key, record in records:
                serial = record.get("serial")
                if serial is None and key:
                    serial = key
                self._ui_service_dispose_sync(serial, record, shutdown=True)

    def _ui_service_health_sync(self, port: int, timeout: float, token: str) -> bool:
        status, headers, body, error = _http_get_sync(port, "/health", timeout, token)
        return _service_health_ok(status, headers, body, error)

    async def _ui_service_health_async(self, port: int, timeout: float, token: str) -> bool:
        status, headers, body, error = await _http_get_async(port, "/health", timeout, token)
        return _service_health_ok(status, headers, body, error)

    def _ui_service_start_sync(self, serial: Optional[str], tool: str,
                               deadline: float) -> tuple[Optional[dict], Optional[dict]]:
        if not _UI_SERVICE_JAR_PATH.is_file():
            return None, None
        partial: dict = {"serial": serial, "port": None, "pid": None, "started": None,
                         "token": secrets.token_hex(16)}
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, self._deadline_result(tool)
            prepared = _adb("shell", _UI_SERVICE_PREPARE, serial=serial, timeout=remaining)
            if prepared.returncode != 0:
                return None, None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, self._deadline_result(tool)
            pushed = _adb("push", str(_UI_SERVICE_JAR_PATH), _UI_SERVICE_DEVICE_JAR,
                          serial=serial, timeout=remaining)
            if pushed.returncode != 0:
                return None, None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, self._deadline_result(tool)
            forwarded = _adb("forward", "tcp:0", f"tcp:{_UI_SERVICE_PORT}",
                             serial=serial, timeout=remaining)
            port = (_parse_forward_port(forwarded.stdout)
                    if forwarded.returncode == 0 else None)
            if port is None:
                return None, None
            partial["port"] = port
            partial["started"] = time.monotonic()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._ui_service_dispose_sync(serial, partial, shutdown=False)
                return None, self._deadline_result(tool)
            launched = _adb("shell", _ui_service_launch(partial["token"]), serial=serial,
                            timeout=remaining)
            partial["pid"] = _parse_pid(launched.stdout)
            if launched.returncode != 0:
                self._ui_service_dispose_sync(serial, partial, shutdown=True)
                return None, None
            poll_end = min(deadline, time.monotonic() + _UI_SERVICE_START_TIMEOUT)
            while True:
                now = time.monotonic()
                if now >= deadline:
                    self._ui_service_dispose_sync(serial, partial, shutdown=True)
                    return None, self._deadline_result(tool)
                if now >= poll_end:
                    break
                health_timeout = max(0.05, min(poll_end, deadline) - now)
                if self._ui_service_health_sync(port, min(health_timeout,
                                                          _UI_SERVICE_HEALTH_TIMEOUT),
                                                partial["token"]):
                    return partial, None
                remaining = min(poll_end, deadline) - time.monotonic()
                if remaining > 0:
                    time.sleep(min(_UI_SERVICE_POLL_INTERVAL, remaining))
            self._ui_service_dispose_sync(serial, partial, shutdown=True)
            return None, None
        except subprocess.TimeoutExpired:
            if partial.get("port"):
                self._ui_service_dispose_sync(serial, partial, shutdown=True)
            if time.monotonic() >= deadline:
                return None, self._deadline_result(tool)
            return None, None
        except Exception:  # noqa: BLE001 — startup failure falls back to one-shot
            if partial.get("port"):
                self._ui_service_dispose_sync(serial, partial, shutdown=True)
            return None, None

    async def _ui_service_start_async(
        self, serial: Optional[str], tool: str, deadline: float,
    ) -> tuple[Optional[dict], Optional[dict]]:
        if not _UI_SERVICE_JAR_PATH.is_file():
            return None, None
        partial: dict = {"serial": serial, "port": None, "pid": None, "started": None,
                         "token": secrets.token_hex(16)}
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, self._deadline_result(tool)
            prepared = await _adb_async("shell", _UI_SERVICE_PREPARE, serial=serial,
                                        timeout=remaining)
            if prepared.returncode != 0:
                return None, None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, self._deadline_result(tool)
            pushed = await _adb_async("push", str(_UI_SERVICE_JAR_PATH),
                                      _UI_SERVICE_DEVICE_JAR, serial=serial,
                                      timeout=remaining)
            if pushed.returncode != 0:
                return None, None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, self._deadline_result(tool)
            forwarded = await _adb_async("forward", "tcp:0", f"tcp:{_UI_SERVICE_PORT}",
                                         serial=serial, timeout=remaining)
            port = (_parse_forward_port(forwarded.stdout)
                    if forwarded.returncode == 0 else None)
            if port is None:
                return None, None
            partial["port"] = port
            partial["started"] = time.monotonic()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                await self._ui_service_dispose_async(serial, partial, shutdown=False)
                return None, self._deadline_result(tool)
            launched = await _adb_async("shell", _ui_service_launch(partial["token"]),
                                        serial=serial, timeout=remaining)
            partial["pid"] = _parse_pid(launched.stdout)
            if launched.returncode != 0:
                await self._ui_service_dispose_async(serial, partial, shutdown=True)
                return None, None
            poll_end = min(deadline, time.monotonic() + _UI_SERVICE_START_TIMEOUT)
            while True:
                now = time.monotonic()
                if now >= deadline:
                    await self._ui_service_dispose_async(serial, partial, shutdown=True)
                    return None, self._deadline_result(tool)
                if now >= poll_end:
                    break
                health_timeout = max(0.05, min(poll_end, deadline) - now)
                if await self._ui_service_health_async(
                    port, min(health_timeout, _UI_SERVICE_HEALTH_TIMEOUT), partial["token"],
                ):
                    return partial, None
                remaining = min(poll_end, deadline) - time.monotonic()
                if remaining > 0:
                    await asyncio.sleep(min(_UI_SERVICE_POLL_INTERVAL, remaining))
            await self._ui_service_dispose_async(serial, partial, shutdown=True)
            return None, None
        except asyncio.CancelledError:
            if partial.get("port"):
                try:
                    await self._ui_service_dispose_async(serial, partial, shutdown=True)
                except BaseException:  # noqa: BLE001 — cancellation wins
                    pass
            raise
        except asyncio.TimeoutError:
            if partial.get("port"):
                try:
                    await self._ui_service_dispose_async(serial, partial, shutdown=True)
                except Exception:  # noqa: BLE001
                    pass
            if time.monotonic() >= deadline:
                return None, self._deadline_result(tool)
            return None, None
        except Exception:  # noqa: BLE001
            if partial.get("port"):
                try:
                    await self._ui_service_dispose_async(serial, partial, shutdown=True)
                except Exception:  # noqa: BLE001
                    pass
            return None, None

    def _ui_service_dump_sync(self, serial: Optional[str], record: dict, tool: str,
                              deadline: float) -> tuple[Optional[str], Optional[dict]]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, self._deadline_result(tool)
        status, headers, body, error = _http_get_sync(record["port"], "/dump", remaining,
                                                     record.get("token"))
        if error:
            if error == "timed out" or time.monotonic() >= deadline:
                return None, self._resident_timeout_result(tool, remaining)
            return None, None
        if status != 200:
            return None, None
        xml = _ui_xml_text(body.decode("utf-8", "replace"))
        if not xml:
            return None, None
        return xml, None

    async def _ui_service_dump_async(
        self, serial: Optional[str], record: dict, tool: str, deadline: float,
    ) -> tuple[Optional[str], Optional[dict]]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, self._deadline_result(tool)
        status, headers, body, error = await _http_get_async(
            record["port"], "/dump", remaining, record.get("token"),
        )
        if error:
            if error == "timed out" or time.monotonic() >= deadline:
                return None, self._resident_timeout_result(tool, remaining)
            return None, None
        if status != 200:
            return None, None
        xml = _ui_xml_text(body.decode("utf-8", "replace"))
        if not xml:
            return None, None
        return xml, None

    def _resident_dump_sync(self, serial: Optional[str], tool: str,
                            deadline: float) -> tuple[Optional[str], Optional[dict]]:
        key = self._ui_service_key(serial)
        record = self._ui_services.get(key)
        if record is not None:
            xml, error = self._ui_service_dump_sync(serial, record, tool, deadline)
            if xml is not None:
                return xml, None
            self._ui_services.pop(key, None)
            self._ui_service_dispose_sync(serial, record, shutdown=True)
            if error is not None:
                self._cleanup_uiautomator_sync(serial)
                return None, error
        record, error = self._ui_service_start_sync(serial, tool, deadline)
        if error is not None:
            return None, error
        if record is None:
            return None, None
        self._ui_services[key] = record
        xml, error = self._ui_service_dump_sync(serial, record, tool, deadline)
        if xml is not None:
            return xml, None
        self._ui_services.pop(key, None)
        self._ui_service_dispose_sync(serial, record, shutdown=True)
        if error is not None:
            self._cleanup_uiautomator_sync(serial)
            return None, error
        return None, None

    async def _resident_dump_async(
        self, serial: Optional[str], tool: str, deadline: float,
    ) -> tuple[Optional[str], Optional[dict]]:
        key = self._ui_service_key(serial)
        record = self._ui_services.get(key)
        if record is not None:
            try:
                xml, error = await self._ui_service_dump_async(
                    serial, record, tool, deadline,
                )
            except asyncio.CancelledError:
                self._ui_services.pop(key, None)
                await self._ui_service_dispose_async(serial, record, shutdown=True)
                raise
            if xml is not None:
                return xml, None
            self._ui_services.pop(key, None)
            await self._ui_service_dispose_async(serial, record, shutdown=True)
            if error is not None:
                await self._cleanup_uiautomator_async(serial)
                return None, error
        record, error = await self._ui_service_start_async(serial, tool, deadline)
        if error is not None:
            return None, error
        if record is None:
            return None, None
        self._ui_services[key] = record
        try:
            xml, error = await self._ui_service_dump_async(
                serial, record, tool, deadline,
            )
        except asyncio.CancelledError:
            self._ui_services.pop(key, None)
            await self._ui_service_dispose_async(serial, record, shutdown=True)
            raise
        if xml is not None:
            return xml, None
        self._ui_services.pop(key, None)
        await self._ui_service_dispose_async(serial, record, shutdown=True)
        if error is not None:
            await self._cleanup_uiautomator_async(serial)
            return None, error
        return None, None

    def _dump_ui(self, serial: Optional[str], tool: str, *,
                 timeout: float = _TIMEOUT,
                 deadline: Optional[float] = None) -> dict:
        """Dump and parse the current UI hierarchy for `tool` (sync path).

        When ``[ui] resident_service`` (or the env override) is enabled and the
        resident UI Automator service starts, the hierarchy comes from its
        loopback HTTP endpoint over an adb forward. Startup failure or a
        service error falls back to `adb exec-out uiautomator dump /dev/tty`
        (XML straight to stdout); when the device's uiautomator refuses
        /dev/tty, falls back to the two-step dump-to-file + cat, removing the
        old dump file first and refusing stale output. Every step's subprocess
        timeout is the caller's remaining budget; on expiry the adb process is
        killed and leftover device uiautomator is cleaned.
        """
        if not _check_adb():
            return _missing_adb()
        with self._sync_ui_lock:
            effective_deadline = (
                time.monotonic() + max(0.0, timeout)
                if deadline is None else deadline
            )
            attempt_timeout = max(0.0, effective_deadline - time.monotonic())
            try:
                if ui_resident_service():
                    resident_xml, resident_error = self._resident_dump_sync(
                        serial, tool, effective_deadline,
                    )
                    if resident_error is not None:
                        return resident_error
                    if resident_xml is not None:
                        return _parse_ui_xml(resident_xml, tool)
                remaining = effective_deadline - time.monotonic()
                if remaining <= 0:
                    return self._deadline_result(tool)
                attempt_timeout = remaining
                proc = _adb("exec-out", "uiautomator", "dump", "/dev/tty",
                            serial=serial, timeout=remaining)
                xml_text = _ui_xml_text(proc.stdout)
                if not xml_text:
                    # Older/strict devices: dump to the default file and cat it.
                    # Remove any previous file first so a failed dump can never
                    # return a stale hierarchy from an earlier call.
                    remaining = effective_deadline - time.monotonic()
                    if remaining <= 0:
                        return self._deadline_result(tool)
                    attempt_timeout = remaining
                    _adb("shell", "rm", "-f", "/sdcard/window_dump.xml",
                         serial=serial, timeout=remaining)
                    remaining = effective_deadline - time.monotonic()
                    if remaining <= 0:
                        return self._deadline_result(tool)
                    attempt_timeout = remaining
                    first = _adb("shell", "uiautomator", "dump", serial=serial,
                                 timeout=remaining)
                    dump_text = ((first.stdout or "") + "\n" + (first.stderr or "")).strip()
                    lowered = dump_text.lower()
                    dump_failed = (
                        first.returncode != 0
                        or "error" in lowered
                        or "exception" in lowered
                        or "not found" in lowered
                    )
                    if dump_failed:
                        return _ui_error(
                            tool,
                            "uiautomator dump produced no XML"
                            + (f" (adb: {dump_text[:500]})" if dump_text else ""),
                            reason="ui_dump_failed",
                        )
                    remaining = effective_deadline - time.monotonic()
                    if remaining <= 0:
                        return self._deadline_result(tool)
                    attempt_timeout = remaining
                    second = _adb("shell", "cat", "/sdcard/window_dump.xml",
                                  serial=serial, timeout=remaining)
                    xml_text = _ui_xml_text(second.stdout)
                    if not xml_text:
                        return _ui_error(
                            tool,
                            "uiautomator dump produced no XML"
                            + (f" (adb: {dump_text[:500]})" if dump_text else ""),
                            reason="ui_dump_failed",
                        )
            except subprocess.TimeoutExpired:
                self._cleanup_uiautomator_sync(serial)
                return self._timeout_dump_result(tool, attempt_timeout)
            except Exception as exc:  # noqa: BLE001
                return _ui_error(
                    tool,
                    f"uiautomator dump failed: {type(exc).__name__}: {exc} "
                    "(reason=ui_dump_failed)",
                    reason="ui_dump_failed",
                )
            except BaseException:
                self._cleanup_uiautomator_sync(serial)
                raise
        return _parse_ui_xml(xml_text, tool)

    async def _dump_ui_async(self, serial: Optional[str], tool: str, *,
                             timeout: float = _TIMEOUT,
                             deadline: Optional[float] = None) -> dict:
        """Async UI dump with hard deadline, process kill and device cleanup.

        Uses the resident UI Automator service when enabled (lazy start and
        one-shot fallback on failure). Each adb/HTTP invocation's timeout is
        the exact remaining deadline budget. Timeout kills/aborts immediately
        and runs device-side cleanup; cancellation does the same before
        re-raising.
        """
        if not _check_adb():
            return _missing_adb()
        async with self._ui_guard():
            effective_deadline = (
                time.monotonic() + max(0.0, timeout)
                if deadline is None else deadline
            )
            attempt_timeout = max(0.0, effective_deadline - time.monotonic())
            try:
                if ui_resident_service():
                    resident_xml, resident_error = await self._resident_dump_async(
                        serial, tool, effective_deadline,
                    )
                    if resident_error is not None:
                        return resident_error
                    if resident_xml is not None:
                        return _parse_ui_xml(resident_xml, tool)
                remaining = effective_deadline - time.monotonic()
                if remaining <= 0:
                    return self._deadline_result(tool)
                attempt_timeout = remaining
                proc = await _adb_async("exec-out", "uiautomator", "dump", "/dev/tty",
                                        serial=serial, timeout=remaining)
                xml_text = _ui_xml_text(proc.stdout)
                if not xml_text:
                    remaining = effective_deadline - time.monotonic()
                    if remaining <= 0:
                        return self._deadline_result(tool)
                    attempt_timeout = remaining
                    await _adb_async("shell", "rm", "-f", "/sdcard/window_dump.xml",
                                     serial=serial, timeout=remaining)
                    remaining = effective_deadline - time.monotonic()
                    if remaining <= 0:
                        return self._deadline_result(tool)
                    attempt_timeout = remaining
                    first = await _adb_async("shell", "uiautomator", "dump", serial=serial,
                                             timeout=remaining)
                    dump_text = ((first.stdout or "") + "\n" + (first.stderr or "")).strip()
                    lowered = dump_text.lower()
                    dump_failed = (
                        first.returncode != 0
                        or "error" in lowered
                        or "exception" in lowered
                        or "not found" in lowered
                    )
                    if dump_failed:
                        return _ui_error(
                            tool,
                            "uiautomator dump produced no XML"
                            + (f" (adb: {dump_text[:500]})" if dump_text else ""),
                            reason="ui_dump_failed",
                        )
                    remaining = effective_deadline - time.monotonic()
                    if remaining <= 0:
                        return self._deadline_result(tool)
                    attempt_timeout = remaining
                    second = await _adb_async("shell", "cat", "/sdcard/window_dump.xml",
                                              serial=serial, timeout=remaining)
                    xml_text = _ui_xml_text(second.stdout)
                    if not xml_text:
                        return _ui_error(
                            tool,
                            "uiautomator dump produced no XML"
                            + (f" (adb: {dump_text[:500]})" if dump_text else ""),
                            reason="ui_dump_failed",
                        )
            except asyncio.TimeoutError:
                await self._cleanup_uiautomator_async(serial)
                return self._timeout_dump_result(tool, attempt_timeout)
            except asyncio.CancelledError:
                # Kill already happened in _adb_async; async cleanup is
                # shielded and must finish before cancellation propagates.
                await self._cleanup_uiautomator_async(serial)
                raise
            except Exception as exc:  # noqa: BLE001
                return _ui_error(
                    tool,
                    f"uiautomator dump failed: {type(exc).__name__}: {exc} "
                    "(reason=ui_dump_failed)",
                    reason="ui_dump_failed",
                )
        return _parse_ui_xml(xml_text, tool)

    def adb_ui_dump(self, args: dict) -> dict:
        """Dump the current UI as a structured element list (read-only)."""
        serial = args.get("serial")
        dumped = self._dump_ui(serial, "adb_ui_dump")
        if dumped.get("status") != "ok":
            return dumped
        package = dumped["package"]
        rotation = dumped["rotation"]
        elements = dumped["elements"]

        lines = ["=== Android UI Dump ==="]
        if package:
            lines.append(f"package: {package}" + (f" (rotation {rotation})" if rotation else ""))
        lines.append(f"elements: {len(elements)}")
        shown = elements[:80]
        if shown:
            lines.append("")
            lines.append("--- Elements (text / desc / clickable) ---")
            for el in shown:
                what = f"{el.get('class', 'Node')}  "
                label = el.get("text") or el.get("desc") or ""
                if label:
                    what += f'"{label}"  '
                if el.get("id"):
                    what += f"id={el['id']}  "
                what += f"bounds={el.get('bounds', '')}"
                flags = [k for k in ("clickable", "scrollable", "checked") if el.get(k) == "true"]
                if flags:
                    what += f"  [{','.join(flags)}]"
                lines.append(f"  {what}")
            if len(elements) > len(shown):
                lines.append(f"  … +{len(elements) - len(shown)} more")

        return {
            "status": "ok",
            "tool": "adb_ui_dump",
            "output": {
                "package": package,
                "rotation": rotation,
                "element_count": len(elements),
                "elements": elements,
                "report": "\n".join(lines),
            },
        }

    def _input(self, *tokens: str, serial: Optional[str], tool: str) -> dict:
        """Run `adb shell input <tokens>` and normalise failures."""
        with self._sync_ui_lock:
            try:
                proc = _adb("shell", "input", *tokens, serial=serial, timeout=30)
                if proc.returncode != 0:
                    message = (proc.stderr or proc.stdout or f"adb exited {proc.returncode}").strip()
                    return _ui_error(tool, message, reason="adb_input_failed")
                return {"status": "ok", "tool": tool, "stdout": (proc.stdout or "").strip()}
            except subprocess.TimeoutExpired:
                return _ui_error(tool, "adb input timed out after 30s", reason="adb_input_timeout")
            except Exception as exc:  # noqa: BLE001
                return _ui_error(tool, str(exc), reason="adb_input_failed")

    async def _input_unlocked_async(self, *tokens: str, serial: Optional[str],
                                    tool: str) -> dict:
        try:
            proc = await _adb_async("shell", "input", *tokens, serial=serial, timeout=30)
            if proc.returncode != 0:
                message = (proc.stderr or proc.stdout or f"adb exited {proc.returncode}").strip()
                return _ui_error(tool, message, reason="adb_input_failed")
            return {"status": "ok", "tool": tool, "stdout": (proc.stdout or "").strip()}
        except asyncio.TimeoutError:
            return _ui_error(tool, "adb input timed out after 30s", reason="adb_input_timeout")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            return _ui_error(tool, str(exc), reason="adb_input_failed")

    async def _input_async(self, *tokens: str, serial: Optional[str], tool: str) -> dict:
        """Async counterpart of `_input` (no event-loop blocking)."""
        async with self._ui_guard():
            return await self._input_unlocked_async(
                *tokens, serial=serial, tool=tool,
            )

    def _tap_element(self, element: dict, *, match_count: int,
                     serial: Optional[str], tool: str) -> dict:
        bounds = element.get("bounds")
        parsed = _parse_bounds(bounds)
        if parsed is None:
            return _ui_error(
                tool,
                f"matched element has unusable bounds: {bounds!r}",
                reason="ui_element_bounds_invalid",
                output={"element": element},
            )
        x1, y1, x2, y2 = parsed
        x, y = (x1 + x2) // 2, (y1 + y2) // 2
        result = self._input("tap", str(x), str(y), serial=serial, tool=tool)
        if result.get("status") != "ok":
            return result
        return {
            "status": "ok",
            "tool": tool,
            "output": {
                "x": x,
                "y": y,
                "bounds": bounds,
                "element": element,
                "match_count": match_count,
                "serial": serial or "(auto)",
            },
        }

    def ui_tap(self, args: dict) -> dict:
        """Tap a screen coordinate via `adb shell input tap`."""
        serial = args.get("serial")
        x, error = _parse_int_arg(args.get("x"), "x", 0, UI_COORD_MAX)
        if error:
            return _ui_error("ui_tap", error, reason="invalid_argument")
        y, error = _parse_int_arg(args.get("y"), "y", 0, UI_COORD_MAX)
        if error:
            return _ui_error("ui_tap", error, reason="invalid_argument")
        result = self._input("tap", str(x), str(y), serial=serial, tool="ui_tap")
        if result.get("status") != "ok":
            return result
        return {
            "status": "ok",
            "tool": "ui_tap",
            "output": {"x": x, "y": y, "serial": serial or "(auto)"},
        }

    def ui_swipe(self, args: dict) -> dict:
        """Swipe between two screen coordinates via `adb shell input swipe`."""
        serial = args.get("serial")
        x1, error = _parse_int_arg(args.get("x1"), "x1", 0, UI_COORD_MAX)
        if error:
            return _ui_error("ui_swipe", error, reason="invalid_argument")
        y1, error = _parse_int_arg(args.get("y1"), "y1", 0, UI_COORD_MAX)
        if error:
            return _ui_error("ui_swipe", error, reason="invalid_argument")
        x2, error = _parse_int_arg(args.get("x2"), "x2", 0, UI_COORD_MAX)
        if error:
            return _ui_error("ui_swipe", error, reason="invalid_argument")
        y2, error = _parse_int_arg(args.get("y2"), "y2", 0, UI_COORD_MAX)
        if error:
            return _ui_error("ui_swipe", error, reason="invalid_argument")
        raw_duration = args.get("duration_ms")
        if raw_duration is None:
            raw_duration = 300
        duration_ms, error = _parse_int_arg(raw_duration, "duration_ms", 1, 60000)
        if error:
            return _ui_error("ui_swipe", error, reason="invalid_argument")
        result = self._input(
            "swipe", str(x1), str(y1), str(x2), str(y2), str(duration_ms),
            serial=serial, tool="ui_swipe",
        )
        if result.get("status") != "ok":
            return result
        return {
            "status": "ok",
            "tool": "ui_swipe",
            "output": {
                "x1": x1, "y1": y1, "x2": x2, "y2": y2,
                "duration_ms": duration_ms, "serial": serial or "(auto)",
            },
        }

    @staticmethod
    def _non_ascii_no_fallback(
        tool: str,
        *,
        clipboard_available: bool = False,
        clipboard_probe_error: Optional[str] = None,
        detail: str = "",
        adbkeyboard_available: bool = False,
        adbkeyboard_failure: str = "",
        attempted: Optional[list[str]] = None,
    ) -> dict:
        attempts = list(attempted) if attempted is not None else [
            "adbkeyboard", "clipboard",
        ]
        clean_detail = " ".join(detail.split())[:200]
        clean_adb = " ".join(adbkeyboard_failure.split())[:200]
        if not clipboard_available:
            lowered = detail.lower()
            transport = clipboard_probe_error == "transport"
            not_implemented = (
                clipboard_probe_error == "not_implemented"
                or any(marker in lowered for marker in _CLIPBOARD_UNSUPPORTED_MARKERS)
            )
            if not_implemented:
                why = "cmd clipboard set is not implemented on this Android build"
            elif not detail:
                why = "clipboard probe failed without a response"
            elif clean_detail.lower().startswith("probe failed:"):
                why = f"clipboard {clean_detail}"
            else:
                why = f"clipboard probe failed: {clean_detail}"
            detail_suffix = f": {clean_detail}" if clean_detail else ""
            transport_status = (
                "the clipboard probe could not be completed due to an adb "
                f"transport failure{detail_suffix}"
            )
            failure = f": {clean_adb}" if clean_adb else ""
            if not adbkeyboard_available:
                if transport:
                    message = (
                        "Non-ASCII input requires ADBKeyboard on this device. "
                        "ADBKeyboard is not installed or not enabled, and "
                        f"{transport_status}. Check the adb connection, then "
                        "install and enable ADBKeyboard to enable non-ASCII "
                        "input."
                    )
                    remedy = "check_adb_connection_then_install_adbkeyboard"
                else:
                    message = (
                        "Non-ASCII input requires ADBKeyboard on this device. "
                        "ADBKeyboard is not installed or not enabled, and clipboard-paste is "
                        f"not available ({why}). Install and enable "
                        "ADBKeyboard to enable non-ASCII input."
                    )
                    remedy = "install_adbkeyboard"
            else:
                if transport:
                    message = (
                        "ADBKeyboard is installed but could not type the "
                        f"non-ASCII text{failure}, and {transport_status}. "
                        "Check the adb connection and retry ADBKeyboard."
                    )
                    remedy = "check_adb_connection_then_retry_adbkeyboard"
                else:
                    message = (
                        "ADBKeyboard is installed but could not type the "
                        f"non-ASCII text{failure}, and clipboard-paste is not "
                        f"available ({why}). Retry ADBKeyboard (ensure its IME "
                        "can be enabled and selected) or use a device with "
                        "clipboard support."
                    )
                    remedy = "retry_adbkeyboard"
        else:
            suffix = f" ({clean_detail})" if clean_detail else ""
            if not adbkeyboard_available:
                message = (
                    "Non-ASCII input requires ADBKeyboard on this device. "
                    "ADBKeyboard is not installed or not enabled; clipboard-paste is available but "
                    f"failed{suffix}. Keep an editable field focused and retry, or "
                    "install and enable ADBKeyboard."
                )
            else:
                failure = f": {clean_adb}" if clean_adb else ""
                message = (
                    "ADBKeyboard is installed but could not type the non-ASCII "
                    f"text{failure}; clipboard-paste is available but failed"
                    f"{suffix}. Keep an editable field focused and retry."
                )
            remedy = "focus_editable_field_and_retry"
        extra: dict[str, object] = {
            "attempted": attempts,
            "adbkeyboard_available": bool(adbkeyboard_available),
            "clipboard_available": bool(clipboard_available),
            "remedy": remedy,
        }
        if not clipboard_available and clipboard_probe_error is not None:
            extra["clipboard_probe_error"] = clipboard_probe_error
        return _ui_error(
            tool,
            message,
            reason="non_ascii_no_fallback",
            **extra,
        )

    @staticmethod
    def _adbkeyboard_failure(tool: str, detail: str = "") -> dict:
        suffix = f": {detail}" if detail else ""
        return _ui_error(
            tool,
            "ADBKeyboard is installed but could not type the non-ASCII text "
            f"(switch/broadcast failed){suffix}",
            reason="adbkeyboard_failed",
        )

    @staticmethod
    def _adb_transport_failed(proc) -> bool:
        text = ((proc.stderr or "") + "\n" + (proc.stdout or "")).lower()
        return any(marker in text for marker in _ADB_TRANSPORT_MARKERS)

    @staticmethod
    def _clipboard_marker_failed(proc) -> bool:
        text = ((proc.stderr or "") + "\n" + (proc.stdout or "")).lower()
        return any(marker in text for marker in _CLIPBOARD_UNAVAILABLE_MARKERS)

    @staticmethod
    def _clipboard_unsupported_output(proc) -> bool:
        text = ((proc.stderr or "") + "\n" + (proc.stdout or "")).lower()
        return any(marker in text for marker in _CLIPBOARD_UNSUPPORTED_MARKERS)

    @classmethod
    def _clipboard_failed(cls, proc) -> bool:
        if proc.returncode != 0:
            return True
        # Some Android builds answer exit 0 while printing this (seen live on
        # Android 16, API 36); exit status alone cannot be trusted.
        return cls._clipboard_marker_failed(proc)

    @classmethod
    def _clipboard_probe_outcome(cls, proc) -> tuple[bool, str, bool, Optional[str]]:
        """Decide whether a `cmd clipboard set` probe proves support.

        Returns ``(available, detail, cacheable, probe_error)``. Exit 0 alone
        is not proof: Android 16 exits 0 while printing "No shell command
        implementation.", and an empty/error response is treated as
        unavailable as well. ``probe_error`` distinguishes an unimplemented
        command (``not_implemented``), an adb transport failure
        (``transport``), and any other failed probe (``unknown``).
        """
        stdout_text = (proc.stdout or "").strip()
        stderr_text = (proc.stderr or "").strip()
        combined = "\n".join(part for part in (stdout_text, stderr_text) if part)
        lowered = combined.lower()
        transport = any(
            marker in lowered for marker in _ADB_TRANSPORT_MARKERS
        )
        if proc.returncode != 0:
            detail = combined[:300] or f"adb exited {proc.returncode}"
            if transport:
                return False, detail, False, "transport"
            if any(marker in lowered for marker in _CLIPBOARD_UNSUPPORTED_MARKERS):
                return False, detail, True, "not_implemented"
            return False, detail, True, "unknown"
        if transport:
            return False, combined[:300] or "adb transport failure", False, "transport"
        if not combined:
            return False, "empty response", True, "unknown"
        if any(marker in lowered for marker in _CLIPBOARD_UNSUPPORTED_MARKERS):
            return False, combined[:300], True, "not_implemented"
        if any(marker in lowered for marker in _CLIPBOARD_UNAVAILABLE_MARKERS):
            return False, combined[:300], True, "unknown"
        if not stdout_text or stderr_text:
            return False, combined[:300], True, "unknown"
        return True, "", True, None

    @staticmethod
    def _clipboard_probe_exception_error(exc: BaseException) -> str:
        """Classify an exception raised while running the clipboard probe."""
        if isinstance(
            exc,
            (subprocess.TimeoutExpired, asyncio.TimeoutError, TimeoutError, OSError),
        ):
            return "transport"
        lowered = str(exc).lower()
        markers = _ADB_TRANSPORT_MARKERS + (
            "timeout", "timed out", "connection", "disconnected",
        )
        if any(marker in lowered for marker in markers):
            return "transport"
        return "unknown"

    @staticmethod
    def _clipboard_probe_exception_detail(exc: BaseException) -> str:
        text = str(exc).strip() or type(exc).__name__
        return f"probe failed: {text}"

    @staticmethod
    def _clipboard_serial_key(serial: Optional[str]) -> str:
        """Cache key: explicit serial, else ANDROID_SERIAL, else auto ("")."""
        return serial or os.environ.get("ANDROID_SERIAL", "")

    def _invalidate_clipboard_probe(self, serial: Optional[str]) -> None:
        self._clipboard_probe_cache.pop(self._clipboard_serial_key(serial), None)

    def _clipboard_probe_sync(self, serial: Optional[str]) -> tuple[bool, str, Optional[str]]:
        key = self._clipboard_serial_key(serial)
        cached = self._clipboard_probe_cache.get(key)
        if cached is not None:
            return cached
        try:
            probe = _adb("shell", "cmd", "clipboard", "set", _sh_quote(""),
                         serial=serial, timeout=30)
        except Exception as exc:  # noqa: BLE001 — timeout/transport failure
            self._invalidate_clipboard_probe(serial)
            return (
                False,
                self._clipboard_probe_exception_detail(exc),
                self._clipboard_probe_exception_error(exc),
            )
        available, detail, cacheable, probe_error = self._clipboard_probe_outcome(probe)
        if cacheable:
            self._clipboard_probe_cache[key] = (available, detail, probe_error)
        else:
            self._invalidate_clipboard_probe(serial)
        return available, detail, probe_error

    async def _clipboard_probe_async(self, serial: Optional[str]) -> tuple[bool, str, Optional[str]]:
        key = self._clipboard_serial_key(serial)
        cached = self._clipboard_probe_cache.get(key)
        if cached is not None:
            return cached
        try:
            probe = await _adb_async("shell", "cmd", "clipboard", "set",
                                     _sh_quote(""), serial=serial, timeout=30)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — timeout/transport failure
            self._invalidate_clipboard_probe(serial)
            return (
                False,
                self._clipboard_probe_exception_detail(exc),
                self._clipboard_probe_exception_error(exc),
            )
        available, detail, cacheable, probe_error = self._clipboard_probe_outcome(probe)
        if cacheable:
            self._clipboard_probe_cache[key] = (available, detail, probe_error)
        else:
            self._invalidate_clipboard_probe(serial)
        return available, detail, probe_error

    @staticmethod
    def _clipboard_success(
        text: str, serial: Optional[str], *,
        adbkeyboard_available: bool = False,
    ) -> dict:
        message = (
            "ADBKeyboard could not type the text; used clipboard-paste fallback."
            if adbkeyboard_available
            else "ADBKeyboard is not installed or not enabled; used clipboard-paste fallback."
        )
        output = {
            "text": text,
            "serial": serial or "(auto)",
            "via": "clipboard",
            "clipboard_overwritten": True,
            "message": message,
        }
        if adbkeyboard_available:
            output["adbkeyboard_available"] = True
        return {
            "status": "ok",
            "tool": "ui_text",
            "output": output,
        }

    def _clipboard_type_sync(
        self, text: str, serial: Optional[str], *,
        adbkeyboard_available: bool = False,
        adbkeyboard_failure: str = "",
    ) -> dict:
        fallback_kwargs = {
            "adbkeyboard_available": adbkeyboard_available,
            "adbkeyboard_failure": adbkeyboard_failure,
        }
        available, probe_detail, probe_error = self._clipboard_probe_sync(serial)
        if not available:
            return self._non_ascii_no_fallback(
                "ui_text", clipboard_available=False,
                clipboard_probe_error=probe_error, detail=probe_detail,
                **fallback_kwargs,
            )
        try:
            set_proc = _adb("shell", "cmd", "clipboard", "set", _sh_quote(text),
                            serial=serial, timeout=30)
            if self._clipboard_failed(set_proc):
                detail = ((set_proc.stderr or set_proc.stdout or "")
                          .strip() or f"adb exited {set_proc.returncode}")
                self._invalidate_clipboard_probe(serial)
                unavailable = self._clipboard_unsupported_output(set_proc)
                return self._non_ascii_no_fallback(
                    "ui_text",
                    clipboard_available=not unavailable,
                    clipboard_probe_error="not_implemented" if unavailable else None,
                    detail=f"cmd clipboard set failed: {detail[:300]}",
                    **fallback_kwargs,
                )
            paste = _adb("shell", "input", "keyevent", _CLIPBOARD_PASTE_KEYCODE,
                         serial=serial, timeout=30)
            if paste.returncode != 0:
                detail = ((paste.stderr or paste.stdout or "").strip()
                          or f"adb exited {paste.returncode}")
                self._invalidate_clipboard_probe(serial)
                return self._non_ascii_no_fallback(
                    "ui_text",
                    clipboard_available=True,
                    detail=f"KEYCODE_PASTE failed: {detail[:300]}",
                    **fallback_kwargs,
                )
        except subprocess.TimeoutExpired:
            self._invalidate_clipboard_probe(serial)
            return self._non_ascii_no_fallback(
                "ui_text", clipboard_available=True, detail="adb timed out",
                **fallback_kwargs,
            )
        except Exception as exc:  # noqa: BLE001
            self._invalidate_clipboard_probe(serial)
            return self._non_ascii_no_fallback(
                "ui_text", clipboard_available=True, detail=str(exc),
                **fallback_kwargs,
            )
        return self._clipboard_success(
            text, serial, adbkeyboard_available=adbkeyboard_available,
        )

    async def _clipboard_type_async(
        self, text: str, serial: Optional[str], *,
        adbkeyboard_available: bool = False,
        adbkeyboard_failure: str = "",
    ) -> dict:
        fallback_kwargs = {
            "adbkeyboard_available": adbkeyboard_available,
            "adbkeyboard_failure": adbkeyboard_failure,
        }
        available, probe_detail, probe_error = await self._clipboard_probe_async(serial)
        if not available:
            return self._non_ascii_no_fallback(
                "ui_text", clipboard_available=False,
                clipboard_probe_error=probe_error, detail=probe_detail,
                **fallback_kwargs,
            )
        try:
            set_proc = await _adb_async("shell", "cmd", "clipboard", "set",
                                        _sh_quote(text), serial=serial, timeout=30)
            if self._clipboard_failed(set_proc):
                detail = ((set_proc.stderr or set_proc.stdout or "")
                          .strip() or f"adb exited {set_proc.returncode}")
                self._invalidate_clipboard_probe(serial)
                unavailable = self._clipboard_unsupported_output(set_proc)
                return self._non_ascii_no_fallback(
                    "ui_text",
                    clipboard_available=not unavailable,
                    clipboard_probe_error="not_implemented" if unavailable else None,
                    detail=f"cmd clipboard set failed: {detail[:300]}",
                    **fallback_kwargs,
                )
            paste = await _adb_async("shell", "input", "keyevent",
                                     _CLIPBOARD_PASTE_KEYCODE, serial=serial, timeout=30)
            if paste.returncode != 0:
                detail = ((paste.stderr or paste.stdout or "").strip()
                          or f"adb exited {paste.returncode}")
                self._invalidate_clipboard_probe(serial)
                return self._non_ascii_no_fallback(
                    "ui_text",
                    clipboard_available=True,
                    detail=f"KEYCODE_PASTE failed: {detail[:300]}",
                    **fallback_kwargs,
                )
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            self._invalidate_clipboard_probe(serial)
            return self._non_ascii_no_fallback(
                "ui_text", clipboard_available=True, detail="adb timed out",
                **fallback_kwargs,
            )
        except Exception as exc:  # noqa: BLE001
            self._invalidate_clipboard_probe(serial)
            return self._non_ascii_no_fallback(
                "ui_text", clipboard_available=True, detail=str(exc),
                **fallback_kwargs,
            )
        return self._clipboard_success(
            text, serial, adbkeyboard_available=adbkeyboard_available,
        )

    @staticmethod
    def _adb_ime_details(ime_lines: list[str]) -> Optional[str]:
        """Return the enabled ADBKeyboard IME component, if any.

        Only enabled IMEs are listed by `ime list -s`; a disabled IME is not
        usable without re-enabling it, so package presence alone is not proof.
        """
        for line in ime_lines:
            line = line.strip()
            if line.startswith(_ADBKEYBOARD_PACKAGE + "/"):
                return line
        return None

    @staticmethod
    def _active_ime(stdout: Optional[str]) -> str:
        lines = (stdout or "").strip().splitlines()
        value = lines[-1].strip() if lines else ""
        return "" if value in ("", "null") else value

    def _adbkeyboard_probe_sync(self, serial: Optional[str]) -> tuple[Optional[str], str, str]:
        try:
            listing = _adb("shell", "ime", "list", "-s", serial=serial, timeout=30)
            if listing.returncode != 0 and self._adb_transport_failed(listing):
                self._invalidate_clipboard_probe(serial)
            component = self._adb_ime_details((listing.stdout or "").splitlines())
            if component is None:
                detail = (listing.stderr or listing.stdout or "").strip()
                return None, "", detail
            current = _adb("shell", "settings", "get", "secure", "default_input_method",
                           serial=serial, timeout=30)
            if current.returncode != 0 and self._adb_transport_failed(current):
                self._invalidate_clipboard_probe(serial)
            return component, self._active_ime(current.stdout), ""
        except subprocess.TimeoutExpired as exc:
            self._invalidate_clipboard_probe(serial)
            return None, "", f"ADBKeyboard probe timed out: {exc}"
        except Exception as exc:  # noqa: BLE001 — fall through to clipboard probe
            self._invalidate_clipboard_probe(serial)
            return None, "", f"ADBKeyboard probe failed: {type(exc).__name__}: {exc}"

    async def _adbkeyboard_probe_async(self, serial: Optional[str]) -> tuple[Optional[str], str, str]:
        try:
            listing = await _adb_async("shell", "ime", "list", "-s", serial=serial, timeout=30)
            if listing.returncode != 0 and self._adb_transport_failed(listing):
                self._invalidate_clipboard_probe(serial)
            component = self._adb_ime_details((listing.stdout or "").splitlines())
            if component is None:
                detail = (listing.stderr or listing.stdout or "").strip()
                return None, "", detail
            current = await _adb_async("shell", "settings", "get", "secure",
                                       "default_input_method", serial=serial, timeout=30)
            if current.returncode != 0 and self._adb_transport_failed(current):
                self._invalidate_clipboard_probe(serial)
            return component, self._active_ime(current.stdout), ""
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            self._invalidate_clipboard_probe(serial)
            return None, "", "ADBKeyboard probe timed out"
        except Exception as exc:  # noqa: BLE001 — fall through to clipboard probe
            self._invalidate_clipboard_probe(serial)
            return None, "", f"ADBKeyboard probe failed: {type(exc).__name__}: {exc}"

    def _adbkeyboard_switch_sync(self, serial: Optional[str], component: str) -> tuple[bool, str]:
        enabled = _adb("shell", "ime", "enable", component, serial=serial, timeout=30)
        selected = _adb("shell", "ime", "set", component, serial=serial, timeout=30)
        if selected.returncode != 0:
            detail = (selected.stderr or selected.stdout or enabled.stderr
                      or enabled.stdout or "").strip()
            return False, detail
        return True, ""

    async def _adbkeyboard_switch_async(self, serial: Optional[str],
                                        component: str) -> tuple[bool, str]:
        enabled = await _adb_async("shell", "ime", "enable", component, serial=serial, timeout=30)
        selected = await _adb_async("shell", "ime", "set", component, serial=serial, timeout=30)
        if selected.returncode != 0:
            detail = (selected.stderr or selected.stdout or enabled.stderr
                      or enabled.stdout or "").strip()
            return False, detail
        return True, ""

    @staticmethod
    def _adbkeyboard_ready(stdout: Optional[str], component: str) -> bool:
        """Whether `dumpsys input_method` shows `component` bound and shown."""
        cur_id = None
        methods: list[str] = []
        shown: Optional[bool] = None
        for raw in (stdout or "").splitlines():
            line = raw.strip()
            if line.startswith("mCurId=") or line.startswith("mCurMethodId="):
                cur_id = line.split("=", 1)[1].strip()
            elif line.startswith("mCurMethod="):
                methods.append(line.split("=", 1)[1].strip())
            elif line.startswith("mInputShown="):
                shown = line.split("=", 1)[1].strip() == "true"
        if cur_id != component:
            return False
        if methods and all(not value or value == "null" for value in methods):
            return False
        if shown is False:
            return False
        return True

    def _adbkeyboard_wait_ready_sync(self, serial: Optional[str],
                                     component: str) -> tuple[bool, str]:
        """Wait after `ime set` until ADBKeyboard's input view is attached.

        A broadcast sent immediately after `ime set` returns is dropped:
        ADBKeyboard registers its receiver in `onCreateInputView()`, which
        runs only once the new IME is bound and shown. Poll IMM state until
        `component` is the current method, its method object is non-null and
        the input is shown.
        """
        deadline = time.monotonic() + _ADBKEYBOARD_READY_TIMEOUT
        last = ""
        while True:
            proc = _adb("shell", "dumpsys", "input_method", serial=serial, timeout=30)
            last = proc.stdout or ""
            if "mCurId=" not in last and "mCurMethodId=" not in last:
                # Unrecognized/older dump layout: give the IME a fixed grace.
                time.sleep(0.35)
                return True, ""
            if self._adbkeyboard_ready(last, component):
                return True, ""
            if time.monotonic() >= deadline:
                detail = (proc.stderr or last or "").strip()[:200]
                return False, (
                    "ADBKeyboard IME did not become ready"
                    + (f": {detail}" if detail else "")
                )
            time.sleep(0.05)

    async def _adbkeyboard_wait_ready_async(self, serial: Optional[str],
                                            component: str) -> tuple[bool, str]:
        deadline = time.monotonic() + _ADBKEYBOARD_READY_TIMEOUT
        last = ""
        while True:
            proc = await _adb_async("shell", "dumpsys", "input_method",
                                    serial=serial, timeout=30)
            last = proc.stdout or ""
            if "mCurId=" not in last and "mCurMethodId=" not in last:
                await asyncio.sleep(0.35)
                return True, ""
            if self._adbkeyboard_ready(last, component):
                return True, ""
            if time.monotonic() >= deadline:
                detail = (proc.stderr or last or "").strip()[:200]
                return False, (
                    "ADBKeyboard IME did not become ready"
                    + (f": {detail}" if detail else "")
                )
            await asyncio.sleep(0.05)

    def _android_api_sync(self, serial: Optional[str]) -> Optional[int]:
        """Best-effort API level used only to choose ADBKeyboard's broadcast."""
        try:
            proc = _adb("shell", "getprop", "ro.build.version.sdk", serial=serial,
                        timeout=30)
            for line in reversed((proc.stdout or "").splitlines()):
                value = line.strip()
                if value.isdigit():
                    return int(value)
        except Exception:  # noqa: BLE001 — API level is advisory only
            pass
        return None

    async def _android_api_async(self, serial: Optional[str]) -> Optional[int]:
        try:
            proc = await _adb_async("shell", "getprop", "ro.build.version.sdk",
                                    serial=serial, timeout=30)
            for line in reversed((proc.stdout or "").splitlines()):
                value = line.strip()
                if value.isdigit():
                    return int(value)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — API level is advisory only
            pass
        return None

    @staticmethod
    def _broadcast_args(text: str, api: Optional[int] = None) -> tuple[str, ...]:
        if _adbkeyboard_uses_b64(text, api):
            encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
            return ("shell", "am", "broadcast", "-a", _ADBKEYBOARD_B64_ACTION,
                    "--es", "msg", _sh_quote(encoded))
        return ("shell", "am", "broadcast", "-a", _ADBKEYBOARD_INPUT_ACTION,
                "--es", "msg", _sh_quote(text))

    def _adbkeyboard_type_sync(self, text: str, serial: Optional[str]) -> dict:
        if not _check_adb():
            return _missing_adb()
        with self._sync_ui_lock:
            component, active, _detail = self._adbkeyboard_probe_sync(serial)
            if component is None:
                return self._clipboard_type_sync(
                    text, serial, adbkeyboard_available=False,
                )
            previous = active
            switched = False
            failure = ""
            try:
                if not active.startswith(_ADBKEYBOARD_PACKAGE + "/"):
                    switched = True
                    ok, detail = self._adbkeyboard_switch_sync(serial, component)
                    if not ok:
                        failure = detail or "ADBKeyboard IME switch failed"
                if not failure:
                    ok, detail = self._adbkeyboard_wait_ready_sync(serial, component)
                    if not ok:
                        failure = detail or "ADBKeyboard IME did not become ready"
                if not failure:
                    api = self._android_api_sync(serial)
                    proc = _adb(*self._broadcast_args(text, api), serial=serial,
                                timeout=30)
                    if proc.returncode != 0:
                        detail = (proc.stderr or proc.stdout or "").strip()
                        failure = (detail
                                   or f"broadcast exited {proc.returncode}")
            except subprocess.TimeoutExpired:
                failure = "adb timed out"
            except Exception as exc:  # noqa: BLE001
                failure = str(exc)
            finally:
                if switched and previous:
                    try:
                        _adb("shell", "ime", "set", previous, serial=serial,
                             timeout=_ADBKEYBOARD_RESTORE_TIMEOUT)
                    except Exception:  # noqa: BLE001
                        pass
            if failure:
                return self._clipboard_type_sync(
                    text, serial, adbkeyboard_available=True,
                    adbkeyboard_failure=failure,
                )
            return {
                "status": "ok",
                "tool": "ui_text",
                "output": {
                    "text": text, "serial": serial or "(auto)",
                    "via": "adbkeyboard",
                },
            }

    async def _adbkeyboard_type_async(self, text: str, serial: Optional[str]) -> dict:
        if not _check_adb():
            return _missing_adb()
        async with self._ui_guard():
            component, active, _detail = await self._adbkeyboard_probe_async(serial)
            if component is None:
                return await self._clipboard_type_async(
                    text, serial, adbkeyboard_available=False,
                )
            previous = active
            switched = False
            failure = ""
            cancelled = False
            try:
                if not active.startswith(_ADBKEYBOARD_PACKAGE + "/"):
                    switched = True
                    ok, detail = await self._adbkeyboard_switch_async(
                        serial, component,
                    )
                    if not ok:
                        failure = detail or "ADBKeyboard IME switch failed"
                if not failure:
                    ok, detail = await self._adbkeyboard_wait_ready_async(
                        serial, component,
                    )
                    if not ok:
                        failure = detail or "ADBKeyboard IME did not become ready"
                if not failure:
                    api = await self._android_api_async(serial)
                    proc = await _adb_async(*self._broadcast_args(text, api),
                                            serial=serial, timeout=30)
                    if proc.returncode != 0:
                        detail = (proc.stderr or proc.stdout or "").strip()
                        failure = (detail
                                   or f"broadcast exited {proc.returncode}")
            except asyncio.CancelledError:
                cancelled = True
                if switched and previous:
                    try:
                        await self._adb_restore_ime_async(serial, previous)
                    except BaseException:  # noqa: BLE001 — keep original cancel
                        pass
                raise
            except asyncio.TimeoutError:
                failure = "adb timed out"
            except Exception as exc:  # noqa: BLE001
                failure = str(exc)
            finally:
                if switched and previous and not cancelled:
                    try:
                        await self._adb_restore_ime_async(serial, previous)
                    except Exception:  # noqa: BLE001
                        pass
            if failure:
                return await self._clipboard_type_async(
                    text, serial, adbkeyboard_available=True,
                    adbkeyboard_failure=failure,
                )
            return {
                "status": "ok",
                "tool": "ui_text",
                "output": {
                    "text": text, "serial": serial or "(auto)",
                    "via": "adbkeyboard",
                },
            }

    async def _adb_restore_ime_async(self, serial: Optional[str], previous: str) -> None:
        with _shielded_cleanup():
            await _adb_async("shell", "ime", "set", previous, serial=serial,
                             timeout=_ADBKEYBOARD_RESTORE_TIMEOUT)

    def ui_text(self, args: dict) -> dict:
        """Type single-line text via `adb shell input text`, ADBKeyboard, or clipboard paste."""
        if not _check_adb():
            return _missing_adb()
        serial = args.get("serial")
        text = args.get("text")
        if not isinstance(text, str) or not text:
            return _ui_error("ui_text", "'text' must be a non-empty string",
                             reason="invalid_argument")
        if any(ch in text for ch in ("\x00", "\n", "\r")):
            return _ui_error(
                "ui_text",
                "'text' must be a single line without NUL; use ui_key KEYCODE_ENTER for Enter",
                reason="invalid_argument",
            )
        if _non_ascii(text):
            return self._adbkeyboard_type_sync(text, serial)
        plan = _text_plan(text)
        if plan is None:
            return _ui_error(
                "ui_text",
                "text contains a literal %s sequence that cannot be represented "
                "exactly by input text (reason=percent_s_unrepresentable)",
                reason="percent_s_unrepresentable",
            )
        with self._sync_ui_lock:
            for payload in plan:
                result = self._input("text", _sh_quote(payload), serial=serial, tool="ui_text")
                if result.get("status") != "ok":
                    return result
        return {
            "status": "ok",
            "tool": "ui_text",
            "output": {"text": text, "serial": serial or "(auto)", "calls": len(plan)},
        }

    async def ui_text_async(self, args: dict) -> dict:
        """Async MCP path for ui_text (awaitable adb, ADBKeyboard restore on cancel)."""
        if not _check_adb():
            return _missing_adb()
        serial = args.get("serial")
        text = args.get("text")
        if not isinstance(text, str) or not text:
            return _ui_error("ui_text", "'text' must be a non-empty string",
                             reason="invalid_argument")
        if any(ch in text for ch in ("\x00", "\n", "\r")):
            return _ui_error(
                "ui_text",
                "'text' must be a single line without NUL; use ui_key KEYCODE_ENTER for Enter",
                reason="invalid_argument",
            )
        if _non_ascii(text):
            return await self._adbkeyboard_type_async(text, serial)
        plan = _text_plan(text)
        if plan is None:
            return _ui_error(
                "ui_text",
                "text contains a literal %s sequence that cannot be represented "
                "exactly by input text (reason=percent_s_unrepresentable)",
                reason="percent_s_unrepresentable",
            )
        async with self._ui_guard():
            for payload in plan:
                result = await self._input_unlocked_async(
                    "text", _sh_quote(payload), serial=serial, tool="ui_text",
                )
                if result.get("status") != "ok":
                    return result
        return {
            "status": "ok",
            "tool": "ui_text",
            "output": {"text": text, "serial": serial or "(auto)", "calls": len(plan)},
        }

    def ui_key(self, args: dict) -> dict:
        """Send a key event via `adb shell input keyevent`."""
        serial = args.get("serial")
        key, error = _normalize_keycode(args.get("key"))
        if error:
            return _ui_error("ui_key", error, reason="invalid_argument")
        result = self._input("keyevent", key, serial=serial, tool="ui_key")
        if result.get("status") != "ok":
            return result
        return {
            "status": "ok",
            "tool": "ui_key",
            "output": {"key": key, "serial": serial or "(auto)"},
        }

    def ui_tap_text(self, args: dict) -> dict:
        """Tap the element whose text or content-desc equals `text`."""
        serial = args.get("serial")
        text = args.get("text")
        if not isinstance(text, str) or not text:
            return _ui_error(
                "ui_tap_text", "'text' must be a non-empty string",
                reason="invalid_argument",
            )
        raw_nth = args.get("nth")
        if raw_nth is None:
            raw_nth = 0
        nth, error = _parse_int_arg(raw_nth, "nth", 0, 1000)
        if error:
            return _ui_error("ui_tap_text", error, reason="invalid_argument")
        dumped = self._dump_ui(serial, "ui_tap_text")
        if dumped.get("status") != "ok":
            return dumped
        elements = dumped["elements"]
        matches = [el for el in elements if el.get("text") == text or el.get("desc") == text]
        if not matches:
            return _ui_error(
                "ui_tap_text",
                f"no UI element has text or content-desc {text!r}",
                reason="ui_element_not_found",
                output={"element_count": len(elements), "package": dumped["package"]},
            )
        if nth >= len(matches):
            return _ui_error(
                "ui_tap_text",
                f"nth {nth} is out of range ({len(matches)} matching element(s))",
                reason="ui_element_nth_out_of_range",
            )
        return self._tap_element(matches[nth], match_count=len(matches), serial=serial, tool="ui_tap_text")

    def ui_tap_id(self, args: dict) -> dict:
        """Tap the element whose resource-id equals `resource_id`."""
        serial = args.get("serial")
        resource_id = args.get("resource_id")
        if not isinstance(resource_id, str) or not resource_id:
            return _ui_error(
                "ui_tap_id", "'resource_id' must be a non-empty string",
                reason="invalid_argument",
            )
        raw_nth = args.get("nth")
        if raw_nth is None:
            raw_nth = 0
        nth, error = _parse_int_arg(raw_nth, "nth", 0, 1000)
        if error:
            return _ui_error("ui_tap_id", error, reason="invalid_argument")
        dumped = self._dump_ui(serial, "ui_tap_id")
        if dumped.get("status") != "ok":
            return dumped
        elements = dumped["elements"]
        matches = [el for el in elements if el.get("id") == resource_id]
        if not matches:
            return _ui_error(
                "ui_tap_id",
                f"no UI element has resource-id {resource_id!r}",
                reason="ui_element_not_found",
                output={"element_count": len(elements), "package": dumped["package"]},
            )
        if nth >= len(matches):
            return _ui_error(
                "ui_tap_id",
                f"nth {nth} is out of range ({len(matches)} matching element(s))",
                reason="ui_element_nth_out_of_range",
            )
        return self._tap_element(matches[nth], match_count=len(matches), serial=serial, tool="ui_tap_id")

    @staticmethod
    def _wait_timeout_result(
        timeout_s: float,
        start: float,
        text: Optional[str],
        resource_id: Optional[str],
        serial: Optional[str],
        last_count: Optional[int],
        last_package: Optional[str],
        last_error: Optional[str],
    ) -> dict:
        now = time.monotonic()
        label = f"text {text!r}" if text is not None else f"resource_id {resource_id!r}"
        output: dict = {
            "elapsed_s": round(max(0.0, now - start), 3),
            "serial": serial or "(auto)",
        }
        if last_count is not None:
            output["element_count"] = last_count
            output["package"] = last_package
        if last_error is not None:
            output["last_error"] = last_error
        return _ui_error(
            "ui_wait_for",
            f"timed out after {timeout_s:g}s waiting for {label}",
            reason="timeout_condition",
            output=output,
        )

    def ui_wait_for(self, args: dict) -> dict:
        """Poll the UI dump until an element matches `text` or `resource_id`.

        The `timeout_s` budget is a hard deadline: each dump starts only while
        time remains and its subprocess timeout is exactly the remaining budget.
        When the resident UI Automator service is enabled, dumps use it first
        (lazy start, one-shot fallback on startup/service failure).
        """
        serial = args.get("serial")
        text = args.get("text")
        resource_id = args.get("resource_id")
        if text is not None and (not isinstance(text, str) or not text):
            return _ui_error(
                "ui_wait_for", "'text' must be a non-empty string",
                reason="invalid_argument",
            )
        if resource_id is not None and (not isinstance(resource_id, str) or not resource_id):
            return _ui_error(
                "ui_wait_for", "'resource_id' must be a non-empty string",
                reason="invalid_argument",
            )
        if not text and not resource_id:
            return _ui_error(
                "ui_wait_for", "ui_wait_for requires 'text' or 'resource_id'",
                reason="invalid_argument",
            )
        raw_timeout = args.get("timeout_s")
        if raw_timeout is None:
            raw_timeout = 10
        timeout_s, error = _parse_number_arg(raw_timeout, "timeout_s", 0, 120, exclusive_min=True)
        if error:
            return _ui_error("ui_wait_for", error, reason="invalid_argument")
        raw_interval = args.get("interval_ms")
        if raw_interval is None:
            raw_interval = 500
        interval_ms, error = _parse_int_arg(raw_interval, "interval_ms", 50, 10000)
        if error:
            return _ui_error("ui_wait_for", error, reason="invalid_argument")

        start = time.monotonic()
        deadline = start + timeout_s
        last_error: Optional[str] = None
        last_count: Optional[int] = None
        last_package: Optional[str] = None
        while True:
            now = time.monotonic()
            if now >= deadline:
                return self._wait_timeout_result(
                    timeout_s, start, text, resource_id, serial,
                    last_count, last_package, last_error,
                )
            dumped = self._dump_ui(
                serial, "ui_wait_for",
                timeout=max(0.0, deadline - now), deadline=deadline,
            )
            if dumped.get("status") == "ok":
                elements = dumped["elements"]
                matches = [
                    el for el in elements
                    if (text is not None and (el.get("text") == text or el.get("desc") == text))
                    or (resource_id is not None and el.get("id") == resource_id)
                ]
                if matches:
                    elapsed = time.monotonic() - start
                    return {
                        "status": "ok",
                        "tool": "ui_wait_for",
                        "output": {
                            "found": True,
                            "element": matches[0],
                            "match_count": len(matches),
                            "elapsed_s": round(elapsed, 3),
                            "serial": serial or "(auto)",
                        },
                    }
                last_error = None
                last_count = len(elements)
                last_package = dumped["package"]
            else:
                if dumped.get("status") == "missing_tool":
                    return dumped
                if dumped.get("reason") == "timeout_dump_killed":
                    return dumped
                last_error = dumped.get("error")
            now = time.monotonic()
            if now >= deadline:
                return self._wait_timeout_result(
                    timeout_s, start, text, resource_id, serial,
                    last_count, last_package, last_error,
                )
            time.sleep(min(interval_ms / 1000.0, max(0.0, deadline - now)))

    async def ui_wait_for_async(self, args: dict) -> dict:
        """Async MCP path for ui_wait_for: hard deadline, no event-loop blocking.

        When the resident UI Automator service is enabled, dumps use it first
        (lazy start, one-shot fallback on startup/service failure); the same
        deadline and cancellation cleanup apply to both paths.
        """
        serial = args.get("serial")
        text = args.get("text")
        resource_id = args.get("resource_id")
        if text is not None and (not isinstance(text, str) or not text):
            return _ui_error(
                "ui_wait_for", "'text' must be a non-empty string",
                reason="invalid_argument",
            )
        if resource_id is not None and (not isinstance(resource_id, str) or not resource_id):
            return _ui_error(
                "ui_wait_for", "'resource_id' must be a non-empty string",
                reason="invalid_argument",
            )
        if not text and not resource_id:
            return _ui_error(
                "ui_wait_for", "ui_wait_for requires 'text' or 'resource_id'",
                reason="invalid_argument",
            )
        raw_timeout = args.get("timeout_s")
        if raw_timeout is None:
            raw_timeout = 10
        timeout_s, error = _parse_number_arg(raw_timeout, "timeout_s", 0, 120, exclusive_min=True)
        if error:
            return _ui_error("ui_wait_for", error, reason="invalid_argument")
        raw_interval = args.get("interval_ms")
        if raw_interval is None:
            raw_interval = 500
        interval_ms, error = _parse_int_arg(raw_interval, "interval_ms", 50, 10000)
        if error:
            return _ui_error("ui_wait_for", error, reason="invalid_argument")

        start = time.monotonic()
        deadline = start + timeout_s
        last_error: Optional[str] = None
        last_count: Optional[int] = None
        last_package: Optional[str] = None
        while True:
            now = time.monotonic()
            if now >= deadline:
                return self._wait_timeout_result(
                    timeout_s, start, text, resource_id, serial,
                    last_count, last_package, last_error,
                )
            dumped = await self._dump_ui_async(
                serial, "ui_wait_for",
                timeout=max(0.0, deadline - now), deadline=deadline,
            )
            if dumped.get("status") == "ok":
                elements = dumped["elements"]
                matches = [
                    el for el in elements
                    if (text is not None and (el.get("text") == text or el.get("desc") == text))
                    or (resource_id is not None and el.get("id") == resource_id)
                ]
                if matches:
                    elapsed = time.monotonic() - start
                    return {
                        "status": "ok",
                        "tool": "ui_wait_for",
                        "output": {
                            "found": True,
                            "element": matches[0],
                            "match_count": len(matches),
                            "elapsed_s": round(elapsed, 3),
                            "serial": serial or "(auto)",
                        },
                    }
                last_error = None
                last_count = len(elements)
                last_package = dumped["package"]
            else:
                if dumped.get("status") == "missing_tool":
                    return dumped
                if dumped.get("reason") == "timeout_dump_killed":
                    return dumped
                last_error = dumped.get("error")
            now = time.monotonic()
            if now >= deadline:
                return self._wait_timeout_result(
                    timeout_s, start, text, resource_id, serial,
                    last_count, last_package, last_error,
                )
            await asyncio.sleep(min(interval_ms / 1000.0, max(0.0, deadline - now)))


class HermesHandler:
    """Dedicated serialized handler boundary for ``hermes_decode``.

    ``hermes_decode`` extracts the bundle to a shared scratch path and writes
    into the output directory, so concurrent decompile jobs should not race
    each other.  Exposing it through its own handler instance gives it a
    dedicated single-worker executor in ``server._run_tool`` instead of
    sharing ``DeviceHandler``'s queue with adb/logcat/UI calls; long
    decompiles stay mutually exclusive but never head-of-line block device
    tools.
    """

    _SERIALIZE = True

    def __init__(self, device: DeviceHandler) -> None:
        self._device = device

    def hermes_decode(self, args: dict) -> dict:
        return self._device.hermes_decode(args)
