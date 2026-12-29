"""
handlers/dynamic.py — Dynamic instrumentation handlers.

Tools (original):
  frida_spawn, frida_attach, frida_inject, frida_read_output,
  frida_detach, objection_run

Tools (new — gap #3):
  frida_list_scripts     list built-in JS script library
  frida_get_script       retrieve JS source from library
  frida_run_script       spawn + inject a named library script in one call
  frida_spawn_hluda      spawn using hluda (StrongR-Frida) adb server
  frida_server_push      push frida-server (or hluda) to device via adb
  frida_memdump          dump all rw memory to disk via fridump pattern
  frida_find_bytes       search process memory for byte pattern or string
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Optional

from android_re_mcp.clitools import AdbResolutionError, find_adb, find_cli
from android_re_mcp.handlers.caps import cap_items, output_cap
from android_re_mcp.frida_scripts.index import (
    get_categories,
    get_script_content,
    list_scripts,
)

logger = logging.getLogger(__name__)

_TIMEOUT = 120
from android_re_mcp.handlers import oracle as oracle_core
from android_re_mcp.handlers import module_dump as module_core
from android_re_mcp.handlers import runtime_dex
from android_re_mcp.paths import data_dir, tools_dir

def _tools_dir() -> Path:
    """Late-bound tools dir (1.10.0 froze it at import time, before the
    test fixtures' isolated HOME applied)."""
    return tools_dir()


_SYSTEM_FRIDA_DIR = Path("/opt/frida")  # the second place frida_server_push looks


def find_frida_server(frida_version: Optional[str], android_abi: Optional[str] = None,
                      hluda: bool = False) -> Optional[Path]:
    """The local server binary frida_server_push would push, else None.

    Looks in the tools dir, then /opt/frida, for the release file names
    (frida-server-<ver>-android-<abi>[.xz], or hluda-server-* with *hluda*).
    The version matches on dot-separated tokens, so 16.1.1 never matches
    16.1.11; a version or ABI of None matches any (check_tools has no device).
    """
    version_re = (re.compile(rf"(?<![\d.]){re.escape(frida_version)}(?![\d.])")
                  if frida_version else None)
    for d in (_tools_dir(), _SYSTEM_FRIDA_DIR):
        if not d.is_dir():
            continue
        for f in sorted(d.iterdir()):
            lower = f.name.lower()
            if not f.is_file() or ("hluda" in lower) != hluda:
                continue
            if not hluda and "frida-server" not in lower:
                continue
            # the name ends at the ABI or its .xz: "android-arm" also starts "android-arm64", and a
            # .sha256 or .asc file saved beside the server is not one
            if not re.search(rf"{android_abi or 'android-[a-z0-9_]+'}(\.xz)?$", f.name):
                continue
            if version_re is not None and not version_re.search(f.name):
                continue
            return f
    return None


_MAX_RANGE_MB = 1024
_DEFAULT_DUMP_TOTAL_MB = 512
_MAX_DUMP_TOTAL_MB = 4096


def _dump_total_mb() -> int:
    """Whole-dump cap (ANDROID_RE_MCP_MAX_DUMP_MB); per-range cap still applies."""
    try:
        value = int(os.environ.get("ANDROID_RE_MCP_MAX_DUMP_MB",
                                   str(_DEFAULT_DUMP_TOTAL_MB)))
    except (TypeError, ValueError):
        value = _DEFAULT_DUMP_TOTAL_MB
    return min(max(1, value), _MAX_DUMP_TOTAL_MB)


def _check_tool(name: str) -> bool:
    return find_cli(name) is not None


_STEALTH_ENDPOINT = "127.0.0.1:31337"


def frida_endpoint() -> str | None:
    """The explicitly configured remote frida endpoint, if any.

    Resolution: ANDROID_RE_MCP_FRIDA_ENDPOINT wins, then the user config
    ``[frida] endpoint``. Empty means "auto": ``_get_frida_device`` probes
    the stealth endpoint (127.0.0.1:31337) and falls back to USB discovery.
    A stealth server is a renamed frida-server on a non-default port, reached
    through ``adb forward tcp:31337 tcp:31337`` (frida_server_push returns that line).
    """
    env = os.environ.get("ANDROID_RE_MCP_FRIDA_ENDPOINT", "").strip()
    if env:
        return env
    try:
        from android_re_mcp.config import load_config

        configured = str(load_config().get("frida", {}).get("endpoint", "") or "").strip()
        return configured or None
    except Exception:  # noqa: BLE001 — config must not break Frida
        return None


def attach_with_pid_fallback(device, package):
    """device.attach(identifier) with the identifier→pid map fallback.

    frida's attach-by-name matches the process *name* (often the app
    label, e.g. "Termux:API"), not the package identifier
    ("com.termux.api") — map identifier → pid via
    enumerate_applications, then via enumerate_processes, then attach
    by pid. Shared by frida_attach and ssl_kill_switch (R7-11).
    """
    try:
        return device.attach(package)
    except Exception:  # noqa: BLE001 — D-6: fall through to the id→pid map
        pid = None
        try:
            for app in device.enumerate_applications():
                if app.identifier == package and app.pid:
                    pid = app.pid
                    break
        except Exception:  # noqa: BLE001 — enumerate may be blocked
            pass
        if pid is None:
            try:
                for proc in device.enumerate_processes():
                    if proc.name == package:
                        pid = proc.pid
                        break
            except Exception:  # noqa: BLE001
                pass
        if pid is None:
            raise
        return device.attach(pid)


def _get_frida_device(timeout: int = 10, serial: str | None = None):
    """Stealth-first device selection.

    Explicit endpoint (env/config) wins. Otherwise probe the stealth
    endpoint the setup script creates; if it is not answering, or *serial* names
    a device other than the one whose adb forward serves it, fall back to
    frida's normal USB discovery (27042): the device named by *serial*, else the
    only USB device (two or more are refused as ambiguous_device).
    """
    import frida  # type: ignore[import]

    endpoint = frida_endpoint()
    if endpoint:
        return frida.get_device_manager().add_remote_device(endpoint)
    try:
        owner = _stealth_forward_owner() if serial else None
        if owner and owner != serial:
            # the forwarded stealth server runs on another device
            raise RuntimeError(f"stealth forward belongs to {owner}")
        stealth = frida.get_device_manager().add_remote_device(_STEALTH_ENDPOINT)
        stealth.enumerate_processes()  # add_remote_device is lazy
        return stealth
    except Exception:  # noqa: BLE001 — no stealth server: normal USB fallback
        if serial:
            return frida.get_device(serial, timeout=timeout)
        # get_usb_device takes the first one: with an emulator and a phone both
        # connected that injected into whichever frida listed first
        try:
            usb = [d.id for d in frida.enumerate_devices() if d.type == "usb"]
        except Exception:  # noqa: BLE001 — cannot list: get_usb_device reports its own error
            usb = []
        if len(usb) > 1:
            raise RuntimeError(f"more than one USB device ({', '.join(usb)}): pass serial "
                               "(reason=ambiguous_device)") from None
        return frida.get_usb_device(timeout=timeout)


def _stealth_forward_owner() -> str | None:
    """The serial whose ``adb forward`` serves the stealth port, or None when unknown."""
    from android_re_mcp.handlers.device import _adb, _check_adb

    port = "tcp:" + _STEALTH_ENDPOINT.rpartition(":")[2]
    try:
        if not _check_adb():
            return None
        listing = _adb("forward", "--list", timeout=10).stdout or ""
    except Exception:  # noqa: BLE001 — no answer: keep the stealth probe as before
        return None
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == port:
            return parts[0]
    return None


_read_stealth_forward_owner = _stealth_forward_owner  # the tests stub the name above, not this one


def _serial_kw(args: dict) -> dict:
    """``{"serial": ...}`` for _get_frida_device when the call names a device, else nothing."""
    serial = args.get("serial")
    return {"serial": serial} if serial else {}


def quiet_log_handler(queue=None):
    """A frida log handler that never writes to stdout (R7-1).

    frida's `Script.default_log_handler` prints `console.log` output
    (level `info`) to stdout — which the stdio transport uses as the
    JSON-RPC stream, so one `console.log` from a script corrupts the
    protocol. With a *queue*, script logs are routed into the same
    queue as `send` messages; without one, to stderr.
    """
    import sys

    def handler(level: str, text: str) -> None:
        line = f"[console.{level}] {text}"
        if queue is not None:
            queue.put(line)
        else:
            print(line, file=sys.stderr)

    return handler


def attach_log_handler(script, queue=None):
    """Create-and-set in one step; returns the script for chaining."""
    script.set_log_handler(quiet_log_handler(queue))
    return script


# frida 17 removed the built-in `Java` global, so a plain script that uses it
# (rasp_bypass, a caller's own hook) is evaluated inside a bundle that carries
# frida-java-bridge. Compiled agents already carry their own copy.
_JAVA_USE_RE = re.compile(r"(?<![\w.$])Java\s*[.\[]")
_JAVA_BRIDGE_PATH = Path(__file__).resolve().parent.parent / "frida_scripts" / "java_bridge.js"
# unpack_runtime resumes the spawned app only after dex_dump confirms its config, within this time.
_UNPACK_ACK_SECONDS = 10
# The oracle and java_inspect tools' RPC agent (bundled with the bridge; not in the catalogue).
_JAVA_ORACLE_PATH = Path(__file__).resolve().parent.parent / "frida_scripts" / "java_oracle.js"


# A compiled agent (frida-compile's package or an esbuild bundle) carries the
# bridge's module paths; a hand-written script that only names the bridge in
# a comment does not, and still needs it.
_BUNDLED_BRIDGE_MARK = "node_modules/frida-java-bridge/"


def _needs_java_bridge(source: str) -> bool:
    if source.startswith("\U0001F4E6") or _BUNDLED_BRIDGE_MARK in source:
        return False
    return bool(_JAVA_USE_RE.search(source))


class _BridgedScript:
    """The bridge bundle plus a caller's source, with the Script methods the
    handlers use. ``load`` loads the bundle and evaluates the source in it."""

    def __init__(self, script: Any, source: str) -> None:
        self._script = script
        self._source = source

    def load(self) -> None:
        self._script.load()
        try:
            self._script.exports_sync.run(self._source)
        except Exception:
            try:
                self._script.unload()
            except Exception:  # noqa: BLE001 — the run error is the one to report
                pass
            raise

    def __getattr__(self, name: str) -> Any:
        return getattr(self._script, name)


def create_agent(session: Any, source: str) -> Any:
    """``session.create_script`` for caller-facing sources: supplies the Java
    bridge when the source needs it. Logs go to stderr until the caller sets
    its own handler."""
    if not _needs_java_bridge(source):
        return attach_log_handler(session.create_script(source))
    bridge = _JAVA_BRIDGE_PATH.read_text(encoding="utf-8")
    return _BridgedScript(attach_log_handler(session.create_script(bridge)), source)


def _missing(tool: str, hint: str = "") -> dict:
    return {
        "status": "missing_tool",
        "tool": tool,
        "error": f"'{tool}' not found. Run android-re-mcp --setup, or install '{tool}' yourself.",
        "hint": hint,
    }


class DynamicHandler:
    """Stateful dynamic instrumentation handler.

    frida_session, frida_script, and output_queue are instance-level.
    """

    # Runs via a dedicated single-worker executor instead of the default
    # thread pool: two concurrent calls must queue rather than race on
    # _frida_session/_frida_script/_output_queue (see server._run_tool).
    _SERIALIZE = True

    def __init__(self) -> None:
        self._frida_device: Any = None
        self._frida_session: Any = None
        self._frida_script: Any = None
        self._output_queue: queue.Queue[str] = queue.Queue()
        self._attached_package: Optional[str] = None
        # E-PY-15: lines drained from the queue but held back by the
        # output cap, so a later frida_read_output call can still get them.
        self._pending_output: list[str] = []
        # oracle/java_inspect: their agent, the session it was loaded in, and the recorded calls
        # (each bound to its session, so a respawn makes them stale instead of calling a new process)
        self._oracle_script: Any = None
        self._oracle_session: Any = None
        self._oracle_templates = oracle_core.Templates()

    # =========================================================================
    # Original tools
    # =========================================================================

    def _detach_existing(self) -> None:
        """Best-effort detach of a previous session so its hooks don't leak.

        frida_spawn/frida_attach replace ``_frida_session``; without this
        the old session (and every script loaded through it) stayed alive
        until the target process died."""
        session = getattr(self, "_frida_session", None)
        if session is None:
            return
        try:
            session.detach()
        except Exception:  # noqa: BLE001 — best effort; the session is going away
            pass
        self._frida_session = None
        # the script belonged to the detached session: keeping the slot
        # made frida_status report script_loaded for a session with no
        # script after a re-attach/respawn without one
        self._frida_script = None

    def _reset_frida_state(self) -> None:
        """Clear every session-scoped slot (failure paths that killed or
        detached the session must not leave stale claims behind)."""
        self._frida_session = None
        self._frida_device = None
        self._frida_script = None
        self._attached_package = None

    def frida_spawn(self, args: dict) -> dict:
        """Spawn an app with Frida and optionally inject a script."""
        try:
            import frida  # noqa: F401 — availability check; used via _get_frida_device
        except Exception:  # noqa: BLE001 — ImportError or a broken install
            return _missing("frida", "pip install frida")

        package = args.get("package", "")
        script_src = args.get("script", "")
        script_config = args.get("config") or None

        try:
            device = _get_frida_device(**_serial_kw(args))
            pid = device.spawn([package])
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "frida", "error": str(exc)}

        self._detach_existing()
        session = None
        try:
            session = device.attach(pid)
            self._frida_device = device
            self._frida_session = session
            self._attached_package = package
            self._output_queue = queue.Queue()
            self._pending_output = []  # E-PY-15: a new session starts clean

            result = (
                self._load_script(script_src, config=script_config)
                if script_src
                else {"script_loaded": False}
            )

            device.resume(pid)
            return {
                "status": "ok",
                "tool": "frida",
                "output": {"package": package, "pid": pid, **result},
            }
        except Exception as exc:  # noqa: BLE001
            # We created this process; a frozen one (never resumed, hooks
            # half-loaded) is worse than a dead one. Kill it and report.
            resumed = False
            try:
                device.kill(pid)
                killed = True
            except Exception:  # noqa: BLE001 — best effort
                killed = False
            if not killed:
                # Kill failed: never abandon a spawned process frozen mid-start.
                # Resume it and detach our session so the app can run normally.
                try:
                    device.resume(pid)
                    resumed = True
                except Exception:  # noqa: BLE001
                    pass
                if session is not None:
                    try:
                        session.detach()
                    except Exception:  # noqa: BLE001
                        pass
            self._reset_frida_state()
            return {"status": "error", "tool": "frida", "error": str(exc),
                    "output": {"package": package, "pid": pid, "killed": killed,
                               **({"resumed_after_kill_failed": True} if resumed else {})}}

    def frida_attach(self, args: dict) -> dict:
        """Attach to a running process."""
        try:
            import frida  # noqa: F401 — availability check; used via _get_frida_device
        except Exception:  # noqa: BLE001 — ImportError or a broken install
            return _missing("frida")

        package = args.get("package", "")
        script_src = args.get("script", "")
        script_config = args.get("config") or None
        try:
            self._detach_existing()
            device = _get_frida_device(**_serial_kw(args))
            session = attach_with_pid_fallback(device, package)
            self._frida_device = device
            self._frida_session = session
            self._attached_package = package
            self._output_queue = queue.Queue()
            self._pending_output = []  # E-PY-15: a new session starts clean

            result = (
                self._load_script(script_src, config=script_config)
                if script_src
                else {"script_loaded": False}
            )

            return {
                "status": "ok",
                "tool": "frida",
                "output": {"package": package, "attached": True, **result},
            }
        except Exception as exc:  # noqa: BLE001
            result = {"status": "error", "tool": "frida", "error": str(exc)}
            if self._frida_session is not None:  # attached, and only the script failed
                result["hint"] = ("the session is attached without a script: correct the script and call "
                                  "frida_inject, or frida_detach")
            return result

    def frida_inject(self, args: dict) -> dict:
        """Inject a script into the currently attached session."""
        if self._frida_session is None:
            return {"status": "error", "tool": "frida", "error": "No active Frida session."}
        script_src = args.get("script", "")
        script_config = args.get("config") or None
        try:
            result = self._load_script(script_src, config=script_config)
            return {"status": "ok", "tool": "frida", "output": result}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "frida", "error": str(exc)}

    def frida_read_output(self, args: dict) -> dict:  # noqa: ARG002
        """Drain buffered Frida output messages.

        Capped per call (ANDROID_RE_MCP_MAX_OUTPUT_LINES, default 200 —
        E-PY-15): excess lines stay buffered on the handler and a later
        call drains them, so the drain itself never floods the model
        context. ``cap = 0`` restores the drain-everything behavior.
        """
        pending = self._pending_output
        while True:
            try:
                pending.append(self._output_queue.get_nowait())
            except queue.Empty:
                break
        cap = output_cap()
        shown = pending if cap <= 0 else pending[:cap]
        self._pending_output = pending[len(shown):]
        out: dict = {"messages": shown, "count": len(shown)}
        if self._pending_output:
            out["truncated"] = True
            out["buffered"] = len(self._pending_output)
            out["hint"] = (
                f"{len(self._pending_output)} more lines buffered. "
                "Call frida_read_output again to drain them."
            )
        return {
            "status": "ok",
            "tool": "frida",
            "output": out,
        }

    def frida_detach(self, args: dict) -> dict:  # noqa: ARG002
        """Detach the current Frida session."""
        if self._frida_session is None:
            return {"status": "ok", "tool": "frida", "output": {"detached": False}}
        try:
            self._frida_session.detach()
        except Exception:  # noqa: BLE001
            pass
        self._frida_session = None
        self._frida_script = None
        self._attached_package = None
        # E-PY-15: unread lines die with the session, the queued ones too: clearing only the
        # held-back lines let a later read return the newer half of the output alone. A new
        # queue also keeps the old script's late messages out of the next session.
        unread = len(self._pending_output)
        while True:
            try:
                self._output_queue.get_nowait()
            except queue.Empty:
                break
            unread += 1
        self._output_queue = queue.Queue()
        self._pending_output = []
        output: dict = {"detached": True}
        if unread:
            output["unread_discarded"] = unread
            output["hint"] = "call frida_read_output before frida_detach to keep a session's output"
        return {"status": "ok", "tool": "frida", "output": output}

    def frida_status(self, args: dict) -> dict:
        """No-op read: frida version, devices, and the handler's own state.

        Everything is best-effort: a section that cannot be introspected is
        reported as null/error instead of failing the whole status. Makes
        multi-turn sessions legible ("am I attached? to what?") and lets
        the caller chain "status → decide attach vs spawn".
        """
        info: dict = {"frida_version": None, "devices": [], "usb_device": None,
                      "frida_server_responsive": None, "session": None}

        try:
            import frida  # type: ignore[import]
            info["frida_version"] = frida.__version__
        except ImportError:
            return {
                "status": "missing_tool",
                "tool": "frida_status",
                "error": "frida is not installed in this Python environment.",
                "hint": "Run android-re-mcp --setup, or pip install frida.",
            }

        try:
            devices = [
                {"id": d.id, "name": d.name, "type": d.type}
                for d in frida.enumerate_devices()
            ]
            info["devices"] = devices
        except Exception as exc:  # noqa: BLE001
            info["devices"] = []
            info["devices_error"] = str(exc)

        usb = None
        for d in info["devices"]:
            if d.get("type") == "usb":
                usb = d
                break
        info["usb_device"] = usb

        endpoint = frida_endpoint()
        info["frida_endpoint"] = endpoint or "auto (stealth 127.0.0.1:31337, then USB)"

        try:
            device = _get_frida_device(timeout=5, **_serial_kw(args))
            # A single cheap RPC proves frida-server is alive and answering;
            # enumerate_processes would be much heavier.
            front = device.get_frontmost_application()
            info["frida_server_responsive"] = True
            if front is not None:
                info["frontmost_application"] = {
                    "identifier": front.identifier,
                    "name": front.name,
                    "pid": front.pid,
                }
        except Exception as exc:  # noqa: BLE001
            info["frida_server_responsive"] = False
            info["frida_server_error"] = str(exc)

        # Handler-local state (no device round-trip).
        if self._frida_session is None:
            info["session"] = None
        else:
            alive = True
            try:
                alive = not self._frida_session.is_detached
            except Exception:  # noqa: BLE001 — older frida without the flag
                pass
            info["session"] = {
                "attached_package": self._attached_package,
                "alive": alive,
                "script_loaded": self._frida_script is not None,
                "queued_messages": self._output_queue.qsize(),
            }

        return {"status": "ok", "tool": "frida_status", "output": info}

    def objection_run(self, args: dict) -> dict:
        """Run an objection command against a package."""
        if not _check_tool("objection"):
            return _missing("objection", "pip install objection")

        package = args.get("package", "")
        command = args.get("command", "")
        # Honor the same endpoint the frida_* tools use. Without this,
        # objection always talks to USB discovery — on a stealth-server setup
        # (ANDROID_RE_MCP_FRIDA_ENDPOINT) that is a different server, or the
        # jailed default server, so every objection call failed.
        cmd = [find_cli("objection") or "objection"]
        endpoint = frida_endpoint()
        if endpoint:
            host, _, port = endpoint.rpartition(":")
            if not host:
                host, port = endpoint, "27042"
            cmd += ["-N", "-h", host, "-P", port]
        elif args.get("serial"):
            cmd += ["-S", str(args["serial"])]
        cmd += ["-n", package, "run", command]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, errors="replace",
                stdin=subprocess.DEVNULL, start_new_session=(os.name != "nt"),
            )
            try:
                out_text, err_text = proc.communicate(timeout=_TIMEOUT)
            except subprocess.TimeoutExpired:
                import signal as _signal

                if os.name != "nt":
                    try:
                        os.killpg(proc.pid, _signal.SIGKILL)
                    except OSError:
                        pass
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.communicate(timeout=5)
                except Exception:  # noqa: BLE001
                    pass
                return {"status": "error", "tool": "objection", "error": f"Timeout after {_TIMEOUT}s"}
            text = f"{out_text or ''}\n{err_text or ''}"
            if proc.returncode != 0 and "need Gadget to attach on jailed Android" in text:
                return {
                    "status": "error",
                    "tool": "objection",
                    "error": "objection could not reach a root frida-server (jailed device)",
                    "hint": ("Set ANDROID_RE_MCP_FRIDA_ENDPOINT=127.0.0.1:31337 for the stealth "
                             "server, or run a stock server on 27042; then retry objection_run."),
                    "output": {"stdout": out_text, "stderr": err_text},
                    "raw": out_text,
                }
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "objection",
                "output": {"stdout": out_text, "stderr": err_text},
                "raw": out_text,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "objection", "error": str(exc)}

    # =========================================================================
    # New tools — script library
    # =========================================================================

    def frida_list_scripts(self, args: dict) -> dict:
        """List built-in Frida scripts, optionally filtered by category."""
        category = args.get("category")
        scripts = list_scripts(category)
        categories = get_categories()

        return {
            "status": "ok",
            "tool": "frida_script_library",
            "output": {
                "scripts": [
                    {
                        "name": s["name"],
                        "category": s["category"],
                        "description": s["description"],
                        "tags": s["tags"],
                        "usage": s["usage"],
                    }
                    for s in scripts
                ],
                "total": len(scripts),
                "available_categories": categories,
            },
        }

    def frida_get_script(self, args: dict) -> dict:
        """Return the JS source of a named built-in script."""
        name = args.get("name", "")
        scripts = list_scripts()
        meta = next((s for s in scripts if s["name"] == name), None)
        if meta is None:
            return {
                "status": "error",
                "tool": "frida_script_library",
                "error": f"Script '{name}' not found.",
                "available": [s["name"] for s in scripts],
            }

        content = get_script_content(name)
        if content is None:
            return {
                "status": "error",
                "tool": "frida_script_library",
                "error": f"Script file for '{name}' is missing from the package.",
            }

        return {
            "status": "ok",
            "tool": "frida_script_library",
            "output": {
                "name": name,
                "category": meta["category"],
                "description": meta["description"],
                "usage": meta["usage"],
                "script": content,
            },
        }

    def frida_run_script(self, args: dict) -> dict:
        """Spawn a package and inject a named built-in script in a single call.

        *config* (E-PY-6) is posted as `{'type':'config', …}` after the
        script loads — the shipped scripts re-scan on receipt. The old
        `var X = …` str.replace injection is gone: quote-bearing values
        could break the generated source. Scripts that predate the
        protocol simply ignore the post, which is also why their
        `var X = ""` first-occurrence lines are kept in the library.
        """
        package = args.get("package", "")
        script_name = args.get("script_name", "")
        extra_config = args.get("config") or {}

        content = get_script_content(script_name)
        if content is None:
            avail = [s["name"] for s in list_scripts()]
            return {
                "status": "error",
                "tool": "frida_script_library",
                "error": f"Script '{script_name}' not found.",
                "available": avail,
            }

        spawn_args = {
            "package": package,
            "script": content,
            **({"config": extra_config} if extra_config else {}),
            **_serial_kw(args),
        }
        return self.frida_spawn(spawn_args)

    # =========================================================================
    # New tools — hluda support
    # =========================================================================

    def frida_spawn_hluda(self, args: dict) -> dict:
        """Spawn via a hluda (StrongR-Frida) server on a non-standard port.

        Hluda renames Frida internals to evade port/module-name detection.
        Important: StrongR-Frida published binaries only through 16.1.11;
        its 17.x tags are source-only, so a Frida 17 client needs a locally
        built hluda server. Otherwise this falls back to the stealth device
        and says the hluda-level bypass is not active.
        """
        try:
            import frida  # type: ignore[import]
        except ImportError:
            return _missing("frida")

        package = args.get("package", "")
        script_src = args.get("script", "")
        script_config = args.get("config") or None
        hluda_port = int(args.get("port") or 27043)  # hluda default differs from stock

        try:
            # Connect to the device, specifying the hluda port
            device_manager = frida.get_device_manager()
            device = device_manager.add_remote_device(
                f"127.0.0.1:{hluda_port}",
                certificate=None,
                origin=None,
                token=None,
                keepalive_interval=-1,
            )
            # add_remote_device is lazy — it succeeds even when nothing is
            # listening. Probe once so a dead endpoint falls back instead of
            # surfacing as a spawn failure (and so a live stock server on the
            # same port is not silently labelled hluda).
            device.enumerate_processes()
            server_used = "hluda-endpoint"
        except Exception:  # noqa: BLE001
            # Fall back to the standard device discovery (hluda may still be
            # reachable over USB or via the configured endpoint).
            try:
                device = _get_frida_device(timeout=10, **_serial_kw(args))
                server_used = "default-device-fallback"
            except Exception as exc2:  # noqa: BLE001
                return {"status": "error", "tool": "frida_hluda", "error": str(exc2)}

        if self._frida_session is not None:
            # a new session replaces the old one — detach it first so its
            # hooks die with it instead of leaking (R7-11)
            self._detach_existing()

        pid = None
        try:
            pid = device.spawn([package])
            session = device.attach(pid)
            self._frida_device = device
            self._frida_session = session
            self._attached_package = package
            self._output_queue = queue.Queue()
            self._pending_output = []  # E-PY-15: a new session starts clean

            result = (
                self._load_script(script_src, config=script_config)
                if script_src
                else {"script_loaded": False}
            )

            device.resume(pid)
            note = (
                f"connected to 127.0.0.1:{hluda_port}; a StrongR-Frida/hluda "
                "server is expected there, but the Frida API does not expose "
                "the server build, so the detection bypass is expected, not "
                "verified — confirm the binary when the claim matters"
                if server_used == "hluda-endpoint" else
                f"fallback: the hluda endpoint on port {hluda_port} was unreachable — "
                "using the default device; Frida detection is NOT bypassed at the "
                "hluda level"
            )
            return {
                "status": "ok",
                "tool": "frida_hluda",
                "output": {
                    "package": package,
                    "pid": pid,
                    "hluda_port": hluda_port,
                    "server": server_used,
                    "server_build_verified": False,
                    "note": note,
                    **result,
                },
            }
        except Exception as exc:  # noqa: BLE001
            if pid is not None:
                # a failure after spawn leaves the app suspended — resume it
                try:
                    device.resume(pid)
                except Exception:  # noqa: BLE001 — best effort
                    pass
            # the (already detached) session and its slots must not stay
            # assigned: frida_status kept reporting the dead session
            self._reset_frida_state()
            return {"status": "error", "tool": "frida_hluda", "error": str(exc),
                    "hint": ("Start a matching hluda server on port 27043. StrongR-Frida has "
                             "no published 17.x binaries; use the stealth msgsvc setup or a "
                             "locally built 17.x hluda server.")}

    def frida_server_push(self, args: dict) -> dict:
        """Push frida-server (or hluda variant) to the device via adb.

        Automatically selects the correct ABI and matches the installed
        frida-tools version.
        """
        try:
            adb = find_adb()
        except AdbResolutionError as exc:
            return _missing("adb", str(exc))
        if adb is None:
            return _missing("adb", "Install Android SDK Platform-Tools")

        abi = args.get("abi", "arm64")      # arm64 | arm | x86_64 | x86 | arm64-v8a | armeabi-v7a
        use_hluda = bool(args.get("hluda", False))
        # A stealth name and a non-default port, so process/port scans on the
        # device do not see "frida".
        stealth_remote = "/data/local/tmp/hluda-server" if use_hluda else "/data/local/tmp/msgsvc"
        remote_path = args.get("remote_path") or stealth_remote
        serial = args.get("serial")

        # Determine frida version
        frida_version: Optional[str] = None
        frida_cli = find_cli("frida")
        version_error = "Could not determine frida version. Is frida-tools installed?"
        if frida_cli:
            try:
                r = subprocess.run([frida_cli, "--version"], capture_output=True, text=True, errors="replace", timeout=5, stdin=subprocess.DEVNULL)
                lines = [ln.strip() for ln in (r.stdout or "").splitlines()
                         if ln.strip() and not ln.lower().startswith("picked up ")]
                if r.returncode == 0 and lines and re.fullmatch(r"\d+\.\d+\.\d+", lines[-1]):
                    frida_version = lines[-1]
                else:
                    version_error = (f"frida --version failed or gave no semver (rc {r.returncode}): "
                                     f"{(r.stderr or r.stdout or '').strip()[:200]}")
            except Exception as exc:  # noqa: BLE001
                version_error = f"frida --version could not run: {exc}"

        if frida_version is None:
            return {
                "status": "error",
                "tool": "frida_server_push",
                "error": version_error,
                "hint": "pip install frida-tools (matching the frida Python module version)",
            }

        # R7-10: the guard allows the Android ABI spellings; map them all
        # explicitly and refuse unknown values instead of defaulting to
        # arm64 (armeabi-v7a pushed a 64-bit server to a 32-bit device).
        abi_map = {"arm64": "android-arm64", "arm": "android-arm",
                   "x86_64": "android-x86_64", "x86": "android-x86",
                   "arm64-v8a": "android-arm64", "armeabi-v7a": "android-arm"}
        android_abi = abi_map.get(abi)
        if android_abi is None:
            return {"status": "error", "tool": "frida_server_push",
                    "error": (f"unknown abi '{abi}' — expected one of "
                              + ", ".join(sorted(abi_map)))}

        # Search common locations. The hluda flag selects the file family
        # (hluda-server-* vs frida-server-*) — 1.10.0 pushed a stock server
        # with hluda: true. The version must match on dot-separated tokens:
        # a substring test made 16.1.1 match 16.1.11.
        server_binary = find_frida_server(frida_version, android_abi, hluda=use_hluda)

        if server_binary is None:
            if use_hluda:
                return {
                    "status": "missing_tool",
                    "tool": "frida_server_push",
                    "error": (f"No local hluda-server binary matched version={frida_version} "
                              f"abi={android_abi}"),
                    "hint": (
                        "StrongR-Frida/hluda publishes built server binaries only through "
                        "16.1.11; its 17.x tags are source-only (the hluwa repository is "
                        "gone). Use the stealth msgsvc server (frida_server_push), or provide "
                        "a locally built hluda-server matching your Frida client.\n"
                        "Releases: https://github.com/hzzheyang/strongR-frida-android/releases"
                    ),
                    "frida_version": frida_version,
                    "expected_abi": android_abi,
                }
            download_url = (
                f"https://github.com/frida/frida/releases/download/{frida_version}/"
                f"frida-server-{frida_version}-{android_abi}.xz"
            )
            return {
                "status": "missing_tool",
                "tool": "frida_server_push",
                "error": f"No matching frida-server binary found for version={frida_version} abi={android_abi}",
                "hint": f"Download from: {download_url}\nSave to: {_tools_dir()}/",
                "frida_version": frida_version,
                "expected_abi": android_abi,
            }

        # A saved .xz is decompressed with lzma first (1.10.0 pushed the
        # compressed file and chmod'ed it as if it were the binary).
        push_path = server_binary
        decompressed_note = None
        if server_binary.suffix == ".xz":
            import lzma

            from android_re_mcp.paths import scratch_dir

            push_path = scratch_dir("frida-server") / server_binary.name[:-len(".xz")]
            push_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                with lzma.open(server_binary) as src, open(push_path, "wb") as dst:
                    shutil.copyfileobj(src, dst)
            except Exception as exc:  # noqa: BLE001 — corrupt archive
                return {"status": "error", "tool": "frida_server_push",
                        "error": (f"cannot decompress {server_binary}: {exc} — "
                                  "save the extracted binary, not the .xz")}
            decompressed_note = f"decompressed {server_binary.name} with lzma before pushing"

        # Push to device (serial goes to every adb call; 1.10.0 ignored it)
        adb_cmd = [adb] + (["-s", serial] if serial else [])
        try:
            push = subprocess.run(
                adb_cmd + ["push", str(push_path), remote_path],
                capture_output=True, text=True, errors="replace", timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if push.returncode != 0:
                return {"status": "error", "tool": "frida_server_push",
                        "error": push.stderr or push.stdout}

            chmod = subprocess.run(
                adb_cmd + ["shell", "chmod", "755", remote_path],
                capture_output=True, text=True, errors="replace", timeout=10,
                stdin=subprocess.DEVNULL,
            )

            if chmod.returncode != 0:
                return {"status": "error", "tool": "frida_server_push",
                        "error": chmod.stderr or chmod.stdout or "chmod failed on the device"}

            adb_text = f"adb -s {serial}" if serial else "adb"
            return {
                "status": "ok",
                "tool": "frida_server_push",
                "output": {
                    "local_binary": str(push_path),
                    "remote_path": remote_path,
                    "frida_version": frida_version,
                    "abi": android_abi,
                    "hluda": use_hluda,
                    "serial": serial,
                    "port": 27043 if use_hluda else 31337,
                    "host_port": 27043 if use_hluda else 31337,
                    "start_command": (
                        f"{adb_text} shell \"su -c '{remote_path} -l 127.0.0.1:"
                        f"{27043 if use_hluda else 31337} >/dev/null 2>&1 &'\""),
                    "adb_forward": (
                        f"{adb_text} forward tcp:{27043 if use_hluda else 31337} "
                        f"tcp:{27043 if use_hluda else 31337}"),
                    "host_endpoint": f"127.0.0.1:{27043 if use_hluda else 31337}",
                    "note": ("Start the server with the returned command (root), run the "
                             "adb forward, then re-run your Frida tool against the host "
                             "endpoint. The server binds 127.0.0.1 on the device only — "
                             "an all-interfaces bind would expose an unauthenticated "
                             "frida-server to the device's network. The stealth name/port "
                             "is the default; pass remote_path for a stock "
                             "/data/local/tmp/frida-server install."),
                    **({"decompressed": decompressed_note} if decompressed_note else {}),
                },
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "frida_server_push", "error": "adb push timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "frida_server_push", "error": str(exc)}

    # =========================================================================
    # New tools — memory dumping (fridump / native)
    # =========================================================================

    def frida_memdump(self, args: dict) -> dict:
        """Dump readable memory regions from the running process to disk.

        Does NOT require the fridump binary — works via the injected Frida
        session. Ranges larger than max_range_mb (default 32) are skipped:
        reading a multi-GB GPU/ashmem mapping into the target's own memory
        triggers the Android low-memory killer, which kills the session
        ("the connection is closed") — seen live on a rooted device.
        """
        if self._frida_session is None:
            return {"status": "error", "tool": "frida_memdump",
                    "error": "No active Frida session. Call frida_attach first."}

        package = args.get("package", self._attached_package or "unknown")
        # E-PY-9: dumps are *output*, not downloaded tooling — they live
        # under data_dir()/dumps, not the tools-download dir.
        default_dir = data_dir() / "dumps" / package
        output_dir = Path(args.get("output_dir", str(default_dir)))
        output_dir.mkdir(parents=True, exist_ok=True)

        try:
            max_range_mb = min(max(1, int(args.get("max_range_mb", 32))), _MAX_RANGE_MB)
        except (TypeError, ValueError, OverflowError):
            # OverflowError: int(float('inf')) raises it, not ValueError
            max_range_mb = 32
        max_range_bytes = max_range_mb * 1024 * 1024
        max_total_mb = _dump_total_mb()
        max_total_bytes = max_total_mb * 1024 * 1024

        dump_script = f"""
var MAX_RANGE = {max_range_bytes};
var MAX_TOTAL = {max_total_bytes};
var ranges = Process.enumerateRanges('rw-');
var skipped = 0;
var skipped_cap = 0;
var sent = 0;
ranges.forEach(function(range) {{
    if (range.size > MAX_RANGE) {{ skipped++; return; }}
    if (sent + range.size > MAX_TOTAL) {{ skipped_cap++; return; }}
    try {{
        var data = range.base.readByteArray(range.size);
        if (data) {{
            send({{
                type: 'range',
                base: range.base.toString(),
                size: range.size,
                module: (function(){{
                    try {{ var m = Process.findModuleByAddress(range.base); return m ? m.name : ''; }}
                    catch(_){{ return ''; }}
                }})()
            }}, data);
            sent += range.size;
        }}
    }} catch(_) {{}}
}});
send({{type: 'done', total_ranges: ranges.length, skipped_large: skipped,
       skipped_cap: skipped_cap, sent_bytes: sent}});
"""

        ranges_written: list[dict] = []
        write_errors: list[dict] = []
        skipped_summary: dict = {}
        done = threading.Event()
        script_errors: list[str] = []

        def on_message(msg: dict, data: Any) -> None:
            if msg.get("type") == "error":
                script_errors.append(str(msg.get("description") or msg))
                done.set()  # the script will not send "done" now
                return
            payload = msg.get("payload", {})
            if not isinstance(payload, dict):
                return
            ptype = payload.get("type")
            if ptype == "range" and data:
                base = payload["base"]
                mod = str(payload.get("module", ""))
                # module names come from the target: keep them as a bounded,
                # filesystem-safe suffix instead of letting a long/unusual
                # name silently drop the range or escape the output dir.
                safe_mod = re.sub(r"[^A-Za-z0-9_.-]", "_", mod)[:64] or "anon"
                filename = output_dir / f"{base}_{safe_mod}.bin"
                try:
                    with open(filename, "wb") as fh:
                        fh.write(data)
                    ranges_written.append({
                        "base": base,
                        "size": payload["size"],
                        "module": mod,
                        "file": str(filename),
                    })
                except Exception as exc:  # noqa: BLE001
                    write_errors.append({"base": base, "module": mod,
                                         "error": str(exc)})
            elif ptype == "done":
                skipped_summary.update(
                    total_ranges=payload.get("total_ranges", 0),
                    skipped_large=payload.get("skipped_large", 0),
                    skipped_cap=payload.get("skipped_cap", 0),
                    sent_bytes=payload.get("sent_bytes", 0),
                )
                done.set()

        try:
            script = attach_log_handler(self._frida_session.create_script(dump_script))
            script.on("message", on_message)
            script.load()
            done.wait(timeout=120)
            script.unload()
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "frida_memdump", "error": str(exc)}
        timed_out = not done.is_set()  # 1.10.0 never said the wait expired

        total_bytes = sum(r["size"] for r in ranges_written)
        ranges_shown, ranges_info = cap_items(ranges_written, "dump fewer ranges per call")
        output = {
            "output_dir": str(output_dir),
            "ranges_written": len(ranges_written),
            "total_bytes": total_bytes,
            "total_ranges": skipped_summary.get("total_ranges", len(ranges_written)),
            "skipped_large": skipped_summary.get("skipped_large", 0),
            "skipped_cap": skipped_summary.get("skipped_cap", 0),
            "max_range_mb": max_range_mb,
            "max_total_mb": max_total_mb,
            "timed_out": timed_out,
            "ranges": ranges_shown,
            "ranges_capped": ranges_info,
            "write_errors": write_errors,
        }
        if script_errors:
            return {"status": "error", "tool": "frida_memdump",
                    "error": f"the dump script failed: {script_errors[0]}", "output": output}
        if write_errors:
            return {"status": "error", "tool": "frida_memdump",
                    "error": f"{len(write_errors)} memory ranges could not be written",
                    "output": output}
        return {"status": "ok", "tool": "frida_memdump", "output": output}

    def frida_find_bytes(self, args: dict) -> dict:
        """Search all rw- process memory for a byte pattern or UTF-8 string."""
        if self._frida_session is None:
            return {"status": "error", "tool": "frida_find_bytes",
                    "error": "No active Frida session. Call frida_attach first."}

        search_str = args.get("search_string", "")
        search_hex = args.get("search_hex", "")
        try:
            max_results = min(100_000, max(1, int(args.get("max_results") or 20)))
        except (TypeError, ValueError):
            max_results = 20

        if not search_str and not search_hex:
            return {"status": "error", "tool": "frida_find_bytes",
                    "error": "Provide 'search_string' or 'search_hex'"}

        scan_script_src = get_script_content("memory_scan")
        if scan_script_src is None:
            return {"status": "error", "tool": "frida_find_bytes",
                    "error": "Built-in memory_scan script not found."}

        matches: list[dict] = []
        finished: dict = {}
        via = "config-protocol"
        done_event = threading.Event()

        def on_message(msg: dict, data: Any) -> None:  # noqa: ARG001
            if msg.get("type") == "error":
                finished["error"] = msg.get("description") or "the scan script failed"
                done_event.set()
                return
            payload = msg.get("payload", {})
            if not isinstance(payload, dict):
                return
            if payload.get("type") == "match":
                matches.append(payload["match"])
            elif payload.get("type") == "scan_complete":
                finished.update(payload)
                done_event.set()

        # E-PY-6: primary path is the config protocol — load the script
        # unpatched, then post {'type':'config', …}; the script scans on
        # receipt. Fallback for runtimes without script.post: the var-line
        # contract (patch `var SEARCH_STRING = "";` first occurrences) —
        # the script then auto-scans at load.
        config = {"SEARCH_STRING": search_str, "SEARCH_HEX": search_hex,
                  "MAX_RESULTS": max_results}
        try:
            script = attach_log_handler(self._frida_session.create_script(scan_script_src))
            script.on("message", on_message)
            script.load()
            try:
                script.post({"type": "config", **config})
            except Exception:  # noqa: BLE001 — runtime without post support
                script.unload()
                via = "patched-script"
                matches.clear()
                finished.clear()
                done_event.clear()
                patched = scan_script_src
                if search_str:
                    # json.dumps quotes+escapes for a JS string literal; the
                    # raw f-string splice let a value with a quote terminate
                    # the literal and inject script (R7-14.1)
                    patched = patched.replace(
                        'var SEARCH_STRING = "";',
                        f'var SEARCH_STRING = {json.dumps(search_str)};', 1
                    )
                if search_hex:
                    patched = patched.replace(
                        'var SEARCH_HEX = "";', f'var SEARCH_HEX = {json.dumps(search_hex)};', 1
                    )
                patched = patched.replace(
                    'var MAX_RESULTS = 50;', f'var MAX_RESULTS = {max_results};', 1
                )
                script = attach_log_handler(self._frida_session.create_script(patched))
                script.on("message", on_message)
                script.load()
            completed = done_event.wait(timeout=60)
            script.unload()
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "frida_find_bytes", "error": str(exc)}

        if finished.get("error"):
            return {"status": "error", "tool": "frida_find_bytes",
                    "error": f"the scan failed: {finished['error']}"}
        output = {
            "pattern": search_hex or search_str,  # the hex pattern wins in the script
            "matches": matches,
            "total": len(matches),
            "via": via,
        }
        if not completed:
            output["scan_complete"] = False
            output["note"] = "the scan was stopped after 60 s, so part of the memory was not searched"
        elif len(matches) >= max_results:
            output["truncated"] = True
            output["hint"] = "the scan stops at max_results; raise it to see more"
        return {"status": "ok", "tool": "frida_find_bytes", "output": output}

    # =========================================================================
    # oracle / java_inspect (opt-in group runtime-extra)
    # =========================================================================

    def _oracle_agent(self) -> Any:
        """The java_oracle agent in the current session, loaded on first use."""
        if self._oracle_script is not None and self._oracle_session is self._frida_session:
            return self._oracle_script
        script = create_agent(self._frida_session, _JAVA_ORACLE_PATH.read_text(encoding="utf-8"))
        script.load()
        self._oracle_script = script
        self._oracle_session = self._frida_session
        return script

    def _oracle_invoke(self, timeout_ms: int) -> Any:
        """invoke(spec, args) for oracle_core: one detached call, waited for up to *timeout_ms*."""
        agent = self._oracle_agent()

        def invoke(spec: dict, args: Any) -> dict:
            try:
                start = agent.exports_sync.call({
                    "className": spec["className"], "method": spec["method"], "params": spec.get("params"),
                    "field": spec.get("field") or "", "args": args, "detach": True})
            except Exception as exc:  # noqa: BLE001 — frida RPC errors (target gone, script destroyed)
                return {"ok": False, "error": f"agent call failed: {exc}"}
            if not start.get("ok"):
                return {"ok": False, "error": str(start.get("error") or "the agent refused the call")}
            call_id = start["callId"]
            deadline = time.monotonic() + timeout_ms / 1000
            delay = 0.02
            while True:
                try:
                    r = agent.exports_sync.result(call_id)
                except Exception as exc:  # noqa: BLE001
                    return {"ok": False, "error": f"agent result failed: {exc}"}
                state = r.get("state")
                if state == "done":
                    return {"ok": True, "reply": r.get("result")}
                if state in ("failed", "unknown"):
                    return {"ok": False, "error": str(r.get("error") or state)}
                if time.monotonic() >= deadline:
                    return {"ok": False, "error": (
                        f"oracle call still running after {timeout_ms} ms; its thread "
                        f"android-re-mcp-oracle-{call_id} stays parked in the target"),
                        "call": {"callId": call_id, "state": "running", "detached": start.get("detached")}}
                time.sleep(delay)
                delay = min(delay * 2, 0.12)

        return invoke

    @staticmethod
    def _runtime_error(tool: str, reason: str, error: str, **extra: Any) -> dict:
        return {"status": "error", "tool": tool, "reason": reason, "error": error, **extra}

    def oracle(self, args: dict) -> dict:
        """Record a call of the target's own Java method, replay it with patched arguments, and
        report which inputs move the output (after AndroidDecryptHub's oracle)."""
        action = args.get("action")
        store = self._oracle_templates
        if action == "list":
            listed = store.listed()
            for t in listed:
                t["stale"] = store.get(t["id"])["session"] is not self._frida_session
                t["baseline"] = oracle_core.to_json(t["baseline"])
            return {"status": "ok", "tool": "oracle", "output": {"oracles": listed, "count": len(listed)}}
        if action == "drop":
            if args.get("id") is None:
                return {"status": "ok", "tool": "oracle", "output": {"dropped": store.clear(), "all": True}}
            if not store.drop(args["id"]):
                return self._runtime_error("oracle", "unknown_oracle", f"unknown oracle id {args['id']}")
            return {"status": "ok", "tool": "oracle", "output": {"dropped": 1, "id": args["id"]}}
        if self._frida_session is None:
            return self._runtime_error("oracle", "no_session",
                                       "No active Frida session: frida_attach or frida_spawn the app first.")
        timeout_ms = int(args.get("timeout_ms") or 20000)
        try:
            invoke = self._oracle_invoke(timeout_ms)
            if action == "record":
                spec = {"className": args["class_name"], "method": args["method"], "params": args.get("params"),
                        "field": args.get("field") or "", "args": args.get("args") or []}
                r = oracle_core.record(store, invoke, spec, args.get("extract") or "result", self._frida_session)
            else:
                if args.get("id") is None:
                    return self._runtime_error("oracle", "bad_arguments", f"{action} needs id")
                t = store.get(args["id"])
                if t is None:
                    return self._runtime_error("oracle", "unknown_oracle",
                                               f"unknown oracle id {args['id']} (record one first)")
                if t["session"] is not self._frida_session:
                    return self._runtime_error("oracle", "stale_oracle", (
                        f"oracle {t['id']} was recorded in a Frida session that has ended (detach, spawn or "
                        "attach since): record it again"))
                if action == "replay":
                    r = oracle_core.replay(t, invoke, args.get("patches") or [])
                    if r["ok"]:
                        r["value"] = oracle_core.to_json(r["value"])
                elif action == "diff":
                    r = oracle_core.diff(t, invoke, args.get("variants") or [])
                else:
                    r = oracle_core.stability(t, invoke, args.get("repeat"), args.get("patches") or [])
        except oracle_core.OracleError as exc:
            return self._runtime_error("oracle", "bad_arguments", str(exc))
        except Exception as exc:  # noqa: BLE001 — loading the agent (bridge, dead target)
            return self._runtime_error("oracle", "agent_failed", f"oracle agent: {exc}")
        if not r.pop("ok"):
            reason = "call_timeout" if "still running" in r["error"] else "call_failed"
            return self._runtime_error("oracle", reason, r.pop("error"), **({"output": r} if r else {}))
        return {"status": "ok", "tool": "oracle", "output": {"action": action, **r}}

    def java_inspect(self, args: dict) -> dict:
        """List a class's members, read or write a field, or call a no-argument method, on a class
        or on the object a static field holds (after AndroidDecryptHub's java_inspect)."""
        if self._frida_session is None:
            return self._runtime_error("java_inspect", "no_session",
                                       "No active Frida session: frida_attach or frida_spawn the app first.")
        action = args.get("action")
        try:
            if action == "invoke":
                if not args.get("method"):
                    return self._runtime_error("java_inspect", "bad_arguments", "invoke needs method")
                timeout_ms = int(args.get("timeout_ms") or 20000)
                r = self._oracle_invoke(timeout_ms)(
                    {"className": args["class_name"], "method": args["method"], "params": "",
                     "field": args.get("field") or ""}, [])
                if not r["ok"]:
                    reason = "call_timeout" if "still running" in r["error"] else "call_failed"
                    return self._runtime_error("java_inspect", reason, r["error"])
                return {"status": "ok", "tool": "java_inspect", "output": {"action": action, **r["reply"]}}
            spec = {"action": action, "className": args["class_name"], "field": args.get("field") or "",
                    "target_field": args.get("target_field") or ""}
            if "value" in args:
                spec["value"] = args["value"]
            r = self._oracle_agent().exports_sync.inspect(spec)
        except Exception as exc:  # noqa: BLE001 — loading the agent, frida RPC errors
            return self._runtime_error("java_inspect", "agent_failed", f"java_inspect agent: {exc}")
        if not r.pop("ok", False):
            return self._runtime_error("java_inspect", "inspect_failed", str(r.get("error") or "inspect failed"))
        return {"status": "ok", "tool": "java_inspect", "output": r}

    # =========================================================================
    # unpack_runtime (opt-in group runtime-extra)
    # =========================================================================

    # ── module_dump / so_reconstruct ──────────────────────────────────────

    _MODULE_DUMP_MAX = 512 * 1024 * 1024

    @staticmethod
    def _root_prefix(serial: Optional[str]) -> "tuple[str, None] | tuple[None, dict]":
        """How to run a command as root: '' when adbd is root (an emulator after adb root),
        'su -c' with Magisk/KernelSU, else the error."""
        from android_re_mcp.handlers.device import _adb, _adb_device_failure

        plain = _adb("shell", "id", serial=serial, timeout=15)
        failure = _adb_device_failure("module_dump", plain, serial)
        if failure:
            return None, failure
        if "uid=0" in (plain.stdout or ""):
            return "", None
        su = _adb("shell", "su -c id", serial=serial, timeout=15)
        if "uid=0" in (su.stdout or ""):
            return "su -c", None
        return None, DynamicHandler._runtime_error(
            "module_dump", "no_root", "reading /proc/<pid>/mem needs root (adbd root or su -c); "
            "with a Frida session attached, method frida reads the module instead")

    def module_dump(self, args: dict) -> dict:
        """Dump every mapping of one loaded module with a manifest, for so_reconstruct (ADH-13)."""
        from android_re_mcp.handlers.device import _adb, _adb_cmd

        tool = "module_dump"
        package, module = args.get("package", ""), args.get("module") or ""
        address = int(args["address"], 16) if args.get("address") else None
        method = args.get("method") or "proc"
        if (address is None) == (not module):
            return self._runtime_error(tool, "bad_arguments", "give module (a library file name) or address "
                                       "(an anonymous image), not both")
        if address is not None and method != "proc":
            return self._runtime_error(tool, "bad_arguments", "address works with method proc only")
        serial = args.get("serial")
        limit = int(args.get("max_mb") or 256) * 1024 * 1024
        out_dir = data_dir() / "moduledump" / package / time.strftime("%Y%m%d-%H%M%S")
        regions: list[dict] = []
        unreadable: list[dict] = []
        prefix = ""
        if method == "frida":
            if self._frida_session is None or self._frida_session.is_detached:
                return self._runtime_error(tool, "no_session", "method frida needs an attached session (frida_attach)")
            rows, pid, failure = self._module_ranges_frida(module)
            if failure:
                return failure
        else:
            prefix, failure = self._root_prefix(serial)
            if failure:
                return failure
            pids = (_adb("shell", f"pidof {package}", serial=serial, timeout=15).stdout or "").split()
            if not pids:
                return self._runtime_error(tool, "not_running", f"{package} is not running; start it first")
            pid = int(pids[0])
            maps_cmd = f"cat /proc/{pid}/maps"
            maps = _adb("shell", f"{prefix} '{maps_cmd}'" if prefix else maps_cmd, serial=serial, timeout=30)
            rows = module_core.parse_maps(maps.stdout or "")
            if not rows:
                return self._runtime_error(tool, "maps_unreadable", f"could not read /proc/{pid}/maps: "
                                           f"{(maps.stderr or maps.stdout or '')[:200]}")
        def read_mem(start: int, size: int) -> "bytes | None":
            dd = f"dd if=/proc/{pid}/mem bs=4096 skip={start // 4096} count={size // 4096} 2>/dev/null"
            cmd = _adb_cmd("exec-out", f"{prefix} '{dd}'" if prefix else dd, serial=serial)
            try:
                return subprocess.run(cmd, capture_output=True, timeout=120, stdin=subprocess.DEVNULL).stdout
            except subprocess.TimeoutExpired:
                return None

        anonymous_elf = []
        if method == "proc":  # loaders decrypt code into anonymous memory: point at any ELF there
            for r in [r for r in rows if module_core.is_anonymous_exec(r)][:64]:
                if (read_mem(r["start"], 4096) or b"")[:4] == b"\x7fELF":
                    anonymous_elf.append({"start": f"{r['start']:#x}", "end": f"{r['end']:#x}", "perms": r["perms"],
                                          "path": r["path"]})
        if address is not None:
            head_row = next((r for r in rows if r["start"] <= address < r["end"]), None)
            if head_row is None or head_row["perms"][0] != "r":
                return self._runtime_error(tool, "module_not_found", f"no readable mapping holds {address:#x}")
            size = module_core.elf_image_size(read_mem(head_row["start"], 4096) or b"")
            picked, paths = module_core.select_anonymous(rows, address, size), [head_row["path"]]
            module = f"anon-{head_row['start']:x}"
        else:
            picked, paths = module_core.select_module(rows, module)
        if not picked:
            reason = "ambiguous_module" if paths else "module_not_found"
            error = (f"{module} is loaded more than once from {paths[0]}" if len(paths) == 1
                     else f"{module} is mapped from {len(paths)} paths: {paths[:5]}" if paths
                     else f"no mapping of {module} in process {pid}")
            return self._runtime_error(tool, reason, error)
        total = sum(r["end"] - r["start"] for r in picked if r["perms"][0] == "r" or method == "proc")
        if total > min(limit, self._MODULE_DUMP_MAX):
            return self._runtime_error(tool, "too_large", f"{module} maps {total} readable bytes; raise max_mb")
        out_dir.mkdir(parents=True, exist_ok=True)
        for r in picked:
            row = {"start": f"{r['start']:#x}", "end": f"{r['end']:#x}", "perms": r["perms"],
                   "file_offset": f"{r['file_offset']:#x}", "path": r["path"],
                   "description": module_core.describe_region(r, paths[0]), "file": None}
            if r.get("outside"):
                row["outside"] = True
            size = r["end"] - r["start"]
            if r["perms"][0] != "r" and method == "frida":  # /proc/<pid>/mem reads PROT_NONE pages, Frida cannot
                unreadable.append({"start": row["start"], "reason": "not readable (" + r["perms"] + ")"})
                regions.append(row)
                continue
            data = r.get("data") if method == "frida" else read_mem(r["start"], size)
            if not data or len(data) != size:
                unreadable.append({"start": row["start"], "reason": f"read {len(data or b'')} of {size} bytes"})
            if data:
                row["file"] = f"{r['start']:x}.bin"
                (out_dir / row["file"]).write_bytes(data)
                row["sha256"] = hashlib.sha256(data).hexdigest()
                row["size"] = len(data)
            regions.append(row)
        base = picked[0]["start"] if address is not None else next(
            (r for r in picked if r["path"] == paths[0] and r["file_offset"] == 0 and not r.get("outside")),
            picked[0])["start"]
        head = next((r for r in regions if r["start"] == f"{base:#x}" and r["file"]), None)
        device_abi = (_adb("shell", "getprop ro.product.cpu.abi", serial=serial, timeout=15).stdout or "").strip()
        arch = module_core.arch_of((out_dir / head["file"]).read_bytes()[:64] if head else b"", paths[0], device_abi)
        manifest = {"package": package, "pid": pid, "module": module, "path": paths[0], "method": method,
                    "base": f"{base:#x}", **arch, "created": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "regions": regions}
        manifest_path = out_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
        output = {"package": package, "pid": pid, "module": module, "path": paths[0], "method": method,
                  "base": manifest["base"], **arch,
                  "region_map": [{k: r[k] for k in ("start", "end", "perms", "description")} for r in regions],
                  "output_dir": str(out_dir), "manifest_path": str(manifest_path),
                  "regions": len(regions), "bytes": sum(r.get("size", 0) for r in regions),
                  "anonymous_elf": anonymous_elf,
                  "unreadable": unreadable,
                  "next_step": f"so_reconstruct manifest_path={manifest_path}"}
        return {"status": "ok", "tool": tool, "output": output}

    def _module_ranges_frida(self, module: str) -> "tuple[list[dict], int | None, dict | None]":
        """The module's ranges with their bytes, read in the attached process."""
        js = """
var m = Process.findModuleByName(%s);
if (m === null) { send({type: 'none'}); } else {
  var end = m.base.add(m.size);
  Process.enumerateRanges({protection: '---', coalesce: false}).forEach(function (r) {
    if (r.base.compare(m.base) < 0 || r.base.compare(end) >= 0) return;
    var info = {type: 'range', start: r.base.toString(), size: r.size, perms: r.protection,
                path: r.file ? r.file.path : '', offset: r.file ? r.file.offset : 0};
    var data = null;
    if (r.protection[0] === 'r') { try { data = r.base.readByteArray(r.size); } catch (e) { info.error = '' + e; } }
    send(info, data);
  });
  send({type: 'done', pid: Process.id});
}
""" % json.dumps(module)
        rows: list[dict] = []
        state: dict = {}
        done = threading.Event()

        def on_message(message: dict, data: Any) -> None:
            payload = message.get("payload") if message.get("type") == "send" else None
            if not isinstance(payload, dict):
                if message.get("type") == "error":
                    state["error"] = str(message.get("description"))
                    done.set()
                return
            if payload.get("type") == "range":
                start = int(payload["start"], 16)
                rows.append({"start": start, "end": start + int(payload["size"]),
                             "perms": (payload["perms"] + "p")[:4], "file_offset": int(payload.get("offset") or 0),
                             "path": payload.get("path") or "", "data": bytes(data) if data else None})
            elif payload.get("type") in ("done", "none"):
                state.update(payload)
                done.set()
        try:
            script = attach_log_handler(self._frida_session.create_script(js))
            script.on("message", on_message)
            script.load()
            done.wait(timeout=120)
            script.unload()
        except Exception as exc:  # noqa: BLE001
            return [], None, self._runtime_error("module_dump", "agent_failed", str(exc))
        if state.get("error"):
            return [], None, self._runtime_error("module_dump", "agent_failed", state["error"])
        if state.get("type") == "none":
            return [], None, self._runtime_error("module_dump", "module_not_found", f"{module} is not loaded")
        return rows, state.get("pid"), None

    @staticmethod
    def so_reconstruct(args: dict) -> dict:
        """Rebuild a loadable ELF from a module_dump manifest (after AndroidDecryptHub's reconstructSo)."""
        tool = "so_reconstruct"
        try:
            manifest, folder = module_core.load_manifest(args.get("manifest_path", ""))
            image, report = module_core.reconstruct(manifest, folder)
        except (OSError, ValueError, KeyError) as exc:
            return {"status": "error", "tool": tool, "reason": "bad_dump", "error": str(exc)}
        out = Path(args.get("output_path") or folder / f"{Path(str(manifest.get('module') or 'module')).stem}"
                   ".reconstructed.so")
        out.write_bytes(image)
        report.update({"output_path": str(out), "module": manifest.get("module"), "base": manifest.get("base"),
                       "note": "original section headers dropped (they are not loaded); section_headers lists "
                               "the minimal table rebuilt from PT_DYNAMIC; file offsets equal virtual addresses, "
                               "so the file opens in disassemblers at the module's own offsets"})
        try:
            import io
            from elftools.elf.dynamic import DynamicSegment
            from elftools.elf.elffile import ELFFile

            elf = ELFFile(io.BytesIO(image))
            dyn = next((seg for seg in elf.iter_segments() if isinstance(seg, DynamicSegment)), None)
            report["dynamic_symbols"] = sum(1 for _ in dyn.iter_symbols()) if dyn is not None else 0
        except Exception as exc:  # noqa: BLE001 — a damaged image still gets written and reported
            report["dynamic_symbols_error"] = str(exc)[:200]
        if report["gap_bytes"]:
            report["warning"] = (f"{report['gap_bytes']} bytes of segment data were not in the dump and are "
                                 "zero in the output")
        return {"status": "ok", "tool": tool, "output": report}

    def unpack_runtime(self, args: dict) -> dict:
        """Spawn the app with dex_dump sending every dex ART opens, then dedupe the dumps by sha256,
        read each with dexfile-cli and flag packer carriers (after AndroidDecryptHub's unpack)."""
        try:
            import frida  # noqa: F401 — availability check; used via _get_frida_device
        except Exception:  # noqa: BLE001 — ImportError or a broken install
            return _missing("frida", "pip install frida")
        package = args.get("package", "")
        wait = int(args.get("wait_seconds") or 20)
        max_bytes = int(args.get("max_dex_bytes") or 128 * 1024 * 1024)
        out_dir = data_dir() / "unpack" / package / time.strftime("%Y%m%d-%H%M%S")
        try:
            device = _get_frida_device(**_serial_kw(args))
            pid = device.spawn([package])
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "unpack_runtime", "error": str(exc)}

        self._detach_existing()
        self._reset_frida_state()
        events: list[dict] = []
        configured = threading.Event()
        detached: dict = {}
        lock = threading.Lock()
        raw_dir = out_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)

        def on_message(message: dict, data: Any) -> None:
            if message.get("type") != "send" or not isinstance(message.get("payload"), dict):
                return
            payload = message["payload"]
            if payload.get("type") != "dex_dump":
                return
            if payload.get("event") == "config":
                configured.set()
                return
            if payload.get("event") != "dumped":
                return
            with lock:
                entry = dict(payload)
                if data:
                    path = raw_dir / f"{len(events):03d}_{entry.get('base', 'x')}.dex"
                    path.write_bytes(data)
                    entry["file"] = str(path)
                events.append(entry)

        session = script = None
        resumed = False
        try:
            session = device.attach(pid)
            session.on("detached", lambda reason, crash=None: detached.setdefault("reason", str(reason)))
            source = (Path(__file__).resolve().parent.parent / "frida_scripts" / "dex_dump.js").read_text(encoding="utf-8")
            script = create_agent(session, source)
            script.on("message", on_message)
            script.load()
            script.post({"type": "config", "WRITE_FILES": "false", "SEND_BYTES": "true", "MAX_BYTES": str(max_bytes)})
            if not configured.wait(_UNPACK_ACK_SECONDS):
                raise RuntimeError(f"dex_dump did not acknowledge its config within {_UNPACK_ACK_SECONDS} s")
            device.resume(pid)
            resumed = True
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline and "reason" not in detached:
                time.sleep(0.25)
            ended_early = detached.get("reason")  # before our own detach below adds one
        except Exception as exc:  # noqa: BLE001
            if not resumed:
                try:
                    device.kill(pid)
                except Exception:  # noqa: BLE001 — best effort
                    pass
            return {"status": "error", "tool": "unpack_runtime", "error": str(exc),
                    "output": {"package": package, "pid": pid, "killed": not resumed}}
        finally:
            for closer in (lambda: script.unload() if script is not None else None,
                           lambda: session.detach() if session is not None else None):
                try:
                    closer()
                except Exception:  # noqa: BLE001 — the process may be gone
                    pass

        with lock:
            dumped = list(events)
        return {"status": "ok", "tool": "unpack_runtime",
                "output": self._unpack_report(package, pid, out_dir, dumped, ended_early, wait)}

    @staticmethod
    def _unpack_report(package: str, pid: int, out_dir: Path, dumped: list[dict], detach_reason: Any,
                       wait: int) -> dict:
        from android_re_mcp.handlers.dex import DexHandler

        dex = DexHandler()
        by_sha: dict[str, dict] = {}
        failed = []
        reader_missing = None
        for event in dumped:
            if not event.get("file"):
                failed.append({k: event.get(k) for k in ("base", "size", "location", "error")})
                continue
            raw = Path(event["file"])
            data = raw.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            if sha in by_sha:
                by_sha[sha]["seen_at"].append(event.get("base"))
                raw.unlink()
                continue
            final = out_dir / f"{sha[:16]}.dex"
            raw.replace(final)
            row: dict = {"path": str(final), "sha256": sha, "size": len(data), "declared_size": event.get("size"),
                         "base": event.get("base"), "seen_at": [event.get("base")], "location": event.get("location"),
                         "magic": event.get("magic")}
            if event.get("truncated"):
                row["truncated"] = True
            counts = None
            info = dex._run("dex_info", ["info", str(final)])
            if info.get("status") == "ok" and isinstance(info.get("result"), dict):
                counts = runtime_dex.cli_counts(info["result"])
                row["reader"] = "dexfile-cli"
            elif info.get("status") == "missing_tool":
                reader_missing = info.get("error")
            else:
                row["read_error"] = str(info.get("error") or info.get("status"))
            if counts is None:
                counts = runtime_dex.header_counts(data)
                if counts is not None:
                    row["reader"] = "header"
            if counts is not None:
                row["version"] = counts["version"]
                if counts.get("parts"):
                    row["parts"] = counts["parts"]
                row.update(runtime_dex.classify_dex(len(data), counts["classes"], counts["methods"]))
            by_sha[sha] = row
        try:
            (out_dir / "raw").rmdir()
        except OSError:
            pass
        dexes = list(by_sha.values())
        out: dict = {
            "package": package, "pid": pid, "output_dir": str(out_dir), "waited_seconds": wait,
            "dumped_events": len(dumped), "unique": len(dexes), "dexes": dexes,
            "real_count": sum(1 for d in dexes if d.get("carrier") is False),
            "carrier_count": sum(1 for d in dexes if d.get("carrier") is True),
            "unclassified_count": sum(1 for d in dexes if "carrier" not in d),
            "truncated_count": sum(1 for d in dexes if d.get("truncated")),
            "limits": [
                "only dex buffers ART opens through DexFileLoader::OpenCommon after the spawn; a packer that never "
                "hands ART its real dex, or one loaded before Frida attached, is not seen",
                "carrier means no classes or more than 1 MiB per class; a dex can declare classes whose code "
                "items are still empty or encrypted, which this does not check",
            ],
        }
        if failed:
            out["failed"] = failed
        if reader_missing:
            out["reader_missing"] = reader_missing
        if detach_reason:
            out["detach_reason"] = detach_reason
            out["warning"] = f"the Frida session ended before the wait was over ({detach_reason})"
        if not dexes:
            out["hint"] = ("no dex was dumped: raise wait_seconds, or drive the app to the screen that loads its "
                           "code (a packer may decrypt only then)")
        return out

    # =========================================================================
    # Internal helpers
    # =========================================================================

    def _load_script(self, src: str, config: Optional[dict] = None) -> dict:
        """Load and run a Frida script; route output to self._output_queue.

        With *config* (E-PY-6), `{'type':'config', ...}` is posted right
        after load. Shipped scripts register a `recv('config', …)` handler
        and re-scan/re-run on receipt; scripts that never recv are simply
        unaffected. This replaces the old str.replace injection into
        `var X = …` lines, which broke on quote-bearing values.
        """
        q = self._output_queue
        script = attach_log_handler(create_agent(self._frida_session, src), queue=q)

        def on_message(message: dict, data: Any) -> None:  # noqa: ARG001
            if message.get("type") == "send":
                q.put(str(message.get("payload", "")))
            elif message.get("type") == "error":
                q.put(f"[FRIDA ERROR] {message.get('description', '')}")

        script.on("message", on_message)
        script.load()
        try:
            if config:
                script.post({**config, "type": "config"})
        except Exception:
            # A loaded script whose config never arrived keeps running hooks in
            # the target; unload it so 'script_loaded: False' is true.
            try:
                script.unload()
            except Exception:  # noqa: BLE001
                pass
            raise
        self._frida_script = script
        return {"script_loaded": True}
