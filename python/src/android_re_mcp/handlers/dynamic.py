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

import json
import logging
import os
import queue
import re
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any, Optional

from android_re_mcp.handlers.caps import cap_items, output_cap
from android_re_mcp.frida_scripts.index import (
    get_categories,
    get_script_content,
    list_scripts,
)

logger = logging.getLogger(__name__)

_TIMEOUT = 120
from android_re_mcp.paths import data_dir, tools_dir

def _tools_dir() -> Path:
    """Late-bound tools dir (1.10.0 froze it at import time, before the
    test fixtures' isolated HOME applied)."""
    return tools_dir()
_MAX_RANGE_MB = 1024


def _check_tool(name: str) -> bool:
    return shutil.which(name) is not None


def frida_endpoint() -> str | None:
    """The configured remote frida endpoint, if any (stealth-server setups).

    A frida-server running under a non-default name on a non-default port
    (renamed binary listening on 0.0.0.0:31337, reached via
    `adb forward tcp:31337 tcp:31337`) is invisible to frida's USB
    discovery. Set ANDROID_RE_MCP_FRIDA_ENDPOINT=127.0.0.1:31337 and every
    frida_* tool connects through that endpoint instead of USB.
    """
    return os.environ.get("ANDROID_RE_MCP_FRIDA_ENDPOINT", "").strip() or None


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


def _get_frida_device(timeout: int = 10):
    """A frida device: the configured endpoint, else USB discovery."""
    import frida  # type: ignore[import]

    endpoint = frida_endpoint()
    if endpoint:
        return frida.get_device_manager().add_remote_device(endpoint)
    return frida.get_usb_device(timeout=timeout)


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

    # =========================================================================
    # Original tools
    # =========================================================================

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
            device = _get_frida_device()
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
            return {
                "status": "ok",
                "tool": "frida",
                "output": {"package": package, "pid": pid, **result},
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "frida", "error": str(exc)}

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
            device = _get_frida_device()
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
            return {"status": "error", "tool": "frida", "error": str(exc)}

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
        self._pending_output = []  # E-PY-15: held-back lines die with the session
        return {"status": "ok", "tool": "frida", "output": {"detached": True}}

    def frida_status(self, args: dict) -> dict:  # noqa: ARG002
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
        if endpoint:
            info["frida_endpoint"] = endpoint

        if usb is not None or endpoint:
            try:
                device = _get_frida_device(timeout=5)
                # A single cheap RPC proves frida-server is alive and
                # answering; enumerate_processes would be much heavier.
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
        try:
            proc = subprocess.run(
                ["objection", "--gadget", package, "run", command],
                capture_output=True, text=True, timeout=_TIMEOUT,
                       stdin=subprocess.DEVNULL,
            )
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "objection",
                "output": {"stdout": proc.stdout, "stderr": proc.stderr},
                "raw": proc.stdout,
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "objection", "error": "Timeout after 120s"}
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
        }
        return self.frida_spawn(spawn_args)

    # =========================================================================
    # New tools — hluda support
    # =========================================================================

    def frida_spawn_hluda(self, args: dict) -> dict:
        """Spawn via hluda (StrongR-Frida) server on a non-standard port.

        Hluda renames Frida internals, defeating port-scan and
        module-name based Frida detection used by enterprise RASP SDKs.
        """
        try:
            import frida  # type: ignore[import]
        except ImportError:
            return _missing("frida")

        package = args.get("package", "")
        script_src = args.get("script", "")
        script_config = args.get("config") or None
        hluda_port = int(args.get("port", 27043))  # hluda default differs from stock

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
            server_used = "hluda-endpoint"
        except Exception:  # noqa: BLE001
            # Fall back to the standard device discovery (hluda may still be
            # reachable over USB or via the configured endpoint).
            try:
                device = _get_frida_device(timeout=10)
                server_used = "stock-usb-fallback"
            except Exception as exc2:  # noqa: BLE001
                return {"status": "error", "tool": "frida_hluda", "error": str(exc2)}

        if self._frida_session is not None:
            # a new session replaces the old one — detach it first so its
            # hooks die with it instead of leaking (R7-11)
            try:
                self._frida_session.detach()
            except Exception:  # noqa: BLE001 — already gone
                pass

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
            note = ("Using hluda/StrongR-Frida — Frida detection bypassed at server level"
                    if server_used == "hluda-endpoint" else
                    f"fallback: the hluda endpoint on port {hluda_port} was unreachable — "
                    "using the stock device, Frida detection is NOT bypassed at server level")
            return {
                "status": "ok",
                "tool": "frida_hluda",
                "output": {
                    "package": package,
                    "pid": pid,
                    "hluda_port": hluda_port,
                    "server": server_used,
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
            return {"status": "error", "tool": "frida_hluda", "error": str(exc),
                    "hint": "Ensure hluda frida-server is running: adb shell /data/local/tmp/frida-server &"}

    def frida_server_push(self, args: dict) -> dict:
        """Push frida-server (or hluda variant) to the device via adb.

        Automatically selects the correct ABI and matches the installed
        frida-tools version.
        """
        if not _check_tool("adb"):
            return _missing("adb", "Install Android SDK Platform-Tools")

        abi = args.get("abi", "arm64")      # arm64 | arm | x86_64 | x86 | arm64-v8a | armeabi-v7a
        use_hluda = bool(args.get("hluda", False))
        remote_path = args.get("remote_path", "/data/local/tmp/frida-server")
        serial = args.get("serial")

        # Determine frida version
        frida_version: Optional[str] = None
        if _check_tool("frida"):
            try:
                r = subprocess.run(["frida", "--version"], capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL)
                frida_version = r.stdout.strip()
            except Exception:  # noqa: BLE001
                pass

        if frida_version is None:
            return {
                "status": "error",
                "tool": "frida_server_push",
                "error": "Could not determine frida version. Is frida-tools installed?",
                "hint": "pip install frida-tools",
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
        version_re = re.compile(rf"(?<![\d.]){re.escape(frida_version)}(?![\d.])")
        search_dirs = [_tools_dir(), Path("/opt/frida")]
        server_binary: Optional[Path] = None
        for d in search_dirs:
            if not d.exists():
                continue
            for f in d.iterdir():
                lower = f.name.lower()
                if not f.is_file():
                    continue
                if use_hluda and "hluda" not in lower:
                    continue
                if not use_hluda and "frida-server" not in lower:
                    continue
                if android_abi not in f.name or not version_re.search(f.name):
                    continue
                server_binary = f
                break
            if server_binary:
                break

        if server_binary is None:
            download_url = (
                f"https://github.com/frida/frida/releases/download/{frida_version}/"
                f"frida-server-{frida_version}-{android_abi}.xz"
            )
            if use_hluda:
                download_url = (
                    f"https://github.com/hluwa/strongR-frida-android/releases/download/"
                    f"{frida_version}/hluda-server-{frida_version}-{android_abi}"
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
        adb_cmd = ["adb"] + (["-s", serial] if serial else [])
        try:
            push = subprocess.run(
                adb_cmd + ["push", str(push_path), remote_path],
                capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL,
            )
            if push.returncode != 0:
                return {"status": "error", "tool": "frida_server_push",
                        "error": push.stderr or push.stdout}

            chmod = subprocess.run(
                adb_cmd + ["shell", "chmod", "755", remote_path],
                capture_output=True, text=True, timeout=10,
                stdin=subprocess.DEVNULL,
            )

            if chmod.returncode != 0:
                return {"status": "error", "tool": "frida_server_push",
                        "error": chmod.stderr or chmod.stdout or "chmod failed on the device"}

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
                    "start_command": f"adb shell {remote_path} &",
                    "note": "Start the server then re-run your Frida tool.",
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

        dump_script = f"""
var MAX_RANGE = {max_range_bytes};
var ranges = Process.enumerateRanges('rw-');
var skipped = 0;
var results = [];
ranges.forEach(function(range) {{
    if (range.size > MAX_RANGE) {{ skipped++; return; }}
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
        }}
    }} catch(_) {{}}
}});
send({{type: 'done', total_ranges: ranges.length, skipped_large: skipped}});
"""

        ranges_written: list[dict] = []
        skipped_summary: dict = {}
        done = threading.Event()

        def on_message(msg: dict, data: Any) -> None:
            payload = msg.get("payload", {})
            if not isinstance(payload, dict):
                return
            ptype = payload.get("type")
            if ptype == "range" and data:
                base = payload["base"]
                mod = payload.get("module", "")
                filename = output_dir / f"{base}_{mod or 'anon'}.bin"
                try:
                    with open(filename, "wb") as fh:
                        fh.write(data)
                    ranges_written.append({
                        "base": base,
                        "size": payload["size"],
                        "module": mod,
                        "file": str(filename),
                    })
                except Exception:  # noqa: BLE001
                    pass
            elif ptype == "done":
                skipped_summary.update(
                    total_ranges=payload.get("total_ranges", 0),
                    skipped_large=payload.get("skipped_large", 0),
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
        return {
            "status": "ok",
            "tool": "frida_memdump",
            "output": {
                "output_dir": str(output_dir),
                "ranges_written": len(ranges_written),
                "total_bytes": total_bytes,
                "total_ranges": skipped_summary.get("total_ranges", len(ranges_written)),
                "skipped_large": skipped_summary.get("skipped_large", 0),
                "max_range_mb": max_range_mb,
                "timed_out": timed_out,
                "ranges": ranges_shown,
                "ranges_capped": ranges_info,
            },
        }

    def frida_find_bytes(self, args: dict) -> dict:
        """Search all rw- process memory for a byte pattern or UTF-8 string."""
        if self._frida_session is None:
            return {"status": "error", "tool": "frida_find_bytes",
                    "error": "No active Frida session. Call frida_attach first."}

        search_str = args.get("search_string", "")
        search_hex = args.get("search_hex", "")
        max_results = int(args.get("max_results", 20))

        if not search_str and not search_hex:
            return {"status": "error", "tool": "frida_find_bytes",
                    "error": "Provide 'search_string' or 'search_hex'"}

        scan_script_src = get_script_content("memory_scan")
        if scan_script_src is None:
            return {"status": "error", "tool": "frida_find_bytes",
                    "error": "Built-in memory_scan script not found."}

        matches: list[dict] = []
        done_event = threading.Event()

        def on_message(msg: dict, data: Any) -> None:  # noqa: ARG001
            payload = msg.get("payload", {})
            if not isinstance(payload, dict):
                return
            if payload.get("type") == "match":
                matches.append(payload["match"])
            elif payload.get("type") == "scan_complete":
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
                matches.clear()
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
            done_event.wait(timeout=60)
            script.unload()
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "frida_find_bytes", "error": str(exc)}

        return {
            "status": "ok",
            "tool": "frida_find_bytes",
            "output": {
                "pattern": search_str or search_hex,
                "matches": matches,
                "total": len(matches),
                "via": "config-protocol",
            },
        }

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
        script = attach_log_handler(self._frida_session.create_script(src), queue=q)

        def on_message(message: dict, data: Any) -> None:  # noqa: ARG001
            if message.get("type") == "send":
                q.put(str(message.get("payload", "")))
            elif message.get("type") == "error":
                q.put(f"[FRIDA ERROR] {message.get('description', '')}")

        script.on("message", on_message)
        script.load()
        if config:
            script.post({"type": "config", **config})
        self._frida_script = script
        return {"script_loaded": True}
