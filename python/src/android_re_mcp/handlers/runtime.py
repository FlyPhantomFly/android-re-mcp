"""
handlers/runtime.py — supervised runtime confirmation wrapper.

Tool: runtime_monitor

One bounded run: captures device state, optionally captures logcat with a
filter, spawns the package with a built-in Frida monitor script for duration_s,
drains normalized messages/logcat lines, always detaches/stops, and labels the
output as device-observed evidence.
"""

from __future__ import annotations

import importlib
import json
import subprocess
import threading
import time
from typing import Optional

from android_re_mcp.clitools import AdbResolutionError, find_adb
from android_re_mcp.frida_scripts.index import get_script_content, list_scripts
from android_re_mcp.handlers.caps import output_cap


def _adb_prefix(serial: Optional[str]) -> Optional[list[str]]:
    try:
        adb = find_adb()
    except AdbResolutionError:
        return None
    if not adb:
        return None
    cmd = [adb]
    if serial:
        cmd += ["-s", serial]
    return cmd


def _collect_device_state(serial: Optional[str] = None) -> dict:
    """Best-effort adb shell snapshot: identity, SELinux, Android version, model."""
    prefix = _adb_prefix(serial)
    if prefix is None:
        return {"available": False, "error": "adb not found on PATH"}
    command = (
        "id; getenforce; getprop ro.build.version.release; "
        "getprop ro.build.version.sdk; getprop ro.product.model"
    )
    try:
        proc = subprocess.run(
            [*prefix, "shell", command],
            capture_output=True, text=True, errors="replace",
            timeout=15, stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return {"available": False, "error": "adb shell timed out after 15s"}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc)}
    lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
    if proc.returncode != 0 and not lines:
        return {"available": False,
                "error": ((proc.stderr or proc.stdout or "").strip() or f"adb shell exited {proc.returncode}")[:300]}
    state: dict = {"available": True, "lines": lines[:10]}
    for index, key in enumerate(("identity", "selinux", "android_release", "sdk", "model")):
        if index < len(lines):
            state[key] = lines[index]
    return state


class _LogcatCapture:
    """Non-blocking `adb logcat` reader with a bounded line buffer."""

    def __init__(self, serial: Optional[str], filter_text: str) -> None:
        self._serial = serial
        self._filter_text = filter_text
        self._prefix = _adb_prefix(serial)
        self._proc: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None
        self._lines: list[str] = []
        self._total = 0
        self._lock = threading.Lock()
        self.started = False
        self.error: Optional[str] = None
        self.since: Optional[str] = None

    def _device_now(self) -> str:
        """`-T` value for logcat: the device clock now, else the last line only.

        Without -T, logcat replays the whole buffer first (thousands of lines
        on a busy phone), which would fill the capture with history.
        """
        assert self._prefix is not None
        try:
            proc = subprocess.run([*self._prefix, "shell", "date", "+%s"], capture_output=True,
                                  text=True, errors="replace", timeout=10, stdin=subprocess.DEVNULL)
            epoch = (proc.stdout or "").strip()
            if proc.returncode == 0 and epoch.isdigit():
                return f"{epoch}.000"
        except Exception:  # noqa: BLE001 — fall back to the newest line only
            pass
        return "1"

    def start_capture(self) -> bool:
        if self._prefix is None:
            self.error = "adb not found on PATH"
            return False
        try:
            from android_re_mcp import guard

            filter_tokens = guard.logcat_filter_tokens(self._filter_text, "logcat_filter",
                                                      max_chars=200, max_tokens=10)
            self.since = self._device_now()
            cmd = [*self._prefix, "logcat", "-T", self.since, *filter_tokens]
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
            )
        except Exception as exc:  # noqa: BLE001
            self.error = str(exc)
            return False
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()
        self.started = True
        return True

    def _reader(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                with self._lock:
                    self._total += 1
                    if len(self._lines) < 5000:
                        self._lines.append(line.rstrip("\n"))
        except Exception:  # noqa: BLE001
            pass

    def stop_capture(self) -> dict:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:  # noqa: BLE001
                    pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with self._lock:
            lines = list(self._lines)
            total = self._total
        cap = output_cap()
        shown = lines if cap <= 0 else lines[:cap]
        out: dict = {
            "enabled": True,
            "filter": self._filter_text,
            "since": self.since,
            "started": self.started,
            "lines": shown,
            "total": total,
            "truncated": len(lines) > len(shown) or total > len(lines),
        }
        if total > len(lines):
            out["dropped"] = total - len(lines)
            out["hint_dropped"] = f"{total - len(lines)} line(s) exceeded the 5000-line capture buffer and were not retained"
        if self.error:
            out["error"] = self.error
        elif proc is not None and proc.returncode not in (None, 0, -15):
            out["exit_code"] = proc.returncode
        return out


def _run_frida_monitor(package: str, content: str, config: Optional[dict],
                       duration_s: float, serial: Optional[str] = None) -> dict:
    """Spawn with Frida, load the built-in script, collect messages, always detach."""
    try:
        frida = importlib.import_module("frida")
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "missing_tool",
            "error": "frida is not installed in this Python environment.",
            "hint": "Run android-re-mcp --setup, or pip install frida.",
            "detail": str(exc),
        }
    try:
        from android_re_mcp.handlers.dynamic import _get_frida_device, attach_log_handler, create_agent
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"cannot import frida device helper: {exc}"}

    messages: list[dict] = []
    total = {"count": 0}

    class _LogSink:
        """Routes frida console.log messages into this run's bounded message list."""

        def __init__(self) -> None:
            self.items: list[str] = []
            self.total = 0

        def put(self, line: str) -> None:
            self.total += 1
            if len(self.items) < 5000:
                self.items.append(str(line)[:4000])

    log_sink = _LogSink()
    result: dict = {
        "status": "ok",
        "frida_version": getattr(frida, "__version__", "unknown"),
        "pid": None,
        "attached": False,
        "resumed": False,
        "script_loaded": False,
        "config_sent": False,
        "detached": False,
        "messages": [],
        "total_messages": 0,
        "truncated": False,
    }
    device = None
    session = None
    pid = None
    detached_ev = threading.Event()
    watch = {"running": False, "early_reason": None}

    def on_detached(*args) -> None:
        reason = str(args[0]) if args and args[0] is not None else "detached"
        if watch["running"]:
            watch["early_reason"] = reason
            detached_ev.set()

    def on_message(message: dict, data: object = None) -> None:  # noqa: ARG001
        total["count"] += 1
        if len(messages) >= 5000:
            return
        kind = str(message.get("type", "message"))
        if kind == "send":
            payload = message.get("payload", "")
            text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
        elif kind == "error":
            text = "[FRIDA ERROR] " + str(message.get("description", ""))
        else:
            text = str(message.get("description") or message)
        messages.append({"type": kind, "text": text[:4000]})

    try:
        device = _get_frida_device(timeout=10, **({"serial": serial} if serial else {}))
        result["device"] = str(getattr(device, "id", "") or "")
        pid = device.spawn([package])
        result["pid"] = pid
        session = device.attach(pid)
        result["attached"] = True
        try:
            session.on("detached", on_detached)
        except Exception:  # noqa: BLE001 — session mocks/older runtimes without signals
            pass
        script = attach_log_handler(create_agent(session, content), log_sink)
        script.on("message", on_message)
        script.load()
        result["script_loaded"] = True
        if config:
            script.post({**config, "type": "config"})
            result["config_sent"] = True
        device.resume(pid)
        result["resumed"] = True
        deadline = time.monotonic() + duration_s
        watch["running"] = True
        while not detached_ev.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            detached_ev.wait(min(0.1, remaining))
    except Exception as exc:  # noqa: BLE001
        result["status"] = "error"
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        watch["running"] = False
        if session is not None:
            try:
                session.detach()
                result["detached"] = True
            except Exception as exc:  # noqa: BLE001
                result["detach_error"] = str(exc)
        # an app that never got resumed would stay frozen on its start screen
        if pid is not None and device is not None and not result["resumed"]:
            try:
                device.kill(pid)
            except Exception:  # noqa: BLE001
                pass

    if watch["early_reason"] is not None:
        result["detached_early"] = True
        result["detach_reason"] = watch["early_reason"]
        result["warning"] = (f"the target detached before duration_s elapsed ({watch['early_reason']}); "
                             "observations cover only the time it ran")
    elif result.get("detach_error") and result["status"] == "ok":
        result["warning"] = f"Frida session detach failed at cleanup: {result['detach_error']}"

    for line in log_sink.items:
        messages.append({"type": "log", "text": line})
    cap = output_cap()
    shown = messages if cap <= 0 else messages[:cap]
    result["messages"] = shown
    result["total_messages"] = total["count"] + log_sink.total
    result["truncated"] = (
        len(messages) > len(shown)
        or (total["count"] + log_sink.total) > len(messages)
    )
    return result


class RuntimeMonitorHandler:
    """Supervised, bounded runtime monitor tool."""

    _SERIALIZE = True

    def runtime_monitor(self, args: dict) -> dict:
        package = args.get("package", "")
        script_name = args.get("script_name", "")
        duration_s = args.get("duration_s", 10)
        config = args.get("config")
        serial = args.get("serial")
        logcat_filter = args.get("logcat_filter")

        if not isinstance(package, str) or not package:
            return {"status": "error", "tool": "runtime_monitor",
                    "error": "package must be a non-empty Android package name"}
        if not isinstance(script_name, str) or not script_name:
            return {"status": "error", "tool": "runtime_monitor",
                    "error": "script_name must be a non-empty string"}
        content = get_script_content(script_name)
        if content is None:
            available = [s["name"] for s in list_scripts()]
            return {"status": "error", "tool": "runtime_monitor",
                    "error": f"Script '{script_name}' not found.",
                    "available": available}
        if isinstance(duration_s, bool) or not isinstance(duration_s, (int, float)):
            return {"status": "error", "tool": "runtime_monitor",
                    "error": "duration_s must be a number between 0.1 and 300"}
        duration = float(duration_s)
        if not 0.1 <= duration <= 300:
            return {"status": "error", "tool": "runtime_monitor",
                    "error": "duration_s must be between 0.1 and 300 seconds"}
        if config is not None:
            if not isinstance(config, dict):
                return {"status": "error", "tool": "runtime_monitor",
                        "error": "config must be an object"}
            try:
                encoded = json.dumps(config)
            except (TypeError, ValueError) as exc:
                return {"status": "error", "tool": "runtime_monitor",
                        "error": f"config is not JSON-serializable: {exc}"}
            if len(encoded.encode("utf-8")) > 65536:
                return {"status": "error", "tool": "runtime_monitor",
                        "error": "config is larger than 64 KiB"}
        if serial is not None and (not isinstance(serial, str) or not serial):
            return {"status": "error", "tool": "runtime_monitor",
                    "error": "serial must be a non-empty string"}
        if logcat_filter is not None:
            if (not isinstance(logcat_filter, str) or not logcat_filter.strip()
                    or "\x00" in logcat_filter or "\n" in logcat_filter or "\r" in logcat_filter
                    or len(logcat_filter) > 200 or len(logcat_filter.split()) > 10):
                return {"status": "error", "tool": "runtime_monitor",
                        "error": "logcat_filter must be a single-line adb logcat filter (max 200 chars, 10 tokens)"}
            from android_re_mcp import guard

            try:
                guard.logcat_filter_tokens(logcat_filter, "logcat_filter", max_chars=200, max_tokens=10)
            except guard.GuardError as exc:
                return {"status": "error", "tool": "runtime_monitor", "error": str(exc)}

        device_state = {"serial": serial, **_collect_device_state(serial)}
        capture: Optional[_LogcatCapture] = None
        if logcat_filter is not None:
            capture = _LogcatCapture(serial, logcat_filter.strip())
            capture.start_capture()
        try:
            frida_result = _run_frida_monitor(package, content, config, duration, serial)
        except Exception as exc:  # noqa: BLE001 — never leak a session/capture on an exception
            frida_result = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
        logcat = capture.stop_capture() if capture is not None else {
            "enabled": False, "lines": [], "total": 0, "truncated": False,
        }
        frida_result = frida_result if isinstance(frida_result, dict) else {
            "status": "error", "error": "monitor returned a non-object result",
        }

        cleanup = {
            "frida_detached": bool(frida_result.get("detached", False)),
            "logcat_stopped": bool(logcat.get("started", False)) or capture is None,
        }
        if frida_result.get("status") == "missing_tool":
            return {
                "status": "missing_tool",
                "tool": "runtime_monitor",
                "error": frida_result.get("error", "frida is not installed"),
                "hint": frida_result.get("hint", "Run android-re-mcp --setup, or pip install frida."),
                "output": {
                    "package": package,
                    "device_state": device_state,
                    "cleanup": cleanup,
                    "logcat": logcat,
                },
            }
        if frida_result.get("status") != "ok":
            return {
                "status": "error",
                "tool": "runtime_monitor",
                "error": str(frida_result.get("error", "frida monitor failed")),
                "output": {
                    "package": package,
                    "script_name": script_name,
                    "duration_s": duration,
                    "device_state": device_state,
                    "frida": {k: v for k, v in frida_result.items()
                              if k not in ("status", "error", "messages")},
                    "messages": frida_result.get("messages", []),
                    "logcat": logcat,
                    "cleanup": cleanup,
                },
            }

        messages = frida_result.get("messages") or []
        observations: list[dict] = []
        for item in messages:
            observations.append({
                "source": "frida",
                "script": script_name,
                "type": item.get("type", "message"),
                "text": item.get("text", ""),
                "provenance": "device_observed",
            })
        for line in logcat.get("lines") or []:
            observations.append({
                "source": "logcat",
                "text": line,
                "provenance": "device_observed",
            })
        total_observations = int(frida_result.get("total_messages", len(messages))) + int(logcat.get("total", 0))
        cap = output_cap()
        shown_observations = observations if cap <= 0 else observations[:cap]
        truncated = (
            bool(frida_result.get("truncated")) or bool(logcat.get("truncated"))
            or len(observations) > len(shown_observations)
        )

        endpoint = None
        try:
            from android_re_mcp.handlers.dynamic import frida_endpoint

            endpoint = frida_endpoint()
        except Exception:  # noqa: BLE001
            endpoint = None

        return {
            "status": "ok",
            "tool": "runtime_monitor",
            "output": {
                "package": package,
                "script_name": script_name,
                "duration_s": duration,
                "serial": serial,
                "device_state": device_state,
                "frida": {
                    "version": frida_result.get("frida_version"),
                    "endpoint": endpoint,
                    "device": frida_result.get("device"),
                    "pid": frida_result.get("pid"),
                    "attached": frida_result.get("attached"),
                    "resumed": frida_result.get("resumed"),
                    "script_loaded": frida_result.get("script_loaded"),
                    "config_sent": frida_result.get("config_sent"),
                    "detached": frida_result.get("detached"),
                    **({"detach_error": frida_result["detach_error"]} if frida_result.get("detach_error") else {}),
                    **({"detached_early": True, "detach_reason": frida_result.get("detach_reason")}
                       if frida_result.get("detached_early") else {}),
                    "total_messages": frida_result.get("total_messages", len(messages)),
                    "truncated": bool(frida_result.get("truncated")),
                },
                **({"warning": frida_result["warning"]} if frida_result.get("warning") else {}),
                "messages": messages,
                "logcat": logcat,
                "observations": shown_observations,
                "observations_total": total_observations,
                "observations_truncated": truncated,
                "cleanup": cleanup,
                "limitations": [
                    "The monitor runs one bounded Frida script injection plus optional logcat capture; it does not "
                    "automatically exercise every UI or deep-link path.",
                    "Device-observed messages are runtime evidence, not proof of exploitability; record device "
                    "state and app build with findings.",
                ],
            },
        }
