"""
handlers/frida_server.py — start, stop and check the device's frida-server (GAP-25).

Tool: frida_server (action start | stop | status)

``start`` runs the pushed server as root bound to 127.0.0.1:<port>, adds ``adb forward tcp:<port>
tcp:<port>`` only when no forward serves that port, waits until Frida answers through it, and records
exactly what it started (pid, forward) per device. ``stop`` undoes only that record: it kills the pid
it started, after checking /proc/<pid>/cmdline still names the server, and removes only the forward it
added. ``status`` changes nothing. The outputs it parses (``netstat -tlnp``, ``--version``,
``adb forward --list``) were captured on an Android 16 phone; see tests/fixtures/frida_server/.
"""

from __future__ import annotations

import re
import time
from typing import Optional

DEFAULT_REMOTE_PATH = "/data/local/tmp/msgsvc"
DEFAULT_PORT = 31337
_READY_SECONDS = 10.0
_SEMVER = re.compile(r"\d+\.\d+\.\d+")


def parse_netstat_listener(text: str, port: int) -> Optional[dict]:
    """The TCP listener on *port* from ``netstat -tlnp``: ``{address, pid, program}`` or None.

    toybox prints ``tcp 0 0 127.0.0.1:31337 0.0.0.0:* LISTEN 25323/msgsvc``; without root the last
    column is ``-``, so pid and program are None.
    """
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or not parts[0].startswith("tcp") or "LISTEN" not in parts:
            continue
        local = parts[3]
        if local.rpartition(":")[2] != str(port):
            continue
        owner = parts[parts.index("LISTEN") + 1] if parts.index("LISTEN") + 1 < len(parts) else "-"
        pid_text, _, program = owner.partition("/")
        return {"address": local, "pid": int(pid_text) if pid_text.isdigit() else None,
                "program": program or None}
    return None


def parse_proc_net_tcp_listener(text: str, port: int) -> Optional[dict]:
    """The listener on *port* from ``/proc/net/tcp`` or ``tcp6`` (state 0A), for a shell without root."""
    wanted = f"{port:04X}"
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":
            continue
        address, _, hex_port = parts[1].partition(":")
        if hex_port.upper() != wanted:
            continue
        if len(address) == 8:
            octets = [str(int(address[i:i + 2], 16)) for i in range(6, -1, -2)]
            shown = ".".join(octets)
        else:
            shown = address
        return {"address": f"{shown}:{port}", "pid": None, "program": None}
    return None


def parse_forwards(text: str) -> list[dict]:
    """``adb forward --list`` lines as ``{serial, local, remote}``."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3:
            rows.append({"serial": parts[0], "local": parts[1], "remote": parts[2]})
    return rows


def version_matches(server: Optional[str], host: Optional[str]) -> Optional[bool]:
    if not server or not host:
        return None
    return server == host


class FridaServerHandler:
    """Lifecycle of one frida-server per device, remembering what this server process changed."""

    def __init__(self) -> None:
        # serial -> {"pid", "port", "remote_path", "forward_added", "started_at"}
        self._started: dict[str, dict] = {}

    # ── adb plumbing (patched in the tests with captured output) ────────────

    @staticmethod
    def _adb(*args: str, serial: Optional[str] = None, timeout: int = 20):
        from android_re_mcp.handlers.device import _adb

        return _adb(*args, serial=serial, timeout=timeout)

    @staticmethod
    def _host_frida_version() -> Optional[str]:
        try:
            import frida  # type: ignore[import]
        except ImportError:
            return None
        return getattr(frida, "__version__", None)

    @staticmethod
    def _frida_answers(port: int) -> tuple[bool, Optional[str]]:
        """Whether a frida-server answers on the host's 127.0.0.1:<port>."""
        try:
            import frida  # type: ignore[import]

            device = frida.get_device_manager().add_remote_device(f"127.0.0.1:{port}")
            device.get_frontmost_application()
            return True, None
        except Exception as exc:  # noqa: BLE001 — not (yet) answering
            return False, str(exc)[:200]

    @staticmethod
    def _sleep(seconds: float) -> None:
        time.sleep(seconds)

    # ── helpers ──────────────────────────────────────────────────────────

    def _error(self, reason: str, error: str, **extra) -> dict:
        return {"status": "error", "tool": "frida_server", "reason": reason, "error": error, **extra}

    def _device_serial(self, serial: Optional[str]) -> "tuple[Optional[str], Optional[dict]]":
        from android_re_mcp.handlers.device import _adb_device_failure

        proc = self._adb("get-serialno", serial=serial, timeout=10)
        failure = _adb_device_failure("frida_server", proc, serial)
        if failure:
            return None, failure
        found = (proc.stdout or "").strip()
        if proc.returncode != 0 or not found or found == "unknown":
            return None, self._error("device_unavailable", (proc.stderr or "adb reached no device").strip()[:200],
                                     hint="adb_devices shows which devices are attached and their state")
        return found, None

    def _root_prefix(self, serial: str) -> Optional[str]:
        """'' when adbd runs as root, 'su -c' with Magisk/KernelSU, None without root."""
        plain = self._adb("shell", "id", serial=serial, timeout=15)
        if "uid=0" in (plain.stdout or ""):
            return ""
        su = self._adb("shell", "su -c id", serial=serial, timeout=15)
        if "uid=0" in (su.stdout or ""):
            return "su -c"
        return None

    def _shell_root(self, serial: str, prefix: str, command: str, timeout: int = 20):
        if prefix:
            return self._adb("shell", f"{prefix} '{command}'", serial=serial, timeout=timeout)
        return self._adb("shell", command, serial=serial, timeout=timeout)

    def _listener(self, serial: str, prefix: Optional[str], port: int) -> Optional[dict]:
        if prefix is not None:
            proc = self._shell_root(serial, prefix, "netstat -tlnp")
            if proc.returncode == 0:
                return parse_netstat_listener(proc.stdout or "", port)
        proc = self._adb("shell", "cat /proc/net/tcp /proc/net/tcp6", serial=serial)
        return parse_proc_net_tcp_listener(proc.stdout or "", port)

    def _server_version(self, serial: str, prefix: Optional[str], remote_path: str) -> dict:
        proc = (self._shell_root(serial, prefix, f"{remote_path} --version") if prefix is not None
                else self._adb("shell", f"{remote_path} --version", serial=serial))
        lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
        if proc.returncode == 0 and lines and _SEMVER.fullmatch(lines[-1]):
            return {"version": lines[-1]}
        err = ((proc.stderr or "") + (proc.stdout or "")).strip()
        missing = proc.returncode == 127 or "not found" in err
        return {"version": None, "missing": missing, "detail": err.splitlines()[-1][:200] if err else None}

    def _forwards(self) -> list[dict]:
        proc = self._adb("forward", "--list", timeout=10)
        return parse_forwards(proc.stdout or "") if proc.returncode == 0 else []

    def _cmdline(self, serial: str, prefix: str, pid: int) -> str:
        proc = self._shell_root(serial, prefix, f"cat /proc/{pid}/cmdline")
        return (proc.stdout or "").replace("\x00", " ").strip() if proc.returncode == 0 else ""

    def _status_fields(self, serial: str, prefix: Optional[str], remote_path: str, port: int) -> dict:
        listener = self._listener(serial, prefix, port)
        version = self._server_version(serial, prefix, remote_path)
        host = self._host_frida_version()
        local = f"tcp:{port}"
        forwards = [f for f in self._forwards() if f["local"] == local or f["serial"] == serial]
        own = self._started.get(serial)
        fields = {
            "serial": serial,
            "port": port,
            "remote_path": remote_path,
            "root": prefix is not None,
            "listening": listener is not None,
            "listener": listener,
            "server_version": version.get("version"),
            "host_frida_version": host,
            "version_match": version_matches(version.get("version"), host),
            "forwards": forwards,
            "port_forwarded": any(f["local"] == local and f["serial"] == serial for f in forwards),
            "started_here": own,
        }
        if version.get("missing"):
            fields["server_missing"] = True
        if version.get("detail") and not version.get("version"):
            fields["version_detail"] = version["detail"]
        if fields["version_match"] is False:
            fields["version_note"] = (f"device server {version.get('version')} and host frida {host} differ: "
                                      "attach can fail or misbehave; push a matching server with frida_server_push")
        return fields

    # ── the tool ─────────────────────────────────────────────────────────

    def frida_server(self, args: dict) -> dict:
        from android_re_mcp.handlers.device import _check_adb, _missing_adb

        if not _check_adb():
            return _missing_adb()
        action = args.get("action") or "status"
        remote_path = args.get("remote_path") or DEFAULT_REMOTE_PATH
        port = int(args.get("port") or DEFAULT_PORT)
        serial, failure = self._device_serial(args.get("serial"))
        if failure:
            return failure
        prefix = self._root_prefix(serial)
        if action == "status":
            return {"status": "ok", "tool": "frida_server",
                    "output": self._status_fields(serial, prefix, remote_path, port)}
        if action == "start":
            return self._start(serial, prefix, remote_path, port)
        if action == "stop":
            return self._stop(serial, prefix, remote_path, port, bool(args.get("force")))
        return self._error("bad_action", f"unknown action '{action}'; use start, stop or status")

    def _start(self, serial: str, prefix: Optional[str], remote_path: str, port: int) -> dict:
        if prefix is None:
            return self._error("no_root", "starting frida-server needs root (adbd root or su -c)",
                               hint="on a device without root, embed a gadget with inject_gadget instead")
        status = self._status_fields(serial, prefix, remote_path, port)
        if status["listening"]:
            return self._error("already_running",
                               f"something already listens on device port {port}; nothing was started",
                               hint="frida_server action status shows it; stop it first (force: true for one "
                                    "this server did not start)", output=status)
        if status.get("server_missing"):
            return self._error("server_missing", f"{remote_path} is not on the device: "
                               f"{status.get('version_detail') or 'not found'}",
                               hint="push a server matching host frida with frida_server_push")
        if not status["server_version"]:
            return self._error("server_unreadable", f"{remote_path} --version gave no version: "
                               f"{status.get('version_detail')}")
        local = f"tcp:{port}"
        other = [f for f in status["forwards"] if f["local"] == local and f["serial"] != serial]
        if other:
            return self._error("forward_conflict", f"host {local} is already forwarded to {other[0]['serial']}; "
                               "Frida tools would reach that device", output=status)
        proc = self._shell_root(serial, prefix, f"{remote_path} -l 127.0.0.1:{port} >/dev/null 2>&1 & echo $!")
        pid_text = (proc.stdout or "").strip().splitlines()[-1:] or [""]
        if proc.returncode != 0 or not pid_text[0].isdigit():
            return self._error("start_failed", ((proc.stderr or proc.stdout or "no pid printed").strip())[:300])
        pid = int(pid_text[0])
        forward_added = False
        if not status["port_forwarded"]:
            fwd = self._adb("forward", local, local, serial=serial, timeout=10)
            if fwd.returncode != 0:
                self._shell_root(serial, prefix, f"kill {pid}")
                return self._error("forward_failed", (fwd.stderr or fwd.stdout or "adb forward failed").strip()[:300])
            forward_added = True
        record = {"pid": pid, "port": port, "remote_path": remote_path, "forward_added": forward_added,
                  "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        self._started[serial] = record
        deadline = time.monotonic() + _READY_SECONDS
        answered, last_error = False, None
        while True:
            answered, last_error = self._frida_answers(port)
            if answered or time.monotonic() >= deadline:
                break
            self._sleep(0.5)
        output = {**self._status_fields(serial, prefix, remote_path, port), "started": record,
                  "frida_answers": answered}
        if not answered:
            output["frida_error"] = last_error
            return {"status": "error", "tool": "frida_server", "reason": "not_answering",
                    "error": f"frida-server (pid {pid}) started but Frida did not answer on 127.0.0.1:{port} "
                             f"within {_READY_SECONDS:.0f} s; frida_server action stop undoes the start",
                    "output": output}
        return {"status": "ok", "tool": "frida_server", "output": output}

    def _stop(self, serial: str, prefix: Optional[str], remote_path: str, port: int, force: bool) -> dict:
        if prefix is None:
            return self._error("no_root", "stopping frida-server needs root (adbd root or su -c)")
        record = self._started.get(serial)
        killed: Optional[int] = None
        forced = False
        if record is not None:
            pid = record["pid"]
            cmdline = self._cmdline(serial, prefix, pid)
            if cmdline and record["remote_path"] in cmdline:
                self._shell_root(serial, prefix, f"kill {pid}")
                killed = pid
            port = record["port"]
        elif force:
            listener = self._listener(serial, prefix, port)
            if listener is None or listener.get("pid") is None:
                return self._error("nothing_running", f"nothing with a known pid listens on device port {port}")
            pid = listener["pid"]
            self._shell_root(serial, prefix, f"kill {pid}")
            killed, forced = pid, True
        else:
            return self._error("not_started_here", "this server started no frida-server on this device; "
                               "nothing was stopped",
                               hint="pass force: true to stop the frida-server that listens on the port",
                               output=self._status_fields(serial, prefix, remote_path, port))
        gone = True
        if killed is not None:
            for _ in range(10):
                if not self._cmdline(serial, prefix, killed):
                    break
                self._sleep(0.3)
            else:
                gone = False
        forward_removed = False
        if record is not None and record.get("forward_added"):
            rm = self._adb("forward", "--remove", f"tcp:{record['port']}", serial=serial, timeout=10)
            forward_removed = rm.returncode == 0
        self._started.pop(serial, None)
        output = {**self._status_fields(serial, prefix, remote_path, port),
                  "killed_pid": killed, "exited": gone, "forced": forced, "forward_removed": forward_removed}
        if record is not None and killed is None:
            output["note"] = (f"pid {record['pid']} no longer runs {record['remote_path']}: it had exited, "
                              "so nothing was killed")
        if not gone:
            return {"status": "error", "tool": "frida_server", "reason": "still_running",
                    "error": f"pid {killed} did not exit after kill", "output": output}
        return {"status": "ok", "tool": "frida_server", "output": output}
