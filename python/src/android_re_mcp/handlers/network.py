"""
handlers/network.py — Network interception handlers.

Tools: mitm_start, mitm_stop, mitm_install_ca, traffic_diagnose, ssl_kill_switch, mitm_read_flows, mitm_export_har
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shlex
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers.apkops import _coerce_int
from android_re_mcp.paths import captures_dir

logger = logging.getLogger(__name__)

# How long mitm_start waits for mitmdump to listen; it returns as soon as it does.
_MITM_STARTUP_S = 15

# Defaults for mitm_install_ca: the CA mitmdump generates for the server
# HOME, and the system-CA module from the verified setup (TOOLS.md:
# "HTTPS interception needs the mitmproxy CA on the device"). adb cannot
# write /data/adb, so the PEM travels through the world-writable scratch and
# is copied into place by su, then sha256-verified.
_MITM_CA_DEFAULT = "~/.mitmproxy/mitmproxy-ca-cert.pem"
_MITM_MODULE_DEFAULT = "/data/adb/modules/mitm-ca-system"
_PEM_MAX_BYTES = 1 * 1024 * 1024
_BOOT_POLL_SECONDS = 3
_BOOT_POLL_MAX = 50  # ~150 s, then the honest failure


def _check_tool(name: str) -> bool:
    return find_cli(name) is not None


def _missing(tool: str) -> dict:
    return {
        "status": "missing_tool",
        "tool": tool,
        "error": f"'{tool}' not found. Run android-re-mcp --setup, or install '{tool}' yourself.",
    }


def _boot_id(serial: Optional[str]) -> Optional[str]:
    """The device's boot_id, or None when adb hangs past its timeout."""
    from android_re_mcp.handlers.device import _adb

    try:
        done = _adb("shell", "cat /proc/sys/kernel/random/boot_id", serial=serial, timeout=30)
    except subprocess.TimeoutExpired:
        return None
    return (done.stdout or "").strip()


def _read_ca_pem(pem: Path) -> tuple[bytes, str]:
    """Read a CA certificate PEM the way mitm_install_ca and traffic_diagnose
    both need it: a regular file under 1 MiB, certificate only. Returns
    ``(data, "")`` or ``(b"", problem)``."""
    try:
        info = pem.stat()
    except OSError as exc:
        return b"", (f"cannot read CA PEM at {pem}: {exc}. "
                     f"Run mitm_start once to generate the default CA ({_MITM_CA_DEFAULT}).")
    if not stat.S_ISREG(info.st_mode):
        return b"", (f"pem_path '{pem}' is not a regular file (FIFO/device paths "
                     "can block or exhaust memory)")
    if info.st_size > _PEM_MAX_BYTES:
        return b"", (f"pem_path '{pem}' is {info.st_size} bytes; a CA PEM must be "
                     f"under {_PEM_MAX_BYTES} bytes")
    try:
        with pem.open("rb") as fh:
            data = fh.read(_PEM_MAX_BYTES + 1)
    except OSError as exc:
        return b"", (f"cannot read CA PEM at {pem}: {exc}. "
                     f"Run mitm_start once to generate the default CA ({_MITM_CA_DEFAULT}).")
    if len(data) > _PEM_MAX_BYTES:
        return b"", f"pem_path '{pem}' grew past {_PEM_MAX_BYTES} bytes while reading"
    if b"PRIVATE KEY" in data:
        return b"", ("pem_path contains a PRIVATE KEY block; pass the certificate "
                     "only (mitmproxy-ca-cert.pem), never the combined CA PEM")
    if b"BEGIN CERTIFICATE" not in data:
        return b"", "pem_path contains no CERTIFICATE block"
    return data, ""


# ── traffic_diagnose helpers ──────────────────────────────────────────────
# Android 14+ (API 34) reads system trust from the Conscrypt APEX; older
# releases from /system/etc/security/cacerts.
_APEX_CACERTS = "/apex/com.android.conscrypt/cacerts"
_SYSTEM_CACERTS = "/system/etc/security/cacerts"
_APEX_CACERTS_MIN_SDK = 34
_LISTEN_STATE = "0A"
# /proc/net/tcp{,6} local addresses that accept a connection to 127.0.0.1
_LOOPBACK_OR_ANY = {
    "0100007F", "00000000",
    "00000000000000000000000000000000",
    "00000000000000000000000001000000",
    "0000000000000000FFFF00000100007F",
}
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s*(.+?)\s*-----END CERTIFICATE-----", re.S)


def _parse_http_proxy(value: str) -> Optional[tuple[str, int]]:
    """``settings get global http_proxy`` → (host, port), or None when unset.
    Android prints ``null`` when the key was never set and ``:0`` after
    ``settings put global http_proxy :0`` (the usual way to clear it)."""
    value = (value or "").strip()
    if value in ("", "null") or ":" not in value:
        return None
    host, _, port = value.rpartition(":")
    host = host.strip("[]")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        return None
    return host, int(port)


def _parse_reverse_list(text: str) -> dict[int, str]:
    """``adb reverse --list`` lines (``UsbFfs tcp:8080 tcp:8080``) → device
    tcp port → host-side spec."""
    out: dict[int, str] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-2].startswith("tcp:") and parts[-2][4:].isdigit():
            out[int(parts[-2][4:])] = parts[-1]
    return out


def _device_listeners(*tables: str) -> dict[int, int]:
    """/proc/net/tcp and tcp6 → listening port → owner uid, for sockets a
    connection to 127.0.0.1 reaches (loopback or wildcard binds)."""
    out: dict[int, int] = {}
    for table in tables:
        for line in (table or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 8 or parts[3] != _LISTEN_STATE:
                continue
            addr, _, port_hex = parts[1].partition(":")
            if addr.upper() not in _LOOPBACK_OR_ANY:
                continue
            try:
                out.setdefault(int(port_hex, 16), int(parts[7]))
            except ValueError:
                continue
    return out


def _pem_ders(data: bytes) -> list[bytes]:
    import base64
    import binascii
    ders = []
    for block in _PEM_CERT_RE.findall(data or b""):
        try:
            ders.append(base64.b64decode(b"".join(block.split()), validate=True))
        except (binascii.Error, ValueError):
            continue
    return ders


# Shared by the two capture readers: a capture that is still being written, or whose proxy was killed, can end
# in half a flow. Everything before it is good, so it is returned and the cut is reported. A file with no
# readable flow at all is still an error.
_FLOW_READER = (
    "read_error = None\n"
    "def read_flows(fh):\n"
    "    global read_error\n"
    "    n = 0\n"
    "    try:\n"
    "        for flow in mio.FlowReader(fh).stream():\n"
    "            n += 1\n"
    "            yield flow\n"
    "    except Exception as exc:\n"
    "        if not n: raise\n"
    "        read_error = f'the capture stops being readable after {n} flow(s) ({type(exc).__name__}): '\\\n"
    "                     'it is still being written, or it was cut short'\n"
)


def _host_port_open(host: str, port: int, timeout: float = 1.5) -> tuple[bool, str]:
    import socket
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, ""
    except OSError as exc:
        return False, str(exc) or type(exc).__name__


_REPLAY_EDIT_KEYS = ("method", "url", "headers", "query", "body")


def _check_replay_edits(edits) -> Optional[str]:
    """None when mitm_replay's edits are usable."""
    if not isinstance(edits, dict):
        return "'edits' must be an object"
    unknown = sorted(set(edits) - set(_REPLAY_EDIT_KEYS))
    if unknown:
        return f"'edits' takes {', '.join(_REPLAY_EDIT_KEYS)}; not {', '.join(unknown)}"
    method = edits.get("method")
    if method is not None and (not isinstance(method, str) or not re.fullmatch(r"[A-Za-z]{1,16}", method)):
        return "'edits.method' must be an HTTP method name"
    url = edits.get("url")
    if url is not None and (not isinstance(url, str) or not re.match(r"^https?://[^\s]+$", url)):
        return "'edits.url' must be an http(s) URL"
    for key in ("headers", "query"):
        value = edits.get(key)
        if value is None:
            continue
        if not isinstance(value, dict) or not all(
                isinstance(k, str) and k and (v is None or isinstance(v, str)) for k, v in value.items()):
            return f"'edits.{key}' must map names to a string (set) or null (remove)"
        if any(c in k + (v or "") for k, v in value.items() for c in "\r\n\x00"):
            return f"'edits.{key}' names and values must be on one line"
    body = edits.get("body")
    if body is not None and not isinstance(body, str):
        return "'edits.body' must be a string"
    return None


# Picks one HTTP flow (index among HTTP flows, or id), applies the edits and writes it alone to a scratch file.
_REPLAY_PREPARE = """
import json, sys
from mitmproxy import io as mio, http
src, dst, spec = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
picked, n = None, -1
with open(src, 'rb') as fh:
    for f in mio.FlowReader(fh).stream():
        if not isinstance(f, http.HTTPFlow):
            continue
        n += 1
        if (spec['index'] is not None and n == spec['index']) or (spec['flow_id'] is not None and f.id == spec['flow_id']):
            picked = f
            break
if picked is None:
    print(json.dumps({'error': 'no HTTP flow with that ' + ('index' if spec['index'] is not None else 'id')
                      + f' (the capture has {n + 1} HTTP flows)', 'reason': 'flow_not_found'}))
    sys.exit(0)
req, e = picked.request, spec['edits']
original = {'index': n, 'flow_id': picked.id, 'method': req.method, 'url': req.pretty_url}
if e.get('method'):
    req.method = e['method'].upper()
if e.get('url'):
    req.url = e['url']
for name, value in (e.get('headers') or {}).items():
    if value is None:
        req.headers.pop(name, None)
    else:
        req.headers[name] = value
for name, value in (e.get('query') or {}).items():
    if value is None:
        req.query.pop(name, None)
    else:
        req.query[name] = value
if e.get('body') is not None:
    req.text = e['body']
picked.response = None
with open(dst, 'wb') as out:
    mio.FlowWriter(out).add(picked)
print(json.dumps(original))
"""


def _udp_port_taken(port: int) -> bool:
    """True when something on this host holds UDP ``port`` (the bind fails)."""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(("0.0.0.0", port))
        except OSError:
            return True
    return False


def _is_host_address(host: str) -> Optional[bool]:
    """True when ``host`` is an address of this machine, False when it is
    another address, None when it is not an IP literal."""
    import ipaddress
    import socket
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((host, 0))
        return True
    except OSError:
        return False


# ssl-kill-switch2 universal Frida script
# Covers: native SSL_CTX (first — no Java bridge needed), OkHttp, TrustKit,
# Conscrypt via the Java bridge when the runtime has one.
# Source: https://github.com/nabla-c0d3/ssl-kill-switch2
#
# R8-U3: the Java block used to run FIRST — on frida 17 the runtime has no
# bundled Java bridge (typeof Java === "undefined"), the ReferenceError
# killed the whole script, and the native hook below never installed. The
# native hook now runs first and the Java leg degrades with a clear note.
_SSL_KILL_SWITCH_SCRIPT = """\
// Native OpenSSL / BoringSSL bypass (no Java needed).
// R8-U3, from the live run: frida 17 removed Module.findExportByName, its
// getGlobalExportByName replacement does NOT see Conscrypt's /apex libssl
// ("unable to find global export" — thrown), but the PER-MODULE instance
// API finds it (libssl.so exports SSL_CTX_set_verify, GLOBAL). So:
// enumerate the loaded modules, search the TLS libs per module, then fall
// back to the global APIs.
var findExportGlobal = (typeof Module.getGlobalExportByName === "function")
    ? Module.getGlobalExportByName
    : Module.findExportByName;
var SSL_CTX_set_verify = null;
try {
    var tlsModules = Process.enumerateModules().filter(function(m) {
        var n = m.name.toLowerCase();
        return n.indexOf("libssl") === 0 || n.indexOf("libboringssl") === 0 || n.indexOf("libcrypto") === 0;
    });
    for (var i = 0; i < tlsModules.length && !SSL_CTX_set_verify; i++) {
        try { SSL_CTX_set_verify = tlsModules[i].findExportByName("SSL_CTX_set_verify"); } catch (e) {}
    }
} catch (e) {}
if (!SSL_CTX_set_verify) {
    try { SSL_CTX_set_verify = findExportGlobal("SSL_CTX_set_verify"); } catch (e) {}
}
if (SSL_CTX_set_verify) {
    Interceptor.attach(SSL_CTX_set_verify, {
        onEnter: function(args) { args[1] = ptr(0); }
    });
    console.log("[SSL-KS] SSL_CTX_set_verify patched");
} else {
    console.log("[SSL-KS] no native SSL_CTX_set_verify export in this process (yet)");
}

if (typeof Java !== "undefined" && Java.available) {
    Java.perform(function() {
        // OkHttp v3/v4
        try {
            var Pinner = Java.use("okhttp3.CertificatePinner");
            Pinner.check.overload("java.lang.String","java.util.List").implementation = function() {
                console.log("[SSL-KS] OkHttp pinning bypassed");
            };
            Pinner["check$okhttp"].implementation = function() {};
        } catch(e) {}

        // TrustKit
        try {
            var TK = Java.use("com.datatheorem.android.trustkit.pinning.PinningTrustManager");
            TK.checkServerTrusted.implementation = function() {
                console.log("[SSL-KS] TrustKit pinning bypassed");
            };
        } catch(e) {}

        // Trustmanager replacement
        var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        var NullTrustManager = Java.registerClass({
            name: "com.bypass.NullTrustManager",
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function(chain, authType) {},
                checkServerTrusted: function(chain, authType) {},
                getAcceptedIssuers: function() { return []; }
            }
        });
        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        var sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, [NullTrustManager.$new()], null);
        SSLContext.getDefault.implementation = function() { return sslContext; };
        console.log("[SSL-KS] TrustManager replaced");
    });
} else {
    console.log("[SSL-KS] no Java runtime in this process: only native-layer pinning "
        + "is bypassed");
}
"""


class NetworkHandler:
    """Network interception handler.

    mitm_process is tracked as an instance variable so start/stop work
    across MCP tool calls within the same server session.
    """

    # Single-worker executor: mitm start/stop/read must not overlap on
    # self._mitm_proc (see server._run_tool).
    _SERIALIZE = True

    def __init__(self) -> None:
        self._mitm_proc: Optional[subprocess.Popen] = None
        self._mitm_capture_path: Optional[str] = None
        self._mitm_port: Optional[int] = None
        self._mitm_mode: Optional[str] = None
        # transparent mode: what mitm_start changed on the device, so mitm_stop undoes exactly that
        self._mitm_redirect: Optional[dict] = None
        self._frida_session = None
        self._ssl_kill_script = None

    # ── mitm_start ─────────────────────────────────────────────────────────

    def mitm_start(self, args: dict) -> dict:
        if not _check_tool("mitmdump"):
            return _missing("mitmproxy")

        if self._mitm_proc and self._mitm_proc.poll() is None:
            return {
                "status": "ok",
                "tool": "mitmproxy",
                "output": {
                    "message": "mitmproxy already running",
                    "pid": self._mitm_proc.pid,
                    "mode": self._mitm_mode,
                    "port": self._mitm_port,
                    "capture_path": self._mitm_capture_path,
                },
            }

        from android_re_mcp.handlers import mitmmodes

        problem = mitmmodes.check_args(args)
        if problem:
            return {"status": "error", "tool": "mitmproxy", "reason": "bad_argument", "error": problem}
        mode = args.get("mode") or "regular"
        port = int(args.get("port") or 8080)
        wg_port = int(args.get("wireguard_port") or mitmmodes.WIREGUARD_PORT)
        if mode == "wireguard":
            if _udp_port_taken(wg_port):
                return {"status": "error", "tool": "mitmproxy", "reason": "port_in_use",
                        "error": f"UDP port {wg_port} is already in use on this host (reason=port_in_use); "
                                 "stop that program or pass another wireguard_port"}
        elif _host_port_open("127.0.0.1", port, timeout=0.5)[0]:
            return {"status": "error", "tool": "mitmproxy", "reason": "port_in_use",
                    "error": f"port {port} is already in use on this host (reason=port_in_use); "
                             "stop that program or pass another port"}
        capture_dir = captures_dir()
        # ns: stop+start in the same second would otherwise truncate the
        # previous capture file
        capture_path = str(capture_dir / f"capture_{time.time_ns()}.mitm")
        # kept between runs so a WireGuard client configured once keeps working
        key_file = capture_dir / "wireguard_keys.json"
        redirect: Optional[dict] = None
        if mode == "transparent":
            redirect = self._redirect_prepare(args, port)
            if "error" in redirect:
                return {"status": "error", "tool": "mitmproxy", **redirect}

        try:
            err_file = capture_dir / "mitm.err"
            self._mitm_err_file = err_file
            # Start reading this run's stderr after any earlier run's text so a
            # silent startup crash never quotes yesterday's exception.
            err_offset = err_file.stat().st_size if err_file.exists() else 0
            # The child inherits its own copy of the descriptor; the parent's copy
            # closes here instead of lingering for the life of the server.
            with open(err_file, "ab") as err_fh:
                self._mitm_proc = subprocess.Popen(
                    mitmmodes.mitmdump_argv(find_cli("mitmdump") or "mitmdump", args, port, capture_path, key_file),
                    stdout=subprocess.DEVNULL,
                    stderr=err_fh,
                    stdin=subprocess.DEVNULL,
                )
            # it takes seconds to bind, or to fail to: a fixed one-second wait called a failed start started
            listening = False
            deadline = time.monotonic() + _MITM_STARTUP_S
            while self._mitm_proc.poll() is None and not listening and time.monotonic() < deadline:
                time.sleep(0.2)
                if mode == "wireguard":
                    # mitmproxy writes the key file before it binds, so the bind is the signal
                    listening = _udp_port_taken(wg_port)
                else:
                    listening = _host_port_open("127.0.0.1", port, timeout=0.5)[0]
            if self._mitm_proc.poll() is not None:
                # 1.10.0 reported started: true after the fixed sleep without
                # checking; a proxy that died on startup now answers honestly
                tail = ""
                if err_file.exists():
                    with open(err_file, "rb") as fh:
                        fh.seek(err_offset)
                        tail = fh.read(65536)[-12000:].decode("utf-8", errors="replace")[-300:]
                code = self._mitm_proc.returncode
                self._mitm_proc = None  # nothing runs, so mitm_stop has nothing to stop
                return {"status": "error", "tool": "mitmproxy",
                        "error": f"mitmdump exited during startup (rc {code}): {tail}"}
            self._mitm_capture_path = capture_path
            self._mitm_port = port
            self._mitm_mode = mode
            extra: dict = {"mode": mode}
            if args.get("ignore_hosts") or args.get("allow_hosts"):
                extra["host_filter"] = ({"ignore_hosts": args["ignore_hosts"]} if args.get("ignore_hosts")
                                        else {"allow_hosts": args["allow_hosts"]})
            if args.get("modify_headers"):
                extra["modify_headers"] = args["modify_headers"]
            if args.get("modify_body"):
                extra["modify_body"] = args["modify_body"]
            if mode == "wireguard":
                try:
                    wg = mitmmodes.wireguard_client_config(key_file, mitmmodes.host_address(), wg_port)
                except Exception as exc:  # noqa: BLE001 — the proxy runs; only the config text is missing
                    wg = {"error": f"could not build the client config from {key_file}: {exc}"}
                extra["wireguard"] = {
                    **wg, "key_file": str(key_file), "listen": f"0.0.0.0:{wg_port}/udp",
                    "setup": ("Import the config into the WireGuard app on the phone (not installed by this tool). "
                              "The phone must reach this host's address over UDP (same Wi-Fi/LAN or USB tethering); "
                              "adb reverse carries TCP only, so it cannot carry WireGuard. Every app's traffic then "
                              "goes through mitmproxy, proxy-unaware Flutter and Cronet apps included; the mitmproxy "
                              "CA must be trusted (mitm_install_ca) for HTTPS to decrypt."),
                }
            if redirect is not None:
                applied = self._redirect_apply(redirect)
                if "error" in applied:
                    self.mitm_stop({})
                    return {"status": "error", "tool": "mitmproxy", **applied}
                self._mitm_redirect = applied
                extra["transparent"] = {k: applied[k] for k in ("serial", "package", "uid", "rules", "adb_reverse")}
            hint = (f"WireGuard on UDP {wg_port}: import output.wireguard.config into the WireGuard app."
                    if mode == "wireguard" else
                    f"{redirect['package'] if redirect else ''} TCP 80/443 is redirected to the proxy; nothing to "
                    "set on the phone." if mode == "transparent" else
                    f"Listening on 127.0.0.1:{port} only. Run `adb reverse tcp:{port} tcp:{port}` "
                    f"and set the device proxy to 127.0.0.1:{port}.")
            return {
                "status": "ok",
                "tool": "mitmproxy",
                "output": {
                    **extra,
                    "started": True,
                    "pid_alive": True,
                    "listening": listening,
                    **({} if listening else {"warning": (
                        f"mitmdump runs but did not listen within {_MITM_STARTUP_S} s; "
                        "check with traffic_diagnose")}),
                    "port": port,
                    "capture_path": capture_path,
                    "pid": self._mitm_proc.pid,
                    "proxy_hint": hint,
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "mitmproxy", "error": str(exc)}

    def shutdown(self) -> None:
        """Stop the proxy with the server: nothing could stop it later, and it would keep the port."""
        if self._mitm_proc is not None and self._mitm_proc.poll() is None:
            self.mitm_stop({})
        script = getattr(self, "_ssl_kill_script", None)
        session = getattr(self, "_frida_session", None)
        if script is not None:
            try:
                script.unload()
            except Exception:  # noqa: BLE001
                pass
        if session is not None:
            try:
                session.detach()
            except Exception:  # noqa: BLE001
                pass
        self._ssl_kill_script = self._frida_session = None

    # ── mitm_stop ──────────────────────────────────────────────────────────

    def mitm_stop(self, args: dict) -> dict:  # noqa: ARG002
        if self._mitm_proc is None:
            return {"status": "ok", "tool": "mitmproxy", "output": {"message": "not running"}}

        # undo the device redirect first, so the app is not left pointing at a closed port
        undo = self._redirect_undo() if self._mitm_redirect is not None else None
        proc = self._mitm_proc
        exited = False
        try:
            proc.terminate()
            proc.wait(timeout=10)
            exited = True
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=5)
                exited = True
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001
            pass
        if not exited and proc.poll() is None:
            return {"status": "error", "tool": "mitmproxy",
                    "error": "mitmdump did not exit after terminate and kill; keeping process handle"}

        capture_path = self._mitm_capture_path
        self._mitm_proc = None
        self._mitm_capture_path = None
        self._mitm_port = None
        self._mitm_mode = None

        output: dict = {"stopped": True, "capture_path": capture_path}
        if undo is not None:
            output["transparent_undone"] = undo
            if undo.get("failed"):
                return {"status": "error", "tool": "mitmproxy", "reason": "redirect_not_removed",
                        "error": "mitmdump stopped, but some device rules could not be removed: "
                                 + "; ".join(undo["failed"]), "output": output}
        return {"status": "ok", "tool": "mitmproxy", "output": output}

    # ── mitm_replay ────────────────────────────────────────────────────────

    def mitm_replay(self, args: dict) -> dict:
        """Resend one captured HTTP flow, optionally edited, with mitmdump's client replay; the result is a new
        capture. Nothing on the device is touched: the request leaves from this host."""
        if not _check_tool("mitmdump"):
            return _missing("mitmproxy")
        capture_path = args.get("capture_path") or self._mitm_capture_path
        if not capture_path or not Path(capture_path).is_file():
            return {"status": "error", "tool": "mitm_replay",
                    "error": "No capture file found. Run mitm_start first or supply capture_path."}
        index, flow_id = args.get("index"), args.get("flow_id")
        if (index is None) == (flow_id is None):
            return {"status": "error", "tool": "mitm_replay", "reason": "bad_argument",
                    "error": "give exactly one of 'index' (from mitm_read_flows) or 'flow_id'"}
        if index is not None and (not isinstance(index, int) or isinstance(index, bool) or index < 0):
            return {"status": "error", "tool": "mitm_replay", "reason": "bad_argument",
                    "error": "'index' must be a non-negative integer"}
        edits = args.get("edits") or {}
        problem = _check_replay_edits(edits)
        if problem:
            return {"status": "error", "tool": "mitm_replay", "reason": "bad_argument", "error": problem}
        timeout = _coerce_int(args.get("timeout"), 60, lo=5, hi=600)
        stamp = time.time_ns()
        scratch = captures_dir() / f"replay_in_{stamp}.mitm"
        out_path = captures_dir() / f"replay_{stamp}.mitm"
        try:
            prep = subprocess.run(
                [sys.executable, "-c", _REPLAY_PREPARE, capture_path, str(scratch),
                 json.dumps({"index": index, "flow_id": flow_id, "edits": edits})],
                capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL)
            if prep.returncode != 0:
                return {"status": "error", "tool": "mitm_replay",
                        "error": (prep.stderr or prep.stdout or "").strip()[-600:]}
            selected = json.loads(prep.stdout)
            if "error" in selected:
                return {"status": "error", "tool": "mitm_replay", "reason": selected.get("reason", "error"),
                        "error": selected["error"]}
            try:
                run = subprocess.run(
                    [find_cli("mitmdump") or "mitmdump", "-n", "-C", str(scratch), "-w", str(out_path)],
                    capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                return {"status": "error", "tool": "mitm_replay", "reason": "timeout",
                        "error": f"the replay did not finish within {timeout} s", "capture_path": str(out_path)}
            result = self.mitm_read_flows({"capture_path": str(out_path), "max_flows": 1}) \
                if out_path.exists() else {"status": "error", "error": "mitmdump wrote no capture"}
        finally:
            scratch.unlink(missing_ok=True)
        flows = ((result.get("output") or {}).get("flows") or []) if result.get("status") == "ok" else []
        replayed = flows[0] if flows else None
        output = {"source": {"capture_path": capture_path, **selected}, "edits": edits,
                  "capture_path": str(out_path) if out_path.exists() else None, "replayed": replayed,
                  "mitmdump_rc": run.returncode}
        if replayed is None or replayed.get("response_code") is None:
            log = (run.stdout + run.stderr).strip().splitlines()
            return {"status": "error", "tool": "mitm_replay", "reason": "no_response",
                    "error": "the replayed request got no response: " + " | ".join(log[-3:])[:500],
                    "output": output}
        return {"status": "ok", "tool": "mitm_replay", "output": output}

    # ── transparent redirect (device-extra) ────────────────────────────────

    def _redirect_prepare(self, args: dict, port: int) -> dict:
        """Resolve the app's uid and check root before anything changes."""
        from android_re_mcp.handlers import mitmmodes
        from android_re_mcp.handlers.device import _adb, _check_adb

        if not _check_adb():
            return {"reason": "missing_tool", "error": "adb not found (transparent mode runs iptables on the device)"}
        serial = args.get("serial") or None
        package = args["package"]
        try:
            listed = _adb("shell", f"cmd package list packages -U {package}", serial=serial, timeout=30)
            uid = mitmmodes.parse_package_uid(listed.stdout, package)
            if uid is None:
                return {"reason": "package_not_found", "error": f"{package} is not installed on the device"}
            root = _adb("shell", "su -c id", serial=serial, timeout=30)
        except subprocess.TimeoutExpired:
            return {"reason": "timeout", "error": "adb did not answer"}
        if "uid=0" not in (root.stdout or ""):
            return {"reason": "needs_root", "error": "transparent mode needs su on the device: "
                    + ((root.stdout or "") + (root.stderr or "")).strip()[:200]}
        return {"serial": serial, "package": package, "uid": uid, "port": port,
                "rules": mitmmodes.redirect_rules(uid, port)}

    def _redirect_apply(self, plan: dict) -> dict:
        """adb reverse (unless it is already there) then each rule; on a failure undo what was added."""
        from android_re_mcp.handlers.device import _adb

        serial, port = plan["serial"], plan["port"]
        applied = {**plan, "rules": [], "adb_reverse": None}
        reverses = _parse_reverse_list(_adb("reverse", "--list", serial=serial, timeout=30).stdout)
        if reverses.get(port) != f"tcp:{port}":
            if port in reverses:
                return {"reason": "port_in_use", "error": f"device tcp:{port} is already reversed to {reverses[port]}"}
            done = _adb("reverse", f"tcp:{port}", f"tcp:{port}", serial=serial, timeout=30)
            if done.returncode != 0:
                return {"reason": "adb_reverse_failed", "error": (done.stderr or done.stdout).strip()[:300]}
            applied["adb_reverse"] = f"tcp:{port}"
        for rule in plan["rules"]:
            done = _adb("shell", "su -c " + shlex.quote(shlex.join(rule)), serial=serial, timeout=30)
            if done.returncode != 0 or (done.stdout + done.stderr).strip():
                self._mitm_redirect = applied
                undo = self._redirect_undo()
                return {"reason": "iptables_failed",
                        "error": f"'{shlex.join(rule)}' failed: {(done.stdout + done.stderr).strip()[:300]}; "
                                 f"the {len(applied['rules'])} rules added before it were removed",
                        "undone": undo}
            applied["rules"].append(rule)
        return applied

    def _redirect_undo(self) -> dict:
        """Remove exactly the rules and the reverse mitm_start added, newest first."""
        from android_re_mcp.handlers import mitmmodes
        from android_re_mcp.handlers.device import _adb

        plan = self._mitm_redirect or {}
        serial = plan.get("serial")
        removed, failed = [], []
        for rule in reversed(plan.get("rules") or []):
            spec = mitmmodes.delete_spec(rule)
            try:
                done = _adb("shell", "su -c " + shlex.quote(shlex.join(spec)), serial=serial, timeout=30)
                ok = done.returncode == 0 and not (done.stdout + done.stderr).strip()
                detail = (done.stdout + done.stderr).strip()[:200]
            except subprocess.TimeoutExpired:
                ok, detail = False, "timeout"
            (removed if ok else failed).append(shlex.join(spec) if ok else f"{shlex.join(spec)}: {detail}")
        if plan.get("adb_reverse"):
            try:
                done = _adb("reverse", "--remove", plan["adb_reverse"], serial=serial, timeout=30)
                ok = done.returncode == 0
                detail = (done.stderr or done.stdout).strip()[:200]
            except subprocess.TimeoutExpired:
                ok, detail = False, "timeout"
            (removed if ok else failed).append(f"adb reverse --remove {plan['adb_reverse']}"
                                               + ("" if ok else f": {detail}"))
        self._mitm_redirect = None
        return {"removed": removed, "failed": failed}

    # ── mitm_install_ca ────────────────────────────────────────────────────

    def mitm_install_ca(self, args: dict) -> dict:
        """Stage a PEM CA into the KernelSU system-CA module (additive merge
        at the module's next boot), so the device trusts HTTPS interception.

        openssl computes the Android ``<subject_hash_old>.0`` name, the copy
        is sha256-verified on the device, and the scratch copy is removed.
        The reboot only happens with ``reboot: true``; otherwise the result
        says ``reboot_required``. Refusals are honest: missing module, an
        unparseable PEM, and private-key locations (guard + repeated here so
        the handler is honest on direct calls too).
        """
        from android_re_mcp.guard import GuardError, check_pem_path
        from android_re_mcp.handlers.device import _adb, _check_adb, _missing_adb

        if not _check_adb():
            return _missing_adb()

        serial = args.get("serial") or None
        module_dir = args.get("module_dir") or _MITM_MODULE_DEFAULT
        pem_path = args.get("pem_path") or _MITM_CA_DEFAULT
        # Direct calls (tests/plugins) do not pass through guard.validate;
        # repeat the device-path shape rule before it becomes shell text.
        if (not re.fullmatch(r"/[A-Za-z0-9._/\-]{1,200}", str(module_dir))
                or ".." in str(module_dir).split("/")):
            return {"status": "error", "tool": "mitm_install_ca",
                    "error": "module_dir must be an absolute device path "
                             "(letters, digits, . _ / -; no .. segments; max 200 chars)"}

        def _su(command: str):
            return _adb("shell", f"su -c {shlex.quote(command)}", serial=serial)

        try:
            check_pem_path(str(pem_path), "pem_path", "mitm_install_ca")
        except GuardError as exc:
            return {"status": "error", "tool": "mitm_install_ca", "error": str(exc)}
        pem = Path(str(pem_path)).expanduser()
        data, problem = _read_ca_pem(pem)
        if problem:
            return {"status": "error", "tool": "mitm_install_ca", "error": problem}

        if not _check_tool("openssl"):
            return _missing("openssl")
        openssl_cli = find_cli("openssl") or "openssl"
        subject = subprocess.run(
            [openssl_cli, "x509", "-inform", "PEM", "-in", str(pem), "-noout", "-subject"],
            capture_output=True, text=True, errors="replace", timeout=30, stdin=subprocess.DEVNULL,
        )
        if subject.returncode != 0:
            return {
                "status": "error",
                "tool": "mitm_install_ca",
                "error": "not a parseable PEM certificate: "
                         f"{(subject.stderr or subject.stdout or '').strip()[:200]}",
            }
        hashed = subprocess.run(
            [openssl_cli, "x509", "-inform", "PEM", "-in", str(pem), "-noout", "-subject_hash_old"],
            capture_output=True, text=True, errors="replace", timeout=30, stdin=subprocess.DEVNULL,
        )
        cert_hash = (hashed.stdout or "").strip()
        if hashed.returncode != 0 or not re.fullmatch(r"[0-9a-f]{8}", cert_hash):
            return {
                "status": "error",
                "tool": "mitm_install_ca",
                "error": f"openssl -subject_hash_old failed: {(hashed.stderr or '').strip()[:200]}",
            }
        cert_file = f"{cert_hash}.0"
        sha = hashlib.sha256(data).hexdigest()

        probe = _su(f"ls {shlex.quote(module_dir + '/module.prop')}")
        if probe.returncode != 0:
            detail = (probe.stderr or probe.stdout or "").strip()[:160]
            return {
                "status": "error",
                "tool": "mitm_install_ca",
                "error": f"no KernelSU system-CA module at {module_dir} ({detail or 'ls failed'}). "
                         "Install FlyPhantomFly/mitm-ca-system first (TOOLS.md, Network: HTTPS interception setup).",
            }

        # Android 14+ mounts into the Conscrypt APEX; older Android uses
        # /system/etc/security/cacerts (and module bind-mounts cover both).
        def _live_states() -> tuple[bool, bool]:
            apex = _su(f"sha256sum {shlex.quote('/apex/com.android.conscrypt/cacerts/' + cert_file)}")
            sys_store = _su(f"sha256sum {shlex.quote('/system/etc/security/cacerts/' + cert_file)}")
            return (apex.returncode == 0 and sha in (apex.stdout or ""),
                    sys_store.returncode == 0 and sha in (sys_store.stdout or ""))

        already = _su(f"sha256sum {shlex.quote(module_dir + '/certs/' + cert_file)}")
        staged_now = not (already.returncode == 0 and sha in (already.stdout or ""))
        activated_apex, activated_system = _live_states()
        activated = activated_apex or activated_system

        if staged_now:
            scratch = (f"/data/local/tmp/mitm_install_ca.{os.getpid()}."
                       f"{time.time_ns()}.pem")
            try:
                push = _adb("push", str(pem), scratch, serial=serial, timeout=60)
                if push.returncode != 0:
                    detail = (push.stderr or push.stdout or "").strip()[:160]
                    return {"status": "error", "tool": "mitm_install_ca",
                            "error": f"adb push failed: {detail}"}
                stage_cmd = (
                    f"cp {shlex.quote(scratch)} "
                    f"{shlex.quote(module_dir + '/certs/' + cert_file)} && "
                    f"chown root:root {shlex.quote(module_dir + '/certs/' + cert_file)} && "
                    f"chmod 644 {shlex.quote(module_dir + '/certs/' + cert_file)}"
                )
                stage = _su(stage_cmd)
                if stage.returncode != 0:
                    detail = (stage.stderr or stage.stdout or "").strip()[:160]
                    return {"status": "error", "tool": "mitm_install_ca",
                            "error": f"su staging failed: {detail}"}
            finally:
                # A fixed scratch name is shared across server processes; a
                # unique one plus unconditional cleanup leaves no cert behind.
                _su(f"rm -f {shlex.quote(scratch)}")

        verify = _su(f"sha256sum {shlex.quote(module_dir + '/certs/' + cert_file)}")
        verify_parts = (verify.stdout or "").split()
        device_sha = verify_parts[0] if verify.returncode == 0 and verify_parts else ""
        if device_sha != sha:
            _su(f"rm -f {shlex.quote(module_dir + '/certs/' + cert_file)}")
            return {
                "status": "error",
                "tool": "mitm_install_ca",
                "error": f"staged copy does not match the host PEM "
                         f"(device sha256 {device_sha or 'unavailable'}, host {sha}); "
                         "the mismatched target was removed",
            }

        rebooted = False
        if args.get("reboot"):
            boot_before = _boot_id(serial)
            rb = _adb("reboot", serial=serial, timeout=30)
            if rb.returncode != 0:
                detail = (rb.stderr or rb.stdout or "").strip()[:160]
                return {"status": "error", "tool": "mitm_install_ca",
                        "error": f"adb reboot failed: {detail}"}
            rebooted = True
            try:
                _adb("wait-for-device", serial=serial, timeout=120)
            except subprocess.TimeoutExpired:
                return {
                    "status": "error", "tool": "mitm_install_ca",
                    "error": "reboot issued, but the device did not come back within 120 s; "
                             "the cert is staged — verify once it boots",
                    "output": {"staged": f"{module_dir}/certs/{cert_file}",
                               "sha256": sha, "rebooted": True,
                               "reboot_required": True},
                }
            boot_completed = False
            for _ in range(_BOOT_POLL_MAX):
                time.sleep(_BOOT_POLL_SECONDS)
                try:
                    boot = _adb("shell", "getprop sys.boot_completed", serial=serial, timeout=30)
                except subprocess.TimeoutExpired:
                    # a wedged device makes `adb shell` hang past its own
                    # timeout; count the poll and keep the honest failure path
                    continue
                boot_after = _boot_id(serial)
                if boot_after is None:
                    continue
                # adb reboot returns before the old system goes down; a boot_id
                # change is the proof this is the new boot, not stale state.
                if ((boot.stdout or "").strip() == "1"
                        and (not boot_before or boot_after != boot_before)):
                    boot_completed = True
                    break
            if not boot_completed:
                return {
                    "status": "error",
                    "tool": "mitm_install_ca",
                    "error": "device did not finish booting within 150 s; the cert is staged, "
                             "check the module log once it does",
                    "output": {"staged": f"{module_dir}/certs/{cert_file}",
                               "sha256": sha, "rebooted": True,
                               "reboot_required": True},
                }
            activated_apex, activated_system = _live_states()
            activated = activated_apex or activated_system

        return {
            "status": "ok",
            "tool": "mitm_install_ca",
            "output": {
                "staged": f"{module_dir}/certs/{cert_file}",
                "subject": (subject.stdout or "").strip(),
                "sha256": sha,
                "already_staged": not staged_now,
                "rebooted": rebooted,
                "activated_in_apex_store": activated_apex,
                "activated_in_system_cacerts": activated_system,
                "reboot_required": not activated,
                "note": ("the module merges the staged cert into the system trust store at boot; "
                         "uninstall the module and reboot to restore stock trust"),
            },
        }

    # ── traffic_diagnose ───────────────────────────────────────────────────

    def traffic_diagnose(self, args: dict) -> dict:
        """Check, read-only, why traffic would not reach the proxy: the
        device's global proxy, what receives it (adb reverse to a host
        listener, or an on-device proxy app), the CA in the system store
        (byte-compared, so a stale CA with the same subject is caught), and
        a VPN that could carry traffic past the proxy. Changes nothing."""
        from android_re_mcp.guard import GuardError, check_pem_path
        from android_re_mcp.handlers.device import _adb, _check_adb, _missing_adb

        tool = "traffic_diagnose"
        if not _check_adb():
            return _missing_adb()
        serial = args.get("serial") or None
        expected_port = args.get("port")
        pem_arg = args.get("pem_path")
        if pem_arg is not None:
            try:
                check_pem_path(str(pem_arg), "pem_path", tool)
            except GuardError as exc:
                return {"status": "error", "tool": tool, "reason": "invalid_argument",
                        "error": str(exc)}

        checks: list[dict] = []

        def add(name: str, result: str, detail: str, fix: str = "") -> None:
            entry = {"check": name, "result": result, "detail": detail}
            if fix:
                entry["fix"] = fix
            checks.append(entry)

        def shell(command: str):
            return _adb("shell", command, serial=serial, timeout=30)

        try:
            sdk_run = shell("getprop ro.build.version.sdk")
            sdk_text = (sdk_run.stdout or "").strip()
            if sdk_run.returncode != 0 or not sdk_text.isdigit():
                detail = (sdk_run.stderr or sdk_run.stdout or "").strip()[:200]
                return {"status": "error", "tool": tool, "reason": "device_unreachable",
                        "error": f"adb shell failed: {detail or 'no output'}"}
            sdk = int(sdk_text)
            add("device", "pass", f"adb reaches the device (API {sdk})")

            mitm_port = None
            if self._mitm_proc is not None and self._mitm_proc.poll() is None:
                args_list = self._mitm_proc.args if isinstance(self._mitm_proc.args, list) else []
                if "-p" in args_list and args_list.index("-p") + 1 < len(args_list):
                    port_text = str(args_list[args_list.index("-p") + 1])
                    mitm_port = int(port_text) if port_text.isdigit() else None

            raw_proxy = (shell("settings get global http_proxy").stdout or "").strip()
            proxy = _parse_http_proxy(raw_proxy)
            # the host proxy's port: the caller's, else this server's mitmdump
            host_expected = expected_port or mitm_port
            want = host_expected or 8080
            route = None
            running_mode = self._mitm_mode if self._mitm_proc is not None else None
            if proxy is None and running_mode in ("wireguard", "transparent"):
                add("proxy", "skip",
                    f"no global HTTP proxy, and none is needed: mitmdump runs in {running_mode} mode "
                    f"({'the WireGuard app carries the traffic' if running_mode == 'wireguard' else 'iptables redirect the app'})")
            elif proxy is None:
                add("proxy", "fail",
                    f"no global HTTP proxy (http_proxy is {raw_proxy or 'empty'!r}); apps connect "
                    "directly. A proxy set per Wi-Fi network in Settings is not read here",
                    f"adb reverse tcp:{want} tcp:{want}, then "
                    f"adb shell settings put global http_proxy 127.0.0.1:{want}; apps that ignore the "
                    "proxy (Flutter, Cronet) need mitm_start mode wireguard or transparent instead")
            else:
                host, port = proxy
                add("proxy", "pass", f"global proxy is {host}:{port}")

                if host in _LOOPBACK_HOSTS:
                    reverses = _parse_reverse_list(
                        (_adb("reverse", "--list", serial=serial, timeout=30).stdout or ""))
                    target = reverses.get(port)
                    if target and target.startswith("tcp:") and target[4:].isdigit():
                        host_port = int(target[4:])
                        route = {"kind": "adb_reverse", "device_port": port, "host_port": host_port}
                        add("route", "pass",
                            f"adb reverse forwards device tcp:{port} to host tcp:{host_port}")
                        is_open, why = _host_port_open("127.0.0.1", host_port)
                        if not is_open:
                            add("listener", "fail",
                                f"nothing accepts connections on host 127.0.0.1:{host_port} ({why})",
                                f"start the proxy on host port {host_port} (mitm_start port={host_port})")
                        elif host_expected is not None and host_expected != host_port:
                            whose = ("this server's mitmdump listens on" if host_expected == mitm_port
                                     and not expected_port else "the proxy is expected on")
                            add("listener", "warn",
                                f"host 127.0.0.1:{host_port} accepts connections, but {whose} "
                                f"{host_expected}; another program has the traffic",
                                f"adb reverse tcp:{port} tcp:{host_expected}")
                        else:
                            owner = "this server's mitmdump" if mitm_port == host_port else "a host program"
                            add("listener", "pass",
                                f"host 127.0.0.1:{host_port} accepts connections ({owner})")
                    elif target:
                        route = {"kind": "adb_reverse", "device_port": port, "host_spec": target}
                        add("route", "warn",
                            f"adb reverse sends device tcp:{port} to {target}, not a TCP port; "
                            "the listener is not checked")
                    else:
                        tables = [
                            (shell("cat /proc/net/tcp").stdout or ""),
                            (shell("cat /proc/net/tcp6").stdout or ""),
                        ]
                        uid = _device_listeners(*tables).get(port)
                        if uid is None:
                            add("route", "fail",
                                f"nothing receives 127.0.0.1:{port} on the device: no adb reverse "
                                "for that port and no app listening on it",
                                f"adb reverse tcp:{port} tcp:{want}")
                        else:
                            listed = shell(f"cmd package list packages --uid {uid}").stdout or ""
                            pkgs = sorted({m for m in re.findall(r"package:(\S+)", listed)})
                            route = {"kind": "on_device", "device_port": port, "uid": uid,
                                     "packages": pkgs}
                            who = ", ".join(pkgs) if pkgs else f"uid {uid}"
                            add("route", "pass",
                                f"no adb reverse for tcp:{port}; an on-device listener owns it ({who})")
                else:
                    local = _is_host_address(host)
                    route = {"kind": "network", "host": host, "port": port,
                             "host_is_this_machine": local}
                    is_open, why = _host_port_open(host, port)
                    where = ("this machine" if local else
                             "another machine" if local is False else "a host name")
                    if is_open:
                        add("listener", "pass",
                            f"{host}:{port} ({where}) accepts connections from this host")
                    else:
                        result = "fail" if local else "warn"
                        add("listener", result,
                            f"{host}:{port} ({where}) refuses this host ({why}); mitm_start binds "
                            "127.0.0.1 only, so a LAN proxy address needs adb reverse instead",
                            f"adb reverse tcp:{want} tcp:{want} and "
                            f"adb shell settings put global http_proxy 127.0.0.1:{want}")

            # ── CA in the system store
            pem = Path(str(pem_arg or _MITM_CA_DEFAULT)).expanduser()
            ca_info: dict = {"pem_path": str(pem)}
            if pem_arg is None and not pem.exists():
                add("ca", "skip",
                    f"no mitmproxy CA on this host ({pem}); run mitm_start once, or pass "
                    "pem_path for another proxy's CA. Plain HTTP is unaffected")
            else:
                data, problem = _read_ca_pem(pem)
                if problem:
                    return {"status": "error", "tool": tool, "reason": "invalid_argument",
                            "error": problem}
                host_ders = _pem_ders(data)
                if not host_ders:
                    return {"status": "error", "tool": tool, "reason": "invalid_argument",
                            "error": "pem_path holds no decodable CERTIFICATE block"}
                ca_info["sha256"] = hashlib.sha256(host_ders[0]).hexdigest()
                openssl_cli = find_cli("openssl")
                cert_hash = ""
                if openssl_cli:
                    hashed = subprocess.run(
                        [openssl_cli, "x509", "-inform", "PEM", "-in", str(pem), "-noout",
                         "-subject_hash_old"],
                        capture_output=True, text=True, errors="replace", timeout=30,
                        stdin=subprocess.DEVNULL)
                    cert_hash = (hashed.stdout or "").strip()
                    if hashed.returncode != 0 or not re.fullmatch(r"[0-9a-f]{8}", cert_hash):
                        return {"status": "error", "tool": tool, "reason": "invalid_argument",
                                "error": "not a parseable PEM certificate: "
                                         f"{(hashed.stderr or '').strip()[:200]}"}
                if not cert_hash:
                    add("ca", "skip", "openssl is not installed, so the store name "
                                      "(subject_hash_old) cannot be computed",
                        "install openssl")
                else:
                    store = _APEX_CACERTS if sdk >= _APEX_CACERTS_MIN_SDK else _SYSTEM_CACERTS
                    ca_info.update({"subject_hash_old": cert_hash, "store": store})
                    names = [n for n in (shell(f"ls {store}").stdout or "").split()
                             if n.startswith(cert_hash + ".")]
                    trusted = [n for n in names
                               if host_ders[0] in _pem_ders(
                                   (shell(f"cat {store}/{n}").stdout or "").encode())]
                    if trusted:
                        add("ca", "pass", f"the CA is in the system store as {store}/{trusted[0]}")
                    elif names:
                        add("ca", "fail",
                            f"{store} holds {', '.join(names)} with the same subject but a "
                            "different certificate: the device trusts an older CA (was "
                            "~/.mitmproxy regenerated?)",
                            "mitm_install_ca with this pem_path, then reboot")
                    else:
                        staged = shell("su -c " + shlex.quote(
                            f"ls {_MITM_MODULE_DEFAULT}/certs/{cert_hash}.0"))
                        if staged.returncode == 0:
                            add("ca", "fail",
                                f"the CA is staged in {_MITM_MODULE_DEFAULT} but not in {store} "
                                "yet; the module merges it at boot",
                                "reboot the device (mitm_install_ca reboot=true)")
                        else:
                            add("ca", "fail",
                                f"the CA is not in the system store ({store}); apps that "
                                "target API 24+ ignore user-installed CAs, so HTTPS fails",
                                "mitm_install_ca, then reboot")

            # ── VPN
            conn = shell("dumpsys connectivity").stdout or ""
            vpn_lines = [ln for ln in conn.splitlines()
                         if ln.lstrip().startswith("NetworkAgentInfo{") and "Transports: VPN" in ln]
            if not conn.strip():
                add("vpn", "skip", "dumpsys connectivity printed nothing")
            elif vpn_lines:
                add("vpn", "warn",
                    f"{len(vpn_lines)} VPN network(s) up: apps routed through a VPN may skip "
                    "the HTTP proxy (unless the VPN is the capture app itself)",
                    "turn the VPN off, or capture with the VPN app (mitm_start mode wireguard is one)")
            else:
                add("vpn", "pass", "no VPN network is up")
        except subprocess.TimeoutExpired as exc:
            return {"status": "error", "tool": tool, "reason": "timeout",
                    "error": f"a device command hung past {exc.timeout} s: {exc.cmd}",
                    "output": {"checks": checks}}

        failed = [c for c in checks if c["result"] == "fail"]
        warned = [c for c in checks if c["result"] == "warn"]
        return {
            "status": "ok",
            "tool": tool,
            "output": {
                "verdict": "not_ready" if failed else "ready",
                "checks": checks,
                "proxy": ({"host": proxy[0], "port": proxy[1]} if proxy else None),
                "route": route,
                "ca": ca_info,
                "mitm_port": mitm_port,
                "next_steps": [c["fix"] for c in failed + warned if c.get("fix")],
                "note": ("checks only, nothing on the device or host was changed; certificate "
                         "pinning is not detected here (rasp_identify, ssl_kill_switch)"),
            },
        }

    # ── ssl_kill_switch ────────────────────────────────────────────────────

    def ssl_kill_switch(self, args: dict) -> dict:
        """Inject the ssl-kill-switch2 Frida script into the target package."""
        package = args.get("package", "")
        try:
            import frida  # noqa: F401 — availability gate for the honest missing_tool
        except ImportError:
            return {
                "status": "missing_tool",
                "tool": "frida",
                "error": "frida Python module not installed.",
            }

        session = None
        try:
            from android_re_mcp.handlers.dynamic import (
                _get_frida_device,
                attach_log_handler,
                attach_with_pid_fallback,
                create_agent,
                quiet_log_handler,
            )

            # 1.10.0 called frida.get_usb_device() directly: it ignored
            # ANDROID_RE_MCP_FRIDA_ENDPOINT and had no identifier→pid
            # fallback. Both come from the shared helpers now, and the
            # session/script are kept on the handler so the hook is not
            # garbage-collected mid-session.
            device = _get_frida_device(timeout=10, **({"serial": args["serial"]} if args.get("serial") else {}))
            session = attach_with_pid_fallback(device, package)
            script = attach_log_handler(create_agent(session, _SSL_KILL_SWITCH_SCRIPT))
            messages: list[str] = []
            script_errors: list[str] = []

            class _ListQueue:
                """Adapts a list to the log handler's queue.put protocol, so
                the script's console.log lines (the only reporting the
                ssl-kill-switch script does) land in `messages` (R8-U3)."""

                def __init__(self, sink):
                    self.sink = sink

                def put(self, item):
                    self.sink.append(item)

            script.set_log_handler(quiet_log_handler(_ListQueue(messages)))

            def on_message(msg: dict, _data):  # noqa: ANN001
                if msg.get("type") == "send":
                    messages.append(str(msg.get("payload", "")))
                elif msg.get("type") == "error":
                    script_errors.append(str(msg.get("description") or msg))

            script.on("message", on_message)
            script.load()
            # the script's hooks install from Java.perform callbacks, which
            # fire asynchronously after load; give them a moment so the
            # [SSL-KS] console lines are in `messages` (R8-U3)
            time.sleep(1.5)

            native_only = any("only native-layer pinning is bypassed" in m for m in messages)
            hooked = any("SSL_CTX_set_verify patched" in m or "TrustManager replaced" in m for m in messages)
            if not hooked and (script_errors or native_only):
                why = script_errors[0] if script_errors else (
                    "no native SSL_CTX_set_verify export and no Java runtime in this process")
                self._drop_ssl_session(session)
                return {"status": "error", "tool": "ssl_kill_switch", "reason": "no_hook_installed",
                        "error": f"no pinning hook was installed: {why} (reason=no_hook_installed)",
                        "output": {"package": package, "messages": messages}}
            # New session is live: detach any previous ssl_kill_switch session so
            # repeated calls never leave an orphan hook running in another app.
            previous_session = getattr(self, "_frida_session", None)
            previous_script = getattr(self, "_ssl_kill_script", None)
            if previous_session is not None and previous_session is not session:
                if previous_script is not None:
                    try:
                        previous_script.unload()
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    previous_session.detach()
                except Exception:  # noqa: BLE001
                    pass
            self._frida_device = device
            self._frida_session = session
            self._ssl_kill_script = script
            return {
                "status": "ok",
                "tool": "ssl_kill_switch",
                "output": {
                    "package": package,
                    "injected": True,
                    "messages": messages,
                    **({"script_errors": script_errors} if script_errors else {}),
                    "note": (
                        "Native-layer SSL pinning bypass active; this process has no "
                        "Java runtime, so there was no Java-layer pinning to hook."
                        if native_only else
                        "SSL pinning bypass active for this session."
                    ),
                },
            }
        except Exception as exc:  # noqa: BLE001
            if session is not None:
                self._drop_ssl_session(session)
            return {"status": "error", "tool": "ssl_kill_switch", "error": str(exc)}

    def _drop_ssl_session(self, session) -> None:
        """Detach after a failed injection, so a failed call leaves nothing in the app."""
        try:
            session.detach()
        except Exception:  # noqa: BLE001 — the app may be gone already
            pass
        if getattr(self, "_frida_session", None) is session:
            self._frida_session = self._ssl_kill_script = None

    # ── mitm_read_flows — Gap #4 ───────────────────────────────────────────

    def mitm_read_flows(self, args: dict) -> dict:
        """Read captured mitmproxy flows as structured JSON using mitmproxy's API.

        Reads from the active capture file or a supplied path.
        Optionally filter by URL substring or HTTP method.

        Args:
            capture_path:  path to .mitm capture file (defaults to active session)
            filter_url:    URL substring to match (optional)
            filter_method: HTTP method filter e.g. "POST" (optional)
            max_flows:     maximum number of flows to return (default 50)
        """
        if not _check_tool("mitmdump"):
            return {"status": "missing_tool", "tool": "mitmproxy",
                    "error": "'mitmdump' not found", "hint": "pip install mitmproxy"}

        capture_path = args.get("capture_path", self._mitm_capture_path)
        if not capture_path or not Path(capture_path).exists():
            return {
                "status": "error",
                "tool": "mitm_read_flows",
                "error": "No capture file found. Run mitm_start first or supply capture_path.",
            }

        # The reader runs `import mitmproxy` under the SERVER's Python (not the
        # mitmdump binary the gate checks); probe importability honestly.
        try:
            probe = subprocess.run(
                [sys.executable, "-c", "import mitmproxy"],
                capture_output=True, text=True, errors="replace", timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "mitm_read_flows",
                    "error": (f"could not check that 'mitmproxy' imports under the server's Python "
                              f"({sys.executable}): the import probe timed out after 30s")}
        if probe.returncode != 0:
            detail = (probe.stderr or "").strip().splitlines()
            return {"status": "missing_tool", "tool": "mitm_read_flows",
                    "error": (f"'mitmproxy' is not importable by the server's Python "
                              f"({sys.executable}): {detail[-1][:200] if detail else 'import failed'}"),
                    "hint": "pip install mitmproxy into the interpreter running android-re-mcp"}

        filter_url = args.get("filter_url", "")
        filter_method = (args.get("filter_method", "") or "").upper()
        max_flows = _coerce_int(args.get("max_flows"), 50, lo=1, hi=100_000)

        # Use mitmdump --script to export flows as JSON
        # the filters run INSIDE the reader (1.10.0 serialized every flow —
        # bodies included — and filtered afterwards)
        read_script = (
            "from mitmproxy import io as mio, http\n"
            "import sys, json\n"
            "sys.path.insert(0, sys.argv[5])\n"
            "from android_re_mcp.handlers.protodecode import decode_for_flow\n"
            "filter_url = sys.argv[2].lower()\n"
            "filter_method = sys.argv[3].upper()\n"
            "max_flows = int(sys.argv[4])\n"
            "flows = []\n"
            "total = 0\n"
            "matched_total = 0\n"
            + _FLOW_READER +
            "with open(sys.argv[1], 'rb') as fh:\n"
            "    for f in read_flows(fh):\n"
            "        if not isinstance(f, http.HTTPFlow): continue\n"
            "        total += 1\n"
            "        if filter_url and filter_url not in f.request.pretty_url.lower(): continue\n"
            "        if filter_method and f.request.method.upper() != filter_method: continue\n"
            "        matched_total += 1\n"
            "        if len(flows) < max_flows:\n"
            "            flows.append({\n"
            "                'index': total - 1,\n"
            "                'id': f.id,\n"
            "                'method': f.request.method,\n"
            "                'url': f.request.pretty_url,\n"
            "                'request_headers': dict(f.request.headers),\n"
            "                'request_body': (f.request.get_text(strict=False) or '')[:2000],\n"
            "                'response_code': f.response.status_code if f.response else None,\n"
            "                'response_headers': dict(f.response.headers) if f.response else {},\n"
            "                'response_body': (f.response.get_text(strict=False) or '')[:2000] if f.response else '',\n"
            "            })\n"
            "            for side, msg in (('request', f.request), ('response', f.response)):\n"
            "                dec = decode_for_flow(msg) if msg is not None else None\n"
            "                if dec is not None: flows[-1][side + '_decoded_protobuf'] = dec\n"
            "print(json.dumps({'total': total, 'matched_total': matched_total, 'flows': flows, 'read_error': read_error}))\n"
        )

        try:
            proc = subprocess.run(
                [sys.executable, "-c", read_script, capture_path, filter_url, filter_method, str(max_flows),
                 str(Path(__file__).resolve().parents[2])],
                capture_output=True, text=True, errors="replace", timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                return {"status": "error", "tool": "mitm_read_flows",
                        "error": (proc.stderr or "")[-1000:]}

            import json as _json
            parsed = _json.loads(proc.stdout)
            total_flows: int = parsed["total"]
            filtered: list[dict] = parsed["flows"]
            matched_total = parsed.get("matched_total", len(filtered))
            read_error = parsed.get("read_error")
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "mitm_read_flows", "error": str(exc)}

        shown_flows = filtered[:max_flows]
        output = {
            "capture_path": capture_path,
            "total_flows": total_flows,
            "filtered_flows": matched_total,
            "flows": shown_flows,
        }
        if read_error:
            output["read_error"] = read_error
        if matched_total > len(shown_flows) or len(filtered) > max_flows:
            output["truncated"] = True
            output["hint"] = "raise max_flows, or narrow with filter_url or filter_method"
        return {"status": "ok", "tool": "mitm_read_flows", "output": output}

    # ── mitm_export_har — Gap #4 ──────────────────────────────────────────

    def mitm_export_har(self, args: dict) -> dict:
        """Export captured mitmproxy flows to HAR (HTTP Archive) format.

        HAR files can be opened in Chrome DevTools, Fiddler, or Burp Suite.

        Args:
            capture_path:  path to .mitm file (defaults to active session)
            output_path:   where to write the .har file (optional)
        """
        if not _check_tool("mitmdump"):
            return {"status": "missing_tool", "tool": "mitmproxy",
                    "error": "'mitmdump' not found"}

        capture_path = args.get("capture_path", self._mitm_capture_path)
        if not capture_path or not Path(capture_path).exists():
            return {
                "status": "error",
                "tool": "mitm_export_har",
                "error": "No capture file. Run mitm_start first or supply capture_path.",
            }

        # The export runs `import mitmproxy` under the SERVER's Python — not
        # the mitmdump binary the gate above checks. Probe importability and
        # name the interpreter when it fails.
        try:
            probe = subprocess.run(
                [sys.executable, "-c", "import mitmproxy"],
                capture_output=True, text=True, errors="replace", timeout=30,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            # A slow interpreter says nothing about whether mitmproxy imports (pass-2 F-42: this
            # branch used to read probe.stderr off None and crash instead of answering).
            return {
                "status": "error", "tool": "mitm_export_har",
                "error": (f"could not check that 'mitmproxy' imports under the server's Python "
                          f"({sys.executable}): the import probe timed out after 30s"),
                "hint": "retry; if it keeps timing out, run that interpreter's `-c 'import mitmproxy'` by hand",
            }
        if probe.returncode != 0:
            detail = (probe.stderr or "").strip().splitlines()
            return {
                "status": "missing_tool", "tool": "mitm_export_har",
                "error": (f"'mitmproxy' is not importable by the server's Python "
                          f"({sys.executable}): {detail[-1][:200] if detail else 'import failed'}"),
                "hint": "pip install mitmproxy into the interpreter running android-re-mcp",
            }

        output_path = args.get("output_path",
                               str(Path(capture_path).with_suffix(".har")))

        # HAR 1.2: text bodies go in content.text; binary bodies go base64 with
        # content.encoding = 'base64'. content.size is always the full decoded byte
        # count; text truncation (4000 chars) is reported separately via comment.
        har_script = (
            "from mitmproxy import io as mio, http\n"
            "import sys, json, datetime, base64\n"
            "sys.path.insert(0, sys.argv[3])\n"
            "from android_re_mcp.handlers.protodecode import decode_for_flow\n"
            "def _with_proto(comment, msg):\n"
            "    dec = decode_for_flow(msg)\n"
            "    if dec is None: return comment\n"
            "    return ((comment + '; ') if comment else '') + 'decoded_protobuf: ' + json.dumps(dec)\n"
            "entries = []\n"
            "no_response = 0\n"
            "truncated = 0\n"
            "def _valid_utf8(b):\n"
            "    try:\n"
            "        b.decode('utf-8')\n"
            "        return True\n"
            "    except UnicodeDecodeError:\n"
            "        return False\n"
            "def _is_text_body(raw, ctype):\n"
            "    if not raw:\n"
            "        return True\n"
            "    ct = (ctype or '').lower()\n"
            "    if ct.startswith('text/') or any(k in ct for k in ('json', 'xml', 'javascript', 'x-www-form-urlencoded', 'html', 'svg')):\n"
            "        return True\n"
            "    if ct.startswith(('image/', 'audio/', 'video/')) or any(k in ct for k in ('octet-stream', 'protobuf', 'gzip', 'zip', 'pdf', 'wasm')):\n"
            "        return False\n"
            "    return b'\\x00' not in raw and _valid_utf8(raw)\n"
            "def _body(raw, ctype):\n"
            "    raw = raw or b''\n"
            "    if _is_text_body(raw, ctype):\n"
            "        t = raw.decode('utf-8', 'replace')\n"
            "        cut = len(t) > 4000\n"
            "        return t[:4000], len(raw), cut, False\n"
            "    return base64.b64encode(raw).decode('ascii'), len(raw), False, True\n"
            + _FLOW_READER +
            "with open(sys.argv[1], 'rb') as fh:\n"
            "    for f in read_flows(fh):\n"
            "        if not isinstance(f, http.HTTPFlow): continue\n"
            "        if not f.response:\n"
            "            # a flow that never got a response (pin failures, resets)\n"
            "            # is evidence, not garbage — count it, keep it out of HAR\n"
            "            no_response += 1\n"
            "            continue\n"
            "        req_ct = f.request.headers.get('content-type', '')\n"
            "        resp_ct = f.response.headers.get('content-type', '')\n"
            "        req_txt, req_size, req_cut, req_b64 = _body(f.request.get_content(strict=False), req_ct)\n"
            "        resp_txt, resp_size, resp_cut, resp_b64 = _body(f.response.get_content(strict=False), resp_ct)\n"
            "        if req_cut or resp_cut:\n"
            "            truncated += 1\n"
            "        content = {'size': resp_size, 'mimeType': resp_ct, 'text': resp_txt,\n"
            "                   'comment': 'binary body base64-encoded' if resp_b64 else ('body text truncated to 4000 chars' if resp_cut else '')}\n"
            "        content['comment'] = _with_proto(content['comment'], f.response)\n"
            "        if resp_b64:\n"
            "            content['encoding'] = 'base64'\n"
            "        entries.append({\n"
            "            'startedDateTime': datetime.datetime.fromtimestamp(f.request.timestamp_start, datetime.timezone.utc).isoformat().replace('+00:00', 'Z'),\n"
            "            'request': {\n"
            "                'method': f.request.method,\n"
            "                'url': f.request.pretty_url,\n"
            "                'httpVersion': 'HTTP/1.1',\n"
            "                'headers': [{'name': k, 'value': v} for k, v in f.request.headers.items()],\n"
            "                'queryString': [],\n"
            "                'cookies': [],\n"
            "                'headersSize': -1,\n"
            "                'bodySize': len(f.request.raw_content or b''),\n"
            "                **({'postData': {'mimeType': req_ct, 'text': req_txt, 'comment': _with_proto('base64-encoded binary body' if req_b64 else ('body text truncated to 4000 chars' if req_cut else ''), f.request)}} if f.request.raw_content else {}),\n"
            "            },\n"
            "            'response': {\n"
            "                'status': f.response.status_code,\n"
            "                'statusText': f.response.reason,\n"
            "                'httpVersion': 'HTTP/1.1',\n"
            "                'headers': [{'name': k, 'value': v} for k, v in f.response.headers.items()],\n"
            "                'cookies': [],\n"
            "                'content': content,\n"
            "                'redirectURL': '',\n"
            "                'headersSize': -1,\n"
            "                'bodySize': len(f.response.raw_content or b''),\n"
            "            },\n"
            "            'time': 0,\n"
            "            'cache': {},\n"
            "            'timings': {'send': 0, 'wait': 0, 'receive': 0},\n"
            "        })\n"
            "har = {'log': {'version': '1.2', 'creator': {'name': 'android-re-mcp', 'version': '1'}, 'entries': entries}}\n"
            "with open(sys.argv[2], 'w') as out: json.dump(har, out, indent=2)\n"
            "print(json.dumps({'flows': len(entries), 'no_response': no_response, 'truncated_bodies': truncated, 'read_error': read_error}))\n"
        )

        try:
            proc2 = subprocess.run(
                [sys.executable, "-c", har_script, capture_path, output_path,
                 str(Path(__file__).resolve().parents[2])],
                capture_output=True, text=True, errors="replace", timeout=60,
                        stdin=subprocess.DEVNULL,
            )
            if proc2.returncode != 0:
                return {"status": "error", "tool": "mitm_export_har",
                        "error": (proc2.stderr or "")[-1000:]}

            stats: dict = {}
            for line in reversed((proc2.stdout or "").strip().splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        stats = json.loads(line)
                    except ValueError:
                        stats = {}
                    break
            return {
                "status": "ok",
                "tool": "mitm_export_har",
                "output": {
                    "har_path": output_path,
                    "exists": Path(output_path).exists(),
                    "flows": stats.get("flows"),
                    **({"no_response_flows": stats["no_response"]}
                       if stats.get("no_response") else {}),
                    **({"read_error": stats["read_error"]} if stats.get("read_error") else {}),
                    **({"truncated_bodies": stats["truncated_bodies"],
                        "truncation_note": "text bodies longer than 4000 chars are truncated in the HAR text; "
                                "content.size reports the full byte length"}
                       if stats.get("truncated_bodies") else {}),
                    "message": proc2.stdout.strip(),
                    "note": ("Open in Chrome DevTools (Network → Import) or Burp Suite (Import HAR). "
                             "Binary bodies are base64-encoded with content.encoding='base64'."),
                },
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "mitm_export_har", "error": "Timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "mitm_export_har", "error": str(exc)}
