"""
handlers/network.py — Network interception handlers.

Tools: mitm_start, mitm_stop, mitm_install_ca, ssl_kill_switch, mitm_read_flows, mitm_export_har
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
from android_re_mcp.paths import captures_dir

logger = logging.getLogger(__name__)

# Defaults for mitm_install_ca: the CA mitmdump generates for the server
# HOME, and the system-CA module from the verified setup (README:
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
// Native OpenSSL / BoringSSL bypass (no Java bridge needed).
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

if (typeof Java !== "undefined" && Java.perform) {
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
    console.log("[SSL-KS] no Java bridge in this runtime (frida 17 removed the bundled "
        + "bridges): only native-layer pinning is bypassed; Java-layer pinning "
        + "needs a script bundled with frida-java-bridge");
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

    # ── mitm_start ─────────────────────────────────────────────────────────

    def mitm_start(self, args: dict) -> dict:
        if not _check_tool("mitmdump"):
            return _missing("mitmproxy")

        if self._mitm_proc and self._mitm_proc.poll() is None:
            return {
                "status": "ok",
                "tool": "mitmproxy",
                "output": {"message": "mitmproxy already running", "pid": self._mitm_proc.pid},
            }

        port = int(args.get("port", 8080))
        capture_dir = captures_dir()
        # ns: stop+start in the same second would otherwise truncate the
        # previous capture file
        capture_path = str(capture_dir / f"capture_{time.time_ns()}.mitm")
        self._mitm_capture_path = capture_path

        try:
            err_file = capture_dir / "mitm.err"
            self._mitm_err_file = err_file
            # The child inherits its own copy of the descriptor; the parent's copy
            # closes here instead of lingering for the life of the server.
            with open(err_file, "ab") as err_fh:
                self._mitm_proc = subprocess.Popen(
                    [find_cli("mitmdump") or "mitmdump", "--listen-host", "127.0.0.1", "-p", str(port), "-w", capture_path],
                    stdout=subprocess.DEVNULL,
                    stderr=err_fh,
                    stdin=subprocess.DEVNULL,
                )
            time.sleep(1)  # Give mitmproxy a moment to bind
            if self._mitm_proc.poll() is not None:
                # 1.10.0 reported started: true after the fixed sleep without
                # checking; a proxy that died on startup now answers honestly
                tail = err_file.read_text(errors="replace")[-300:] if err_file.exists() else ""
                return {"status": "error", "tool": "mitmproxy",
                        "error": f"mitmdump exited during startup (rc {self._mitm_proc.returncode}): {tail}"}
            return {
                "status": "ok",
                "tool": "mitmproxy",
                "output": {
                    "started": True,
                    "pid_alive": True,
                    "port": port,
                    "capture_path": capture_path,
                    "pid": self._mitm_proc.pid,
                    "proxy_hint": (
                        f"Listening on 127.0.0.1:{port} only. Run `adb reverse tcp:{port} tcp:{port}` "
                        f"and set the device proxy to 127.0.0.1:{port}."
                    ),
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "mitmproxy", "error": str(exc)}

    # ── mitm_stop ──────────────────────────────────────────────────────────

    def mitm_stop(self, args: dict) -> dict:  # noqa: ARG002
        if self._mitm_proc is None:
            return {"status": "ok", "tool": "mitmproxy", "output": {"message": "not running"}}

        try:
            self._mitm_proc.terminate()
            self._mitm_proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            self._mitm_proc.kill()

        capture_path = self._mitm_capture_path
        self._mitm_proc = None
        self._mitm_capture_path = None

        return {
            "status": "ok",
            "tool": "mitmproxy",
            "output": {"stopped": True, "capture_path": capture_path},
        }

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
        try:
            info = pem.stat()
        except OSError as exc:
            return {
                "status": "error",
                "tool": "mitm_install_ca",
                "error": f"cannot read CA PEM at {pem}: {exc}. "
                         f"Run mitm_start once to generate the default CA ({_MITM_CA_DEFAULT}).",
            }
        if not stat.S_ISREG(info.st_mode):
            return {"status": "error", "tool": "mitm_install_ca",
                    "error": f"pem_path '{pem}' is not a regular file (FIFO/device paths "
                             "can block or exhaust memory)"}
        if info.st_size > _PEM_MAX_BYTES:
            return {"status": "error", "tool": "mitm_install_ca",
                    "error": f"pem_path '{pem}' is {info.st_size} bytes; a CA PEM must be "
                             f"under {_PEM_MAX_BYTES} bytes"}
        try:
            with pem.open("rb") as fh:
                data = fh.read(_PEM_MAX_BYTES + 1)
        except OSError as exc:
            return {
                "status": "error",
                "tool": "mitm_install_ca",
                "error": f"cannot read CA PEM at {pem}: {exc}. "
                         f"Run mitm_start once to generate the default CA ({_MITM_CA_DEFAULT}).",
            }
        if len(data) > _PEM_MAX_BYTES:
            return {"status": "error", "tool": "mitm_install_ca",
                    "error": f"pem_path '{pem}' grew past {_PEM_MAX_BYTES} bytes while reading"}
        if b"PRIVATE KEY" in data:
            return {"status": "error", "tool": "mitm_install_ca",
                    "error": "pem_path contains a PRIVATE KEY block; pass the certificate "
                             "only (mitmproxy-ca-cert.pem), never the combined CA PEM"}
        if b"BEGIN CERTIFICATE" not in data:
            return {"status": "error", "tool": "mitm_install_ca",
                    "error": "pem_path contains no CERTIFICATE block"}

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
                         "Install FlyPhantomFly/mitm-ca-system first (README: HTTPS interception setup).",
            }

        already = _su(f"sha256sum {shlex.quote(module_dir + '/certs/' + cert_file)}")
        staged_now = not (already.returncode == 0 and sha in (already.stdout or ""))
        live = _su(f"ls {shlex.quote('/apex/com.android.conscrypt/cacerts/' + cert_file)}")
        activated = live.returncode == 0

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
            boot_before = (_adb("shell", "cat /proc/sys/kernel/random/boot_id",
                                serial=serial, timeout=30).stdout or "").strip()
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
                boot_after = (_adb("shell", "cat /proc/sys/kernel/random/boot_id",
                                   serial=serial, timeout=30).stdout or "").strip()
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
            live = _su(f"ls {shlex.quote('/apex/com.android.conscrypt/cacerts/' + cert_file)}")
            activated = live.returncode == 0

        return {
            "status": "ok",
            "tool": "mitm_install_ca",
            "output": {
                "staged": f"{module_dir}/certs/{cert_file}",
                "subject": (subject.stdout or "").strip(),
                "sha256": sha,
                "already_staged": not staged_now,
                "rebooted": rebooted,
                "activated_in_apex_store": activated,
                "reboot_required": not activated,
                "note": ("the module merges the staged cert into the system trust store at boot; "
                         "uninstall the module and reboot to restore stock trust"),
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

        try:
            from android_re_mcp.handlers.dynamic import (
                _get_frida_device,
                attach_log_handler,
                attach_with_pid_fallback,
                quiet_log_handler,
            )

            # 1.10.0 called frida.get_usb_device() directly: it ignored
            # ANDROID_RE_MCP_FRIDA_ENDPOINT and had no identifier→pid
            # fallback. Both come from the shared helpers now, and the
            # session/script are kept on the handler so the hook is not
            # garbage-collected mid-session.
            device = _get_frida_device(timeout=10)
            session = attach_with_pid_fallback(device, package)
            script = attach_log_handler(session.create_script(_SSL_KILL_SWITCH_SCRIPT))
            messages: list[str] = []

            class _ListQueue:
                """Adapts a list to the log handler's queue.put protocol, so
                the script's console.log lines (the only reporting the
                ssl-kill-switch script does) land in `messages` (R8-U3)."""

                def __init__(self, sink):
                    self.sink = sink

                def put(self, item):
                    self.sink.append(item)

            script.set_log_handler(quiet_log_handler(_ListQueue(messages)))
            self._frida_device = device
            self._frida_session = session
            self._ssl_kill_script = script

            def on_message(msg: dict, _data):  # noqa: ANN001
                if msg.get("type") == "send":
                    messages.append(str(msg.get("payload", "")))

            script.on("message", on_message)
            script.load()
            # the script's hooks install from Java.perform callbacks, which
            # fire asynchronously after load; give them a moment so the
            # [SSL-KS] console lines are in `messages` (R8-U3)
            time.sleep(1.5)

            native_only = any("only native-layer pinning is bypassed" in m for m in messages)
            return {
                "status": "ok",
                "tool": "ssl_kill_switch",
                "output": {
                    "package": package,
                    "injected": True,
                    "messages": messages,
                    "note": (
                        "Native-layer SSL pinning bypass active; the Java bridge is "
                        "absent in this runtime, so Java-layer pinning is unchanged."
                        if native_only else
                        "SSL pinning bypass active for this session."
                    ),
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "ssl_kill_switch", "error": str(exc)}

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

        filter_url = args.get("filter_url", "")
        filter_method = (args.get("filter_method", "") or "").upper()
        max_flows = int(args.get("max_flows", 50))

        # Use mitmdump --script to export flows as JSON
        # the filters run INSIDE the reader (1.10.0 serialized every flow —
        # bodies included — and filtered afterwards)
        read_script = (
            "from mitmproxy import io as mio, http\n"
            "import sys, json\n"
            "filter_url = sys.argv[2].lower()\n"
            "filter_method = sys.argv[3].upper()\n"
            "flows = []\n"
            "total = 0\n"
            "with open(sys.argv[1], 'rb') as fh:\n"
            "    for f in mio.FlowReader(fh).stream():\n"
            "        if not isinstance(f, http.HTTPFlow): continue\n"
            "        total += 1\n"
            "        if filter_url and filter_url not in f.request.pretty_url.lower(): continue\n"
            "        if filter_method and f.request.method.upper() != filter_method: continue\n"
            "        entry = {\n"
            "            'method': f.request.method,\n"
            "            'url': f.request.pretty_url,\n"
            "            'request_headers': dict(f.request.headers),\n"
            "            'request_body': (f.request.get_text(strict=False) or '')[:2000],\n"
            "            'response_code': f.response.status_code if f.response else None,\n"
            "            'response_headers': dict(f.response.headers) if f.response else {},\n"
            "            'response_body': (f.response.get_text(strict=False) or '')[:2000] if f.response else '',\n"
            "        }\n"
            "        flows.append(entry)\n"
            "print(json.dumps({'total': total, 'flows': flows}))\n"
        )

        try:
            proc = subprocess.run(
                [sys.executable, "-c", read_script, capture_path, filter_url, filter_method],
                capture_output=True, text=True, errors="replace", timeout=30,
                stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                return {"status": "error", "tool": "mitm_read_flows",
                        "error": proc.stderr[:1000]}

            import json as _json
            parsed = _json.loads(proc.stdout)
            total_flows: int = parsed["total"]
            filtered: list[dict] = parsed["flows"]
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "mitm_read_flows", "error": str(exc)}

        return {
            "status": "ok",
            "tool": "mitm_read_flows",
            "output": {
                "capture_path": capture_path,
                "total_flows": total_flows,
                "filtered_flows": len(filtered),
                "flows": filtered[:max_flows],
            },
        }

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

        # Fall back: manual HAR construction from the Python API
        har_script = (
            "from mitmproxy import io as mio, http\n"
            "import sys, json, datetime\n"
            "entries = []\n"
            "no_response = 0\n"
            "truncated = 0\n"
            "with open(sys.argv[1], 'rb') as fh:\n"
            "    for f in mio.FlowReader(fh).stream():\n"
            "        if not isinstance(f, http.HTTPFlow): continue\n"
            "        if not f.response:\n"
            "            # a flow that never got a response (pin failures, resets)\n"
            "            # is evidence, not garbage — count it, keep it out of HAR\n"
            "            no_response += 1\n"
            "            continue\n"
            "        req_text = f.request.get_text(strict=False) or ''\n"
            "        resp_text = f.response.get_text(strict=False) or ''\n"
            "        if len(req_text) > 4000 or len(resp_text) > 4000:\n"
            "            truncated += 1\n"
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
            "                'bodySize': len(f.request.content),\n"
            "                'postData': {'mimeType': f.request.headers.get('content-type',''), 'text': req_text[:4000], 'comment': 'body text truncated to 4000 chars' if len(req_text) > 4000 else ''} if f.request.content else None,\n"
            "            },\n"
            "            'response': {\n"
            "                'status': f.response.status_code,\n"
            "                'statusText': f.response.reason,\n"
            "                'httpVersion': 'HTTP/1.1',\n"
            "                'headers': [{'name': k, 'value': v} for k, v in f.response.headers.items()],\n"
            "                'cookies': [],\n"
            "                'content': {'size': len(f.response.content), 'mimeType': f.response.headers.get('content-type',''), 'text': resp_text[:4000], 'comment': 'body text truncated to 4000 chars' if len(resp_text) > 4000 else ''},\n"
            "                'redirectURL': '',\n"
            "                'headersSize': -1,\n"
            "                'bodySize': len(f.response.content),\n"
            "            },\n"
            "            'time': 0,\n"
            "            'cache': {},\n"
            "            'timings': {'send': 0, 'wait': 0, 'receive': 0},\n"
            "        })\n"
            "har = {'log': {'version': '1.2', 'creator': {'name': 'android-re-mcp', 'version': '1'}, 'entries': entries}}\n"
            "with open(sys.argv[2], 'w') as out: json.dump(har, out, indent=2)\n"
            "print(json.dumps({'flows': len(entries), 'no_response': no_response, 'truncated_bodies': truncated}))\n"
        )

        try:
            proc2 = subprocess.run(
                [sys.executable, "-c", har_script, capture_path, output_path],
                capture_output=True, text=True, errors="replace", timeout=60,
                        stdin=subprocess.DEVNULL,
            )
            if proc2.returncode != 0:
                return {"status": "error", "tool": "mitm_export_har",
                        "error": proc2.stderr[:1000]}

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
                    **({"truncated_bodies": stats["truncated_bodies"],
                        "note": "bodies longer than 4000 chars are truncated in the HAR text; "
                                "content.size still reports the full length"}
                       if stats.get("truncated_bodies") else {}),
                    "message": proc2.stdout.strip(),
                    "note": "Open in Chrome DevTools (Network → Import) or Burp Suite (Import HAR).",
                },
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "mitm_export_har", "error": "Timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "mitm_export_har", "error": str(exc)}
