"""
handlers/network.py — Network interception handlers.

Tools: mitm_start, mitm_stop, ssl_kill_switch, mitm_read_flows, mitm_export_har
"""

from __future__ import annotations

import logging
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from android_re_mcp.paths import captures_dir

logger = logging.getLogger(__name__)


def _check_tool(name: str) -> bool:
    import shutil

    return shutil.which(name) is not None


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
        capture_path = str(capture_dir / f"capture_{int(time.time())}.mitm")
        self._mitm_capture_path = capture_path

        try:
            err_file = capture_dir / "mitm.err"
            self._mitm_err_file = err_file
            # The child inherits its own copy of the descriptor; the parent's copy
            # closes here instead of lingering for the life of the server.
            with open(err_file, "ab") as err_fh:
                self._mitm_proc = subprocess.Popen(
                    ["mitmdump", "--listen-host", "127.0.0.1", "-p", str(port), "-w", capture_path],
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

            return {
                "status": "ok",
                "tool": "ssl_kill_switch",
                "output": {
                    "package": package,
                    "injected": True,
                    "messages": messages,
                    "note": "SSL pinning bypass active for this session.",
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
            "            'request_body': f.request.get_text(strict=False)[:2000],\n"
            "            'response_code': f.response.status_code if f.response else None,\n"
            "            'response_headers': dict(f.response.headers) if f.response else {},\n"
            "            'response_body': f.response.get_text(strict=False)[:2000] if f.response else '',\n"
            "        }\n"
            "        flows.append(entry)\n"
            "print(json.dumps({'total': total, 'flows': flows}))\n"
        )

        try:
            proc = subprocess.run(
                [sys.executable, "-c", read_script, capture_path, filter_url, filter_method],
                capture_output=True, text=True, timeout=30,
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

        output_path = args.get("output_path",
                               str(Path(capture_path).with_suffix(".har")))

        # Fall back: manual HAR construction from the Python API
        har_script = (
            "from mitmproxy import io as mio, http\n"
            "import sys, json, datetime\n"
            "entries = []\n"
            "with open(sys.argv[1], 'rb') as fh:\n"
            "    for f in mio.FlowReader(fh).stream():\n"
            "        if not isinstance(f, http.HTTPFlow) or not f.response: continue\n"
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
            "                'postData': {'mimeType': f.request.headers.get('content-type',''), 'text': f.request.get_text(strict=False)[:4000]} if f.request.content else None,\n"
            "            },\n"
            "            'response': {\n"
            "                'status': f.response.status_code,\n"
            "                'statusText': f.response.reason,\n"
            "                'httpVersion': 'HTTP/1.1',\n"
            "                'headers': [{'name': k, 'value': v} for k, v in f.response.headers.items()],\n"
            "                'cookies': [],\n"
            "                'content': {'size': len(f.response.content), 'mimeType': f.response.headers.get('content-type',''), 'text': f.response.get_text(strict=False)[:4000]},\n"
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
            "print(f'Exported {len(entries)} flows')\n"
        )

        try:
            proc2 = subprocess.run(
                [sys.executable, "-c", har_script, capture_path, output_path],
                capture_output=True, text=True, timeout=60,
                        stdin=subprocess.DEVNULL,
            )
            if proc2.returncode != 0:
                return {"status": "error", "tool": "mitm_export_har",
                        "error": proc2.stderr[:1000]}

            return {
                "status": "ok",
                "tool": "mitm_export_har",
                "output": {
                    "har_path": output_path,
                    "exists": Path(output_path).exists(),
                    "message": proc2.stdout.strip(),
                    "note": "Open in Chrome DevTools (Network → Import) or Burp Suite (Import HAR).",
                },
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "mitm_export_har", "error": "Timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "mitm_export_har", "error": str(exc)}
