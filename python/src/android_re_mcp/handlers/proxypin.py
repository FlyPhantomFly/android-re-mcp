"""
handlers/proxypin.py — ProxyPin on-device capture, via the app's built-in MCP.

ProxyPin (com.network.proxy) ships an MCP server (streamable HTTP on the
device at 127.0.0.1:9127/mcp, bearer token on mobile, 43 tools: flows,
search, bodies, WebSocket frames, breakpoints, rewrites, JS rules, replay).
These handlers bridge it into this server so ProxyPin's toolset is reachable
without a second MCP client: connect/status manage the adb forward, token
and app lifecycle; proxypin_tools lists the live tool surface; proxypin_call
invokes any of them after validating the name against the live tools/list
and the arguments against its schema.

The app build is pinned: the MCP surface was evaluated on ProxyPin 1.4.1
(versionCode 42, apk sha256 731bd156d3485c41d15072e967898d36f4bafae3389b64c58da4335fbe571166).
A different running build is reported as a pin mismatch, not refused.

Token resolution order: config.toml ``[proxypin] token`` (durable; keep the
file chmod 600) → read from the device with root (ui_config.json mcpToken).
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from importlib import metadata
from typing import Any, Optional

from android_re_mcp.handlers.caps import cap_items

_PROXY_PACKAGE = "com.network.proxy"
_PROXY_MCP_PATH = "/mcp"
_PROXY_PORT_DEFAULT = 9127

# Pinned app build (evaluated 2026-12-01). A mismatch is a warning, not a
# refusal: newer ProxyPin builds may add tools; the pin marks what this
# bridge was verified against.
_PINNED_VERSION = "1.4.1"
_PINNED_VERSION_CODE = 42
_PINNED_APK_SHA256 = "731bd156d3485c41d15072e967898d36f4bafae3389b64c58da4335fbe571166"

_DEFAULT_MAX_CHARS = 20000
_MAX_CHARS_CAP = 200000
_START_APP_POLLS = 10  # × 1 s: monkey launch → pidof

try:
    _CLIENT_VERSION = metadata.version("android-re-mcp")
except Exception:  # noqa: BLE001 — running from a tree without install metadata
    _CLIENT_VERSION = "0"

_TYPE_CHECKS = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "array": lambda v: isinstance(v, list),
    "object": lambda v: isinstance(v, dict),
    "null": lambda v: v is None,
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Do not follow a redirect with the bearer token attached."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


# A private opener: ProxyHandler({}) ignores http_proxy/https_proxy, and the
# no-redirect handler prevents the bearer token from being replayed to a
# redirect target. urllib's module-level urlopen honors both ambient settings.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


_MAX_HTTP_BODY = 32 * 1024 * 1024  # 32 MiB response cap on the loopback bridge


def _read_capped(resp, timeout: float) -> bytes:
    """Bounded body read with a total wall-clock deadline (not just per socket op)."""
    deadline = time.monotonic() + max(0.05, timeout)
    chunks: list[bytes] = []
    total = 0
    read1 = getattr(resp, "read1", None)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("ProxyPin response read exceeded the timeout")
        want = min(65536, _MAX_HTTP_BODY + 1 - total)
        if want <= 0:
            raise OSError("ProxyPin response exceeded the 32 MiB size cap")
        chunk = read1(want) if read1 is not None else resp.read(want)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > _MAX_HTTP_BODY:
            raise OSError("ProxyPin response exceeded the 32 MiB size cap")
    return b"".join(chunks)


def _request(port: int, token: str, payload: dict, timeout: float = 10.0,
             session_id: Optional[str] = None) -> tuple[int, str, Optional[str], bytes]:
    """One MCP streamable-HTTP POST. Returns (status, content_type,
    mcp-session-id, body). HTTP errors come back as data, never raised:
    the callers turn 401/403/3xx/5xx into honest tool results. A read timeout
    or over-cap body raises TimeoutError/OSError (subclasses callers catch)."""
    url = f"http://127.0.0.1:{port}{_PROXY_MCP_PATH}"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if session_id:
        headers["mcp-session-id"] = session_id
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    try:
        with _opener.open(req, timeout=timeout) as resp:
            return (resp.status, resp.headers.get_content_type(),
                    resp.headers.get("mcp-session-id"), _read_capped(resp, timeout))
    except urllib.error.HTTPError as exc:
        ctype = exc.headers.get_content_type() if exc.headers is not None else ""
        sid = exc.headers.get("mcp-session-id") if exc.headers is not None else None
        try:
            data = _read_capped(exc, timeout)
        except (OSError, ValueError):
            data = b""
        return exc.code, ctype, sid, data


def _parse_messages(ctype: str, body: bytes) -> list[dict]:
    """All JSON-RPC message dicts in a JSON or SSE body (multi-line data: supported)."""
    if not body:
        return []
    text = body.decode("utf-8", errors="replace")
    if "text/event-stream" in (ctype or ""):
        out: list[dict] = []
        for event in re.split(r"\r?\n\r?\n", text):
            data_lines = [ln[5:].lstrip(" ") for ln in event.splitlines() if ln.startswith("data:")]
            if not data_lines:
                continue
            try:
                parsed = json.loads("\n".join(data_lines))
            except ValueError:
                continue
            if isinstance(parsed, dict):
                out.append(parsed)
            elif isinstance(parsed, list):
                out.extend(p for p in parsed if isinstance(p, dict))
        return out
    try:
        parsed = json.loads(text)
    except ValueError:
        return []
    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [p for p in parsed if isinstance(p, dict)]
    return []


def _response_for_id(ctype: str, body: bytes, expected_id: int) -> Optional[dict]:
    """The JSON-RPC response matching *expected_id* (skips SSE progress/other messages)."""
    messages = _parse_messages(ctype, body)
    for msg in messages:
        if msg.get("id") == expected_id:
            return msg
    if "text/event-stream" not in (ctype or ""):
        for msg in messages:
            if "id" not in msg and ("result" in msg or "error" in msg):
                return msg
    return None


def _parse_body(ctype: str, body: bytes) -> Optional[dict]:
    """Single JSON-RPC response body (kept for callers/tests that parse one body)."""
    messages = _parse_messages(ctype, body)
    return messages[0] if messages else None


def _config() -> dict:
    from android_re_mcp.config import load_config

    section = load_config().get("proxypin", {})
    return section if isinstance(section, dict) else {}


class ProxyPinHandler:
    """Stateful ProxyPin MCP bridge.

    Each public call re-connects (forward, token, initialize, tools/list)
    by design — app relaunches and port churn make a cached connection a
    lie — so nothing is cached between calls. A 401 during initialize
    re-resolves the token once from the device. A 401 on a later tools/call
    is reported, not retried mid-flight.
    """

    _SERIALIZE = True

    # ── device-side helpers (adb; call-time import keeps tests patchable) ──

    def _adb(self, *args: str, serial: Optional[str] = None, timeout: int = 30):
        from android_re_mcp.handlers.device import _adb

        return _adb(*args, serial=serial, timeout=timeout)

    def _app_running(self, serial: Optional[str]) -> bool:
        proc = self._adb("shell", f"pidof {_PROXY_PACKAGE}", serial=serial)
        return bool((proc.stdout or "").strip())

    def _app_uid(self, serial: Optional[str]) -> Optional[int]:
        proc = self._adb("shell", f"dumpsys package {_PROXY_PACKAGE}", serial=serial, timeout=60)
        # The package record says `userId=10xxx` on Android 13 and older and `appId=10xxx` on Android 14
        # and newer (pass-3 F-70, boundary measured on emulators). The `uid=10424 gids=[] type=0 prot=signature` line of pass-2 F-57 belongs to a
        # permission the package declares, so it exists only for an app that declares one, and it comes
        # first in the output: it is the fallback, not the first choice.
        text = proc.stdout or ""
        match = re.search(r"\b(?:userId|appId)=(\d+)", text) or re.search(r"\buid=(\d+)", text)
        return int(match.group(1)) if match else None

    def _listener_uid(self, port: int, serial: Optional[str]) -> Optional[int]:
        """UID owning the device-local listener on *port* (None when unknown).

        The bearer token must not go to whichever app bound the port first.
        /proc/net/tcp is root-readable; a non-root or restricted device
        returns None and the caller proceeds (same trust as before).
        """
        proc = self._adb("shell", "su -c 'cat /proc/net/tcp /proc/net/tcp6'",
                         serial=serial, timeout=20)
        if proc.returncode != 0:
            return None
        want = f"{port:04X}"
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            # only a listener (state 0A): a finished connection lingers with uid 0
            if len(parts) >= 8 and parts[3] == "0A" and parts[1].upper().endswith(":" + want):
                try:
                    return int(parts[7])
                except ValueError:
                    continue
        return None

    def _apk_sha256(self, serial: Optional[str]) -> Optional[str]:
        """The installed base APK's SHA-256, read on the device (best effort)."""
        path_proc = self._adb("shell", f"pm path {_PROXY_PACKAGE}", serial=serial)
        path = next((line.split(":", 1)[1].strip() for line in
                     (path_proc.stdout or "").splitlines()
                     if line.startswith("package:") and line.split(":", 1)[1].strip().endswith(".apk")),
                    None)
        if not path:
            return None
        digest = self._adb("shell", f"sha256sum {path}", serial=serial, timeout=60)
        match = re.search(r"\b([0-9a-fA-F]{64})\b", digest.stdout or "")
        return match.group(1).lower() if match else None

    def _app_pin_info(self, serial: Optional[str]) -> dict:
        proc = self._adb("shell", f"dumpsys package {_PROXY_PACKAGE}", serial=serial, timeout=60)
        text = proc.stdout or ""
        version = re.search(r"versionName=([^\s]+)", text)
        code = re.search(r"versionCode=(\d+)", text)
        version = version.group(1) if version else None
        version_code = int(code.group(1)) if code else None
        apk_sha = self._apk_sha256(serial)
        apk_match = (apk_sha == _PINNED_APK_SHA256) if apk_sha else None
        version_match = version == _PINNED_VERSION and version_code == _PINNED_VERSION_CODE
        return {
            "version": version,
            "version_code": version_code,
            "pinned_version": _PINNED_VERSION,
            "apk_sha256": apk_sha,
            "pinned_apk_sha256": _PINNED_APK_SHA256,
            "apk_sha_match": apk_match,
            "pin_match": version_match and apk_match is not False,
        }

    def _token_from_device(self, serial: Optional[str]) -> Optional[str]:
        proc = self._adb(
            "shell",
            f"su -c 'cat /data/data/{_PROXY_PACKAGE}/files/ui_config.json'",
            serial=serial,
        )
        if proc.returncode != 0:
            return None
        try:
            config = json.loads((proc.stdout or "").strip())
        except ValueError:
            return None
        token = config.get("mcpToken")
        return token if isinstance(token, str) and token else None

    def _start_app(self, serial: Optional[str]) -> bool:
        self._adb("shell", f"monkey -p {_PROXY_PACKAGE} -c android.intent.category.LAUNCHER 1",
                  serial=serial)
        for _ in range(_START_APP_POLLS):
            time.sleep(1)
            if self._app_running(serial):
                return True
        return False

    def _forward(self, port: int, serial: Optional[str]) -> Optional[str]:
        proc = self._adb("forward", f"tcp:{port}", f"tcp:{port}", serial=serial)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:160]
            return f"adb forward tcp:{port} failed: {detail or 'rc=%d' % proc.returncode}"
        return None

    # ── MCP plumbing ───────────────────────────────────────────────────────

    def _initialize(self, port: int, token: str) -> tuple[Optional[str], Optional[dict], Optional[str]]:
        """initialize + initialized. Returns (session_id, server_info, error)."""
        payload = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "android-re-mcp", "version": _CLIENT_VERSION}},
        }
        try:
            status, ctype, session_id, body = _request(port, token, payload)
        except (urllib.error.URLError, OSError) as exc:
            return None, None, f"MCP endpoint unreachable on 127.0.0.1:{port} ({exc})"
        if status in (401, 403):
            return session_id, None, f"auth rejected (HTTP {status})"
        parsed = _response_for_id(ctype, body, 1)
        if (status != 200 or parsed is None or "result" not in parsed
                or not isinstance(parsed["result"], dict)):
            return session_id, None, f"initialize failed (HTTP {status} or malformed response)"
        self._notify(port, token, session_id)
        info = parsed["result"].get("serverInfo")
        return session_id, info if isinstance(info, dict) else None, None

    def _notify(self, port: int, token: str, session_id: Optional[str]) -> None:
        payload = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        try:
            _request(port, token, payload, session_id=session_id)
        except (urllib.error.URLError, OSError):
            pass

    def _tools_list(self, port: int, token: str, session_id: Optional[str]) -> tuple[Optional[list], Optional[str]]:
        payload = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        try:
            status, ctype, _sid, body = _request(port, token, payload, session_id=session_id)
        except (urllib.error.URLError, OSError) as exc:
            return None, f"tools/list failed ({exc})"
        parsed = _response_for_id(ctype, body, 2)
        if status != 200 or parsed is None or "result" not in parsed or not isinstance(parsed["result"], dict):
            return None, f"tools/list failed (HTTP {status} or malformed result)"
        tools = parsed["result"].get("tools")
        if tools is None:
            return [], None
        if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
            return None, "tools/list returned malformed tools list (expected objects)"
        return tools, None

    def _resolve_token(self, serial: Optional[str], prefer_device: bool = False) -> tuple[Optional[str], str]:
        """config.toml [proxypin] token first, then the device (root)."""
        if not prefer_device:
            token = (_config().get("token") or "").strip()
            if token:
                return token, "config [proxypin]"
        token = self._token_from_device(serial)
        if token:
            return token, "device (root)"
        return None, "unresolved"

    def _connect(self, args: dict, start_app: bool) -> tuple[Optional[dict], Optional[str]]:
        """Full connection path; returns (conn, error). conn carries port,
        token, token_source, session_id, tools and the app/pin info."""
        from android_re_mcp.handlers.device import _check_adb, _missing_adb

        if not _check_adb():
            return None, _missing_adb()["error"]
        serial = args.get("serial") or None
        port = int(args.get("port") or _config().get("port") or _PROXY_PORT_DEFAULT)

        forward_error = self._forward(port, serial)
        if forward_error:
            return None, forward_error

        # A bearer token is about to be sent to whatever owns device-local
        # port 9127. Confirm that listener belongs to ProxyPin before
        # authenticating (the installed package's version proves nothing
        # about which app actually bound the port).
        app_uid = self._app_uid(serial)
        listener_uid = self._listener_uid(port, serial)

        def foreign_owner() -> Optional[str]:
            if app_uid is None or listener_uid is None or app_uid == listener_uid:
                return None
            return (f"port {port} on the device is owned by uid {listener_uid}, "
                    f"not ProxyPin (uid {app_uid}); refusing to send the bearer token")

        if foreign_owner():
            return None, foreign_owner()

        token, token_source = self._resolve_token(serial)
        session_id, _info, error = self._initialize(port, token or "")
        re_resolved = False
        if error and "auth rejected" in error:
            token, token_source = self._resolve_token(serial, prefer_device=True)
            if token:
                re_resolved = True
                session_id, _info, error = self._initialize(port, token)
        if error and "unreachable" in error and start_app:
            if not self._app_running(serial):
                if not self._start_app(serial):
                    return None, ("ProxyPin is not running and did not come up within "
                                  f"{_START_APP_POLLS} s of the monkey launch")
                # The process is up before its MCP port listens, and only now can the
                # port's owner be checked.
                token, token_source = self._resolve_token(serial)
                for attempt in range(_START_APP_POLLS):
                    listener_uid = self._listener_uid(port, serial)
                    if foreign_owner():
                        return None, foreign_owner()
                    session_id, _info, error = self._initialize(port, token or "")
                    if not (error and "unreachable" in error):
                        break
                    if attempt < _START_APP_POLLS - 1:
                        time.sleep(1)
        if error:
            hint = "" if self._app_running(serial) else \
                " (the app is not running; pass start_app:true or open ProxyPin on the device)"
            return None, f"{error}{hint}"

        tools, tools_error = self._tools_list(port, token or "", session_id)
        if tools is None:
            return None, tools_error or "tools/list returned nothing"

        if listener_uid is None:
            listener_check = ("not verified: the device-local port owner could not be read "
                              "(root unavailable or restricted) — same trust as before the check existed")
        elif app_uid is None:
            # pass-2 F-37: this branch used to say "verified" too (the suffix expression had two identical
            # arms), although without ProxyPin's own uid nothing was compared; if the app is not even
            # installed, the port belongs to somebody else and the token is about to go to them
            listener_check = (f"not verified: uid {listener_uid} owns the port, but ProxyPin's own uid could "
                              "not be read to compare it with (is the app installed?) — same trust as before "
                              "the check existed")
        else:
            listener_check = f"verified: uid {listener_uid} owns the port and is ProxyPin's uid"
        conn = {
            "port": port,
            "token": token or "",
            "token_source": token_source,
            "token_re_resolved": re_resolved,
            "session_id": session_id,
            "tools": tools,
            "server_info": _info,
            "listener_uid": listener_uid,
            "listener_check": listener_check,
            "app_uid": app_uid,
            "app": self._app_pin_info(serial),
        }
        return conn, None

    def _rpc(self, conn: dict, method: str, params: dict, request_id: int) -> tuple[Optional[dict], Optional[str]]:
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params:
            payload["params"] = params
        try:
            status, ctype, _sid, body = _request(
                conn["port"], conn["token"], payload, timeout=60.0, session_id=conn["session_id"])
        except (urllib.error.URLError, OSError) as exc:
            return None, f"{method} failed ({exc})"
        parsed = _response_for_id(ctype, body, request_id)
        if status != 200 or parsed is None:
            return None, f"{method} failed (HTTP {status})" if status != 200 else f"{method}: no response for JSON-RPC id {request_id}"
        if "error" in parsed:
            return None, f"{method} error: {json.dumps(parsed['error'])[:200]}"
        result = parsed.get("result")
        if result is not None and not isinstance(result, dict):
            return None, f"{method} returned a malformed non-object result"
        return result, None

    # ── tools ──────────────────────────────────────────────────────────────

    def proxypin_connect(self, args: dict) -> dict:
        conn, error = self._connect(args, start_app=bool(args.get("start_app", True)))
        if error:
            return {"status": "error", "tool": "proxypin_connect", "error": error}
        return {
            "status": "ok",
            "tool": "proxypin_connect",
            "output": {
                "server": conn["server_info"],
                "tool_count": len(conn["tools"]),
                "port": conn["port"],
                "token_source": conn["token_source"],
                "token_re_resolved": conn["token_re_resolved"],
                "listener_uid": conn["listener_uid"],
                "listener_check": conn["listener_check"],
                "app": conn["app"],
                "pin_note": ("app build matches the pin"
                             if conn["app"]["pin_match"]
                             else f"PIN MISMATCH: the MCP surface was evaluated on ProxyPin "
                                  f"{_PINNED_VERSION} (versionCode {_PINNED_VERSION_CODE}); "
                                  "re-evaluate before trusting new behavior"),
            },
        }

    def proxypin_status(self, args: dict) -> dict:
        serial = args.get("serial") or None
        app = self._app_pin_info(serial) if self._adb_ok() else {"pin_match": None}
        conn, error = self._connect(args, start_app=False)
        base = {
            "app": app,
            "app_running": self._app_running(serial) if self._adb_ok() else None,
            "mcp_up": False,
        }
        if error:
            base["reason"] = error
            base["hint"] = "use proxypin_connect (start_app:true) to bring the app up"
            return {"status": "ok", "tool": "proxypin_status", "output": base}
        result, rpc_error = self._rpc(conn, "tools/call",
                                      {"name": "get_proxy_status", "arguments": {}}, 3)
        if rpc_error:
            base["reason"] = rpc_error
            return {"status": "ok", "tool": "proxypin_status", "output": base}
        base["mcp_up"] = True
        content = result.get("content") if isinstance(result, dict) else None
        first = content[0] if isinstance(content, list) and content else None
        base["proxy"] = (str(first.get("text", "") if isinstance(first, dict) else first)[:500]
                         if first is not None else "")
        return {"status": "ok", "tool": "proxypin_status", "output": base}

    def _adb_ok(self) -> bool:
        from android_re_mcp.handlers.device import _check_adb

        return _check_adb()

    def proxypin_tools(self, args: dict) -> dict:
        conn, error = self._connect(args, start_app=bool(args.get("start_app", True)))
        if error:
            return {"status": "error", "tool": "proxypin_tools", "error": error}
        rows = []
        for tool in conn["tools"]:
            schema = tool.get("inputSchema") or {}
            required = schema.get("required", [])
            rows.append({
                "name": tool.get("name"),
                "description": (tool.get("description") or "").split("\n")[0],
                "required": required,
            })
        shown, info = cap_items(
            rows, "raise ANDROID_RE_MCP_MAX_OUTPUT_LINES or read schemas via proxypin_call")
        return {
            "status": "ok",
            "tool": "proxypin_tools",
            "output": {"tools": shown, **info,
                       "hint": "invoke with proxypin_call {tool, arguments}"},
        }

    def proxypin_call(self, args: dict) -> dict:
        tool_name = args.get("tool", "")
        if not isinstance(tool_name, str) or not tool_name:
            return {"status": "error", "tool": "proxypin_call", "error": "'tool' must be a non-empty string"}
        arguments = args.get("arguments", {})
        if arguments is None:
            arguments = {}  # JSON null is not an arguments object; upstream got "arguments": null (pass-2 F-37)
        raw = args.get("max_chars")
        try:
            max_chars = min(max(int(raw) if raw is not None else _DEFAULT_MAX_CHARS, 1),
                            _MAX_CHARS_CAP)
        except (TypeError, ValueError):
            max_chars = _DEFAULT_MAX_CHARS

        conn, error = self._connect(args, start_app=bool(args.get("start_app", True)))
        if error:
            return {"status": "error", "tool": "proxypin_call", "error": error}

        tools = conn["tools"]
        schema = next((t.get("inputSchema") or {} for t in tools if t.get("name") == tool_name), None)
        if schema is None:
            # one refresh before refusing: the app may have gained tools
            refreshed, tools_error = self._tools_list(conn["port"], conn["token"], conn["session_id"])
            if refreshed is not None:
                conn["tools"] = refreshed
                schema = next((t.get("inputSchema") or {} for t in refreshed
                               if t.get("name") == tool_name), None)
            if schema is None:
                names = sorted(t.get("name", "") for t in conn["tools"])
                stale = (f" The refresh of the tool list failed ({tools_error}), so this list may be out of date."
                         if refreshed is None else "")
                return {
                    "status": "error",
                    "tool": "proxypin_call",
                    "error": f"'{tool_name}' is not a ProxyPin tool ({len(names)} available). "
                             f"Use proxypin_tools; some names: {', '.join(names[:12])}…{stale}",
                }

        invalid = _validate_arguments(schema, arguments)
        if invalid:
            return {"status": "error", "tool": "proxypin_call", "error": invalid}

        result, rpc_error = self._rpc(conn, "tools/call",
                                      {"name": tool_name, "arguments": arguments}, 4)
        if rpc_error:
            return {"status": "error", "tool": "proxypin_call", "error": rpc_error}
        if result is None:
            return {"status": "error", "tool": "proxypin_call", "error": "empty tools/call result"}

        content = result.get("content") if isinstance(result, dict) else None
        content = content if isinstance(content, list) else []
        blocks = []
        for block in content:
            if not isinstance(block, dict):
                text = str(block)
                blocks.append({"type": "text", "truncated": False, "text": text, "data": None})
                continue
            text = str(block.get("text", ""))
            truncated = False
            if len(text) > max_chars:
                text = text[:max_chars]
                truncated = True
            try:
                data = json.loads(text)
            except ValueError:
                data = None
            blocks.append({"type": block.get("type", "text"), "truncated": truncated,
                           "text": None if data is not None else text, "data": data})
        return {
            "status": "ok",
            "tool": "proxypin_call",
            "output": {"called": tool_name,
                       "is_error": bool(result.get("isError")) if isinstance(result, dict) else False,
                       "content": blocks},
        }


def _validate_arguments(schema: dict, arguments: Any) -> Optional[str]:
    """Upstream-schema argument check: required keys present, and the basic
    JSON-schema types honest. Returns an error message or None."""
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return "'arguments' must be an object"
    properties = schema.get("properties", {})
    for required in schema.get("required", []):
        if required not in arguments:
            return f"missing required argument '{required}'"
    for key, value in arguments.items():
        prop = properties.get(key)
        if not isinstance(prop, dict):
            continue
        expected = prop.get("type")
        # JSON Schema allows a list of types (["string", "null"]); a list is not
        # a dict key, so look each one up and accept a value any of them fits.
        types = expected if isinstance(expected, list) else [expected]
        checks = [_TYPE_CHECKS[t] for t in types if isinstance(t, str) and t in _TYPE_CHECKS]
        if checks and not any(check(value) for check in checks):
            label = expected if isinstance(expected, str) else " or ".join(map(str, types))
            return f"'{key}' must be {label}"
    return None
