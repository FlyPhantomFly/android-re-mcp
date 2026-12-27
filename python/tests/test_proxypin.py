"""proxypin bridge: jar-free tests for the ProxyPin MCP client.

The HTTP layer is faked at ``proxypin_mod._request`` (a canned MCP server),
the adb layer at ``device_mod._adb``; no app, device or network involved.
Covers connect (token sources, app start, pin check), status (down state),
tools (cap), call (forwarding, upstream-schema validation, truncation) and
the guard's automatic port check.
"""

from __future__ import annotations

import json
import urllib.error

import pytest

from android_re_mcp.guard import GuardError, validate
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import proxypin as proxypin_mod
from android_re_mcp.handlers.proxypin import ProxyPinHandler

GOOD_TOKEN = "tok-good"
SERVER_INFO = {"name": "proxypin", "version": "1.0.0"}


def _rpc(result, ident=1, error=None):
    body = {"jsonrpc": "2.0", "id": ident}
    body["result" if error is None else "error"] = error if error is not None else result
    return body


def _mcp_server(tools, auth_token=GOOD_TOKEN, up=None):
    """A canned ProxyPin MCP server: dispatches on the JSON-RPC method.
    ``up`` is a callable; when it returns False the endpoint is down
    (connection refused), which is what the device shows with the app dead."""

    def request(port, token, payload, timeout=10.0, session_id=None):
        method = payload.get("method", "")
        calls.append((port, token, method))
        if up is not None and not up():
            raise urllib.error.URLError("Connection refused")
        if token != auth_token:
            return 401, "text/plain", None, b"unauthorized"
        req_id = payload.get("id", 1)
        if method == "initialize":
            return 200, "application/json", "sess-1", json.dumps(
                _rpc({"serverInfo": SERVER_INFO, "protocolVersion": "2024-11-05"}, ident=req_id)).encode()
        if method == "notifications/initialized":
            return 202, "text/plain", None, b""
        if method == "tools/list":
            return 200, "application/json", None, json.dumps(
                _rpc({"tools": tools}, ident=req_id)).encode()
        if method == "tools/call":
            name = payload["params"]["name"]
            if name == "big_output":
                return 200, "application/json", None, json.dumps(
                    _rpc({"content": [{"type": "text", "text": "x" * 30000}]}, ident=req_id)).encode()
            return 200, "application/json", None, json.dumps(
                _rpc({"content": [{"type": "text", "text": json.dumps({"echo": payload["params"]})}]}, ident=req_id)).encode()
        return 400, "text/plain", None, b"bad request"

    calls: list = []
    request.calls = calls  # type: ignore[attr-defined]
    return request


TOOLS = [
    {"name": "get_proxy_status", "description": "Get ProxyPin capture status: recording, port.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "toggle_recording", "description": "Start or stop traffic recording.",
     "inputSchema": {"type": "object", "properties": {"enabled": {"type": "boolean"}},
                     "required": ["enabled"]}},
    {"name": "big_output", "description": "Returns a huge text block.",
     "inputSchema": {"type": "object", "properties": {}}},
]


@pytest.fixture
def env(monkeypatch, tmp_path, isolated_env):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    app = {"running": True}
    adb_calls: list[list[str]] = []

    def fake_adb(*args, serial=None, timeout=30):
        adb_calls.append(list(args))
        joined = " ".join(args)
        if joined.startswith("forward "):
            return type("P", (), {"returncode": 0, "stdout": "9099", "stderr": ""})()
        if "pidof" in joined:
            out = "16483\n" if app["running"] else ""
            return type("P", (), {"returncode": 0 if app["running"] else 1, "stdout": out, "stderr": ""})()
        if "pm path" in joined:
            return type("P", (), {
                "returncode": 0,
                "stdout": "package:/data/app/com.network.proxy/base.apk\n",
                "stderr": ""})()
        if "sha256sum" in joined:
            return type("P", (), {
                "returncode": 0,
                "stdout": f"{proxypin_mod._PINNED_APK_SHA256}  /data/app/com.network.proxy/base.apk\n",
                "stderr": ""})()
        if "cat /proc/net/tcp" in joined:
            return type("P", (), {
                "returncode": 0,
                "stdout": ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
                           "retrnsmt   uid  timeout inode\n"
                           "   0: 0100007F:23A7 00000000:0000 0A 00000000:00000000 "
                           "00:00000000 00000000 10123 0 12345 1\n"),
                "stderr": ""})()
        if "dumpsys" in joined:
            return type("P", (), {"returncode": 0, "stdout":
                                  "  userId=10123\n  versionCode=42 minSdk=24 targetSdk=36\n"
                                  "  versionName=1.4.1\n",
                                  "stderr": ""})()
        if "monkey" in joined:
            app["running"] = True
            return type("P", (), {"returncode": 0, "stdout": "Events injected: 1", "stderr": ""})()
        if "su -c" in joined and "ui_config.json" in joined:
            return type("P", (), {"returncode": 0,
                                  "stdout": json.dumps({"mcpToken": GOOD_TOKEN}),
                                  "stderr": ""})()
        raise AssertionError(f"unexpected adb call: {joined}")

    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    return {"app": app, "adb_calls": adb_calls}


def _mount(monkeypatch, server):
    monkeypatch.setattr(proxypin_mod, "_request", server)


def test_connect_reports_server_tools_and_pin(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["server"] == SERVER_INFO
    assert o["tool_count"] == 3
    assert o["token_source"] == "device (root)"
    assert o["app"]["pin_match"] is True
    assert o["pin_note"] == "app build matches the pin"
    assert (9127, GOOD_TOKEN, "initialize") in [(p, t, m) for p, t, m in server.calls]


def test_request_opener_disables_ambient_proxies_and_redirects():
    """The bearer token must not travel through http_proxy or a redirect."""
    import urllib.request

    op = proxypin_mod._opener
    # An empty ProxyHandler is filtered out of the opener (it adds no
    # http_open method), so no handler can read http_proxy/https_proxy.
    proxies = [h for h in op.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert not proxies, "the private opener must not carry a proxy handler"
    assert any(isinstance(h, proxypin_mod._NoRedirect) for h in op.handlers)


def test_rebuilt_same_version_apk_is_a_pin_mismatch(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    monkeypatch.setattr(ProxyPinHandler, "_apk_sha256", lambda self, serial: "0" * 64)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    app = out["output"]["app"]
    assert app["version"] == "1.4.1" and app["version_code"] == 42
    assert app["apk_sha_match"] is False
    assert app["pin_match"] is False
    assert "PIN MISMATCH" in out["output"]["pin_note"]


def test_unverifiable_listener_uid_is_said_out_loud(env, monkeypatch):
    """On a non-root device the port-owner check silently skipped; the result
    now says the ownership was not verified."""
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    monkeypatch.setattr(ProxyPinHandler, "_listener_uid", lambda self, port, serial: None)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["listener_uid"] is None
    assert "not verified" in o["listener_check"].lower(), o


def test_verified_listener_uid_says_verified(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    monkeypatch.setattr(ProxyPinHandler, "_listener_uid", lambda self, port, serial: 10123)
    monkeypatch.setattr(ProxyPinHandler, "_app_uid", lambda self, serial: 10123)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    assert "verified" in out["output"]["listener_check"].lower()


def test_token_is_not_sent_when_another_uid_owns_the_port(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    monkeypatch.setattr(ProxyPinHandler, "_listener_uid", lambda self, port, serial: 77777)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "error"
    assert "refusing to send the bearer token" in out["error"]
    assert not any(method == "initialize" for _p, _t, method in server.calls), \
        "no request may carry the token to the wrong listener"


def test_status_tolerates_empty_content(env, monkeypatch):
    def server(port, token, payload, timeout=10.0, session_id=None):
        method = payload.get("method", "")
        req_id = payload.get("id", 1)
        if method == "initialize":
            return 200, "application/json", "sess-1", json.dumps(
                _rpc({"serverInfo": SERVER_INFO}, ident=req_id)).encode()
        if method == "tools/list":
            return 200, "application/json", None, json.dumps(_rpc({"tools": TOOLS}, ident=req_id)).encode()
        if method == "tools/call":
            return 200, "application/json", None, json.dumps(_rpc({"content": []}, ident=req_id)).encode()
        return 202, "text/plain", None, b""

    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_status({})
    assert out["status"] == "ok", out
    assert out["output"]["proxy"] == ""


def test_connect_starts_the_app_when_down(env, monkeypatch):
    env["app"]["running"] = False
    server = _mcp_server(TOOLS, up=lambda: env["app"]["running"])
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    assert any("monkey" in " ".join(c) for c in env["adb_calls"]), "the app was launched"
    # at least two initialize attempts: the unreachable probe, then the retry
    assert sum(1 for _p, _t, m in server.calls if m == "initialize") >= 2


def test_connect_401_with_stale_config_token_falls_back_to_device(env, monkeypatch, tmp_path):
    config = tmp_path / "config.toml"
    config.write_text('[proxypin]\nport = 9127\ntoken = "stale-token"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(config))
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["token_source"] == "device (root)"
    assert (9127, "stale-token", "initialize") in [(p, t, m) for p, t, m in server.calls]
    assert (9127, GOOD_TOKEN, "initialize") in [(p, t, m) for p, t, m in server.calls]


def test_token_priority_config_first(env, monkeypatch, tmp_path):
    config = tmp_path / "config.toml"
    config.write_text(f'[proxypin]\nport = 9127\ntoken = "{GOOD_TOKEN}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(config))
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    assert out["output"]["token_source"] == "config [proxypin]"


def test_status_reports_down_state_without_starting(env, monkeypatch):
    env["app"]["running"] = False
    server = _mcp_server(TOOLS, up=lambda: env["app"]["running"])
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_status({})
    assert out["status"] == "ok"
    o = out["output"]
    assert o["mcp_up"] is False
    assert "unreachable" in o["reason"]
    assert "proxypin_connect" in o["hint"]
    assert not any("monkey" in " ".join(c) for c in env["adb_calls"]), \
        "status never launches the app"


def test_status_when_up_reports_get_proxy_status(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_status({})
    assert out["status"] == "ok"
    o = out["output"]
    assert o["mcp_up"] is True
    assert json.loads(o["proxy"])["echo"]["name"] == "get_proxy_status"


def test_tools_lists_and_caps(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_tools({})
    assert out["status"] == "ok"
    o = out["output"]
    assert [t["name"] for t in o["tools"]] == ["get_proxy_status", "toggle_recording", "big_output"]
    assert o["total"] == 3 and o["truncated"] is False


def test_call_forwards_and_parses(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_call({"tool": "toggle_recording", "arguments": {"enabled": True}})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["called"] == "toggle_recording" and o["is_error"] is False
    assert o["content"][0]["data"] == {"echo": {"name": "toggle_recording", "arguments": {"enabled": True}}}


def test_call_refuses_unknown_tool(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_call({"tool": "nope"})
    assert out["status"] == "error"
    assert "not a ProxyPin tool" in out["error"] and "3 available" in out["error"]


def test_call_refuses_missing_required_argument(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_call({"tool": "toggle_recording", "arguments": {}})
    assert out["status"] == "error"
    assert "missing required argument 'enabled'" in out["error"]


def test_call_refuses_wrong_type(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_call({"tool": "toggle_recording", "arguments": {"enabled": "yes"}})
    assert out["status"] == "error"
    assert "'enabled' must be boolean" in out["error"]


def test_call_truncates_to_max_chars(env, monkeypatch):
    server = _mcp_server(TOOLS)
    _mount(monkeypatch, server)
    out = ProxyPinHandler().proxypin_call({"tool": "big_output", "max_chars": 100})
    assert out["status"] == "ok"
    block = out["output"]["content"][0]
    assert block["truncated"] is True
    assert len(block["text"]) == 100 and block["data"] is None


def test_pin_mismatch_is_a_warning_not_a_refusal(env, monkeypatch):
    def fake_adb(*args, serial=None, timeout=30):
        joined = " ".join(args)
        if joined.startswith("forward "):
            return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        if "pidof" in joined:
            return type("P", (), {"returncode": 0, "stdout": "1\n", "stderr": ""})()
        if "pm path" in joined:
            return type("P", (), {"returncode": 0,
                                  "stdout": "package:/data/app/com.network.proxy/base.apk\n",
                                  "stderr": ""})()
        if "sha256sum" in joined:
            return type("P", (), {"returncode": 0,
                                  "stdout": f"{proxypin_mod._PINNED_APK_SHA256}  /base.apk\n",
                                  "stderr": ""})()
        if "dumpsys" in joined:
            return type("P", (), {"returncode": 0, "stdout":
                                  "  versionCode=43\n  versionName=1.5.0\n", "stderr": ""})()
        if "su -c" in joined:
            return type("P", (), {"returncode": 0,
                                  "stdout": json.dumps({"mcpToken": GOOD_TOKEN}), "stderr": ""})()
        raise AssertionError(joined)

    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    _mount(monkeypatch, _mcp_server(TOOLS))
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok"
    assert out["output"]["app"]["pin_match"] is False
    assert "PIN MISMATCH" in out["output"]["pin_note"]


def test_guard_automatic_port_check_for_proxypin_call():
    with pytest.raises(GuardError):
        validate("proxypin_call", {"tool": "list_flows", "port": 80})
    args = validate("proxypin_call", {"tool": "list_flows", "port": 9127})
    assert args["port"] == 9127


# ── pass-2 F-37 ─────────────────────────────────────────────────────────────

def test_listener_check_is_not_verified_when_the_app_uid_cannot_be_read(env, monkeypatch):
    """A known port owner proves nothing without ProxyPin's own uid to compare it with."""
    _mount(monkeypatch, _mcp_server(TOOLS))
    monkeypatch.setattr(ProxyPinHandler, "_listener_uid", lambda self, port, serial: 10123)
    monkeypatch.setattr(ProxyPinHandler, "_app_uid", lambda self, serial: None)
    out = ProxyPinHandler().proxypin_connect({})
    assert out["status"] == "ok", out
    check = out["output"]["listener_check"]
    assert check.startswith("not verified: uid 10123 owns the port"), check
    assert "ProxyPin's own uid could not be read" in check


def test_listener_check_names_both_sides_when_the_uids_match(env, monkeypatch):
    _mount(monkeypatch, _mcp_server(TOOLS))
    monkeypatch.setattr(ProxyPinHandler, "_listener_uid", lambda self, port, serial: 10123)
    monkeypatch.setattr(ProxyPinHandler, "_app_uid", lambda self, serial: 10123)
    check = ProxyPinHandler().proxypin_connect({})["output"]["listener_check"]
    assert check == "verified: uid 10123 owns the port and is ProxyPin's uid"


def test_listener_check_is_never_verified_without_a_comparison(env, monkeypatch):
    """Every (listener, app) combination that reaches the token: only an actual match may say verified."""
    for listener, app, verified in ((None, 10123, False), (None, None, False), (10123, None, False),
                                    (10123, 10123, True)):
        _mount(monkeypatch, _mcp_server(TOOLS))
        monkeypatch.setattr(ProxyPinHandler, "_listener_uid", lambda self, port, serial, v=listener: v)
        monkeypatch.setattr(ProxyPinHandler, "_app_uid", lambda self, serial, v=app: v)
        check = ProxyPinHandler().proxypin_connect({})["output"]["listener_check"]
        assert check.startswith("verified:") is verified, (listener, app, check)


def test_a_failed_tool_list_refresh_is_reported_with_the_unknown_tool(env, monkeypatch):
    inner = _mcp_server(TOOLS)
    seen = {"tools_list": 0}

    def flaky(port, token, payload, timeout=10.0, session_id=None):
        if payload.get("method") == "tools/list":
            seen["tools_list"] += 1
            if seen["tools_list"] > 1:  # the connect-time list worked; the refresh does not
                raise urllib.error.URLError("Connection reset")
        return inner(port, token, payload, timeout, session_id)

    _mount(monkeypatch, flaky)
    out = ProxyPinHandler().proxypin_call({"tool": "newly_added_tool"})
    assert out["status"] == "error" and seen["tools_list"] == 2, (out, seen)
    assert "'newly_added_tool' is not a ProxyPin tool (3 available)" in out["error"]
    assert "refresh of the tool list failed" in out["error"] and "Connection reset" in out["error"]
    assert "may be out of date" in out["error"]


def test_a_successful_refresh_does_not_claim_the_list_is_stale(env, monkeypatch):
    _mount(monkeypatch, _mcp_server(TOOLS))
    out = ProxyPinHandler().proxypin_call({"tool": "nope"})
    assert "out of date" not in out["error"]


def test_null_arguments_reach_upstream_as_an_empty_object(env, monkeypatch):
    _mount(monkeypatch, _mcp_server(TOOLS))
    out = ProxyPinHandler().proxypin_call({"tool": "get_proxy_status", "arguments": None})
    assert out["status"] == "ok", out
    assert out["output"]["content"][0]["data"] == {"echo": {"name": "get_proxy_status", "arguments": {}}}


def test_app_uid_reads_android_16_dumpsys_uid_line(monkeypatch):
    """F-57: Android 16's dumpsys prints `uid=10424 gids=...` (no `userId=`); the
    regex only accepted `userId=`, so on Android 16 the app uid was never read
    and the listener check stayed 'not verified' even when the port belonged to
    ProxyPin. Live evidence: device f982678d (API 36) prints
    'uid=10424 gids=[] type=0 prot=signature'."""
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)

    def fake_adb(*args, serial=None, timeout=30):
        joined = " ".join(args)
        if "dumpsys" in joined:
            return type("P", (), {"returncode": 0, "stdout":
                                  "Package [com.network.proxy] (abc)\n"
                                  "    uid=10424 gids=[] type=0 prot=signature\n",
                                  "stderr": ""})()
        raise AssertionError(f"unexpected adb call: {joined}")

    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    assert proxypin_mod.ProxyPinHandler()._app_uid(None) == 10424


def test_null_arguments_pass_the_server_schema_and_reach_the_handler(monkeypatch):
    """F-58: the server's input-schema validation runs BEFORE the handler, so
    arguments:null was refused with 'None is not of type object' and never
    reached the F-37 normalization. Live evidence: call_tool.py through the real
    server answered 'Input validation error: None is not of type object'
    (mcp 1.30 validated input against inputSchema; since 2.x server.py does)."""
    from android_re_mcp.server import create_server
    from mcp_calls import list_tools

    schema = next(t for t in list_tools(create_server()) if t.name == "proxypin_call").input_schema
    import jsonschema
    # null must pass schema validation (the handler normalizes it to {})
    jsonschema.validate(instance={"tool": "get_proxy_status", "arguments": None},
                        schema=schema)


def _dumpsys_reply(monkeypatch, text):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)

    def fake_adb(*args, serial=None, timeout=30):
        assert "dumpsys" in " ".join(args)
        return type("P", (), {"returncode": 0, "stdout": text, "stderr": ""})()

    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    return proxypin_mod.ProxyPinHandler()._app_uid(None)


def test_app_uid_prefers_the_package_record_over_a_declared_permission_line(monkeypatch):
    """F-70: Android 14 and newer print the package's id as `appId=`; a permission the package declares carries
    `uid=` too and comes first in the output, so the package record must win when both are there."""
    text = ("Permissions:\n"
            "  Permission [com.network.proxy.SOME] (1a2b3c):\n"
            "    sourcePackage=com.other.owner\n"
            "    uid=10777 gids=[] type=0 prot=signature\n"
            "Packages:\n"
            "  Package [com.network.proxy] (abc):\n"
            "    appId=10424\n")
    assert _dumpsys_reply(monkeypatch, text) == 10424


@pytest.mark.parametrize("line", ["    userId=10123\n", "    appId=10123\n"])
def test_app_uid_reads_both_spellings_of_the_package_id(monkeypatch, line):
    assert _dumpsys_reply(monkeypatch, "Packages:\n  Package [com.network.proxy] (abc):\n" + line) == 10123


def test_app_uid_with_no_id_line_is_unknown(monkeypatch):
    assert _dumpsys_reply(monkeypatch, "Packages:\n  Package [com.network.proxy] (abc):\n    versionCode=1\n") is None
