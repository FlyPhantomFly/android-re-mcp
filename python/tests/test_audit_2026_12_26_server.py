"""Regression tests for 2026-12-26 server/schema/script/packaging findings (part 5)."""

from __future__ import annotations

import asyncio
import gc
import importlib.util
import tarfile
import weakref
from pathlib import Path

import pytest
from mcp import types as mcp_types

from android_re_mcp import guard
from android_re_mcp import server as server_mod
from android_re_mcp.handlers import device as device_mod

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKER = REPO_ROOT / "scripts" / "check_schema_structure.py"


def _checker():
    spec = importlib.util.spec_from_file_location("check_schema_structure", CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── V2: SSE allowed_origins matches allowed_hosts for [::1] and LAN binds ─────

@pytest.mark.parametrize("host,loopback,origin", [
    ("127.0.0.1", True, "http://localhost:8765"),
    ("::1", True, "http://[::1]:8765"),
    ("192.168.1.5", False, "http://192.168.1.5:8765"),
    ("2001:db8::1", False, "http://[2001:db8::1]:8765"),
])
def test_sse_bound_host_origin_accepted_and_evil_origin_rejected(host, loopback, origin):
    from mcp.server.transport_security import TransportSecurityMiddleware
    from starlette.requests import Request

    settings = server_mod._sse_transport_settings(host, loopback)
    mw = TransportSecurityMiddleware(settings)

    def req(origin_header: bytes | None):
        headers = [(b"host", f"{origin.split('//')[1].split(':')[0] if '://' in origin else ''}".encode() or b"localhost")]
        # Build exact Host matching the test's origin authority
        authority = origin.split("://", 1)[1]
        headers = [(b"host", authority.encode()), (b"content-type", b"application/json")]
        if origin_header is not None:
            headers.append((b"origin", origin_header))
        scope = {"type": "http", "http_version": "1.1", "method": "POST", "scheme": "http",
                 "path": "/messages/", "raw_path": b"/messages/", "query_string": b"",
                 "headers": headers, "server": ("127.0.0.1", 8765), "client": ("127.0.0.1", 1234)}
        return Request(scope)

    async def check():
        ok_res = await mw.validate_request(req(origin.encode()), is_post=True)
        evil_res = await mw.validate_request(req(b"http://evil.example"), is_post=True)
        no_origin = await mw.validate_request(req(None), is_post=True)
        return ok_res, evil_res, no_origin

    ok_res, evil_res, no_origin = asyncio.run(check())
    assert ok_res is None, f"valid same-host Origin {origin} was rejected: {ok_res}"
    assert no_origin is None, "clients omitting Origin must pass"
    assert evil_res is not None and evil_res.status_code == 403, evil_res


def test_sse_allowed_origins_derived_from_hosts():
    s = server_mod._sse_transport_settings("192.168.1.5", loopback=False)
    assert "http://192.168.1.5:*" in s.allowed_origins
    assert "http://[::1]:*" in s.allowed_origins


# ── V4: resources/read MIME matches resources/list ───────────────────────────

def test_read_resource_mime_matches_list_resources():
    srv = server_mod.create_server()

    async def run():
        listed = await srv.get_request_handler("resources/list").handler(None, None)
        first = listed.resources[0]
        read = await srv.get_request_handler("resources/read").handler(
            None, mcp_types.ReadResourceRequestParams(uri=str(first.uri)))
        return first.mime_type, read.contents[0].mime_type

    listed_mime, read_mime = asyncio.run(run())
    assert listed_mime == "text/markdown" and read_mime == listed_mime, (listed_mime, read_mime)


# ── V5/V6: schema enums, closed step items, flags enum ────────────────────────

def test_ui_batch_schema_enums_and_closed_step_objects():
    schema = next(s for s in server_mod.TOOL_SCHEMAS if s["name"] == "ui_batch")
    items = schema["inputSchema"]["properties"]["steps"]["items"]
    assert items.get("additionalProperties") is False
    assert set(items["properties"]["tool"]["enum"]) == set(guard.UI_BATCH_TOOLS)
    assert "ui_find" in schema["description"]


def test_adb_send_intent_flags_enum_matches_handler_table():
    from mcp_calls import call_tool

    schema = next(s for s in server_mod.TOOL_SCHEMAS if s["name"] == "adb_send_intent")
    enum = schema["inputSchema"]["properties"]["flags"]["items"]["enum"]
    assert len(enum) == len(set(enum)) == 31
    assert set(enum) == set(device_mod._INTENT_FLAG_VALUES)

    # Unknown flag refused by schema enum before any adb call
    out = call_tool(server_mod.create_server(), "adb_send_intent",
                    {"type": "activity", "action": "android.intent.action.VIEW", "flags": ["FLAG_NOT_A_THING"]})
    assert out.is_error is True
    assert "FLAG_NOT_A_THING" in out.content[0].text or "Input validation error" in out.content[0].text


def test_install_tool_open_world_hint_true():
    s = next(x for x in server_mod.TOOL_SCHEMAS if x["name"] == "install_tool")
    assert s["annotations"]["openWorldHint"] is True


# ── V8: sdist has no broken tests/ layout and builds a wheel ─────────────────

def test_sdist_builds_clean_and_wheel_builds_from_it(tmp_path):
    import os
    import subprocess
    import sys as _sys

    # Install hatchling (with deps) into a temp target so no repo files change.
    hatch_target = tmp_path / "hatchling-target"
    inst = subprocess.run(
        [_sys.executable, "-m", "pip", "install", "--quiet", "--target", str(hatch_target), "hatchling>=1.27"],
        capture_output=True, text=True, timeout=180)
    assert inst.returncode == 0, inst.stderr[-1000:]

    python_dir = REPO_ROOT / "python"
    out_dir = tmp_path / "dist"
    wheel_dir = tmp_path / "wheels"
    code = (
        "import sys\n"
        "from hatchling.build import build_sdist\n"
        "sd = build_sdist(sys.argv[1])\n"
        "print('SDIST=' + sd)\n"
    )
    env = dict(os.environ, PYTHONPATH=str(hatch_target), PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run([_sys.executable, "-c", code, str(out_dir)],
                          capture_output=True, text=True, timeout=120, env=env, cwd=str(python_dir))
    assert proc.returncode == 0, proc.stderr[-1500:]
    sdist_path = out_dir / next(ln[6:] for ln in proc.stdout.splitlines() if ln.startswith("SDIST="))
    assert sdist_path.is_file()

    unpack = tmp_path / "unpack"
    unpack.mkdir()
    with tarfile.open(sdist_path, "r:gz") as tf:
        tf.extractall(unpack, filter="data")
    root = next(p for p in unpack.iterdir() if p.is_dir())
    assert (root / "pyproject.toml").is_file()
    assert (root / "src" / "android_re_mcp" / "server.py").is_file()
    assert not (root / "tests").exists(), "sdist still ships a tests/ dir that cannot run from sdist layout"

    wheel_code = (
        "import sys\n"
        "from hatchling.build import build_wheel\n"
        "print('WHEEL=' + build_wheel(sys.argv[1]))\n"
    )
    wproc = subprocess.run([_sys.executable, "-c", wheel_code, str(wheel_dir)],
                           capture_output=True, text=True, timeout=120, env=env, cwd=str(root))
    assert wproc.returncode == 0, wproc.stderr[-1500:]
    whl = wheel_dir / next(ln[6:] for ln in wproc.stdout.splitlines() if ln.startswith("WHEEL="))
    assert whl.is_file()


# ── V9: repeated create_server() neither grows atexit handlers nor pins handlers ─

def test_create_server_does_not_pin_handlers_or_grow_atexit(monkeypatch):
    device_refs: list[weakref.ReferenceType] = []
    network_refs: list[weakref.ReferenceType] = []
    real_device = server_mod.DeviceHandler
    real_network = server_mod.NetworkHandler

    class TrackingDevice(real_device):
        def __init__(self):
            super().__init__()
            device_refs.append(weakref.ref(self))

    class TrackingNetwork(real_network):
        def __init__(self):
            super().__init__()
            network_refs.append(weakref.ref(self))

    monkeypatch.setattr(server_mod, "DeviceHandler", TrackingDevice)
    monkeypatch.setattr(server_mod, "NetworkHandler", TrackingNetwork)

    before_count = len(server_mod._LIVE_SERVER_CLEANUPS)
    servers = []
    for _ in range(3):
        servers.append(server_mod.create_server())
    assert len(device_refs) == 3 and len(network_refs) == 3
    assert len(server_mod._LIVE_SERVER_CLEANUPS) - before_count == 9
    assert all(r() is not None for r in device_refs)

    servers.clear()
    gc.collect()
    assert all(r() is None for r in device_refs), "an old DeviceHandler is still retained (atexit leak)"
    assert all(r() is None for r in network_refs), "an old NetworkHandler is still retained"
    server_mod._run_registered_cleanups()
    assert len(server_mod._LIVE_SERVER_CLEANUPS) <= before_count, "dead weak entries were not pruned"


# ── V3: check_schema_structure drift resolves _dispatch targets, async & closures ─

def test_drift_checker_checks_all_real_dispatch_targets():
    chk = _checker()
    report = chk.audit(REPO_ROOT)
    assert report["schemas"] == len(server_mod.TOOL_SCHEMAS)
    assert report["drift_checked"] == len(server_mod.TOOL_SCHEMAS), (
        f"only {report['drift_checked']} of {report['schemas']} schemas had their real dispatch target drift-checked")
    assert report["drift"] == [], report["drift"]


@pytest.mark.parametrize("dispatch_src", [
    # attribute target with a different method name
    '{"renamed_tool": obj._impl}',
    # async attribute target
    '{"renamed_tool": obj._impl_async}',
    # lambda reading an unadvertised key
    '{"renamed_tool": (lambda args: args.get("path") or args.get("extra"))}',
    # closure assigned by subscript
])
def test_drift_checker_follows_real_dispatch(tmp_path, dispatch_src):
    root = tmp_path / "checkout"
    pkg = root / "python" / "src" / "android_re_mcp"
    (pkg / "handlers").mkdir(parents=True)
    (root / "python" / "pyproject.toml").write_text("[project]\nname='synthetic'\n")
    schemas = """
TOOL_SCHEMAS = [
    {"name": "renamed_tool", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
     "annotations": {"readOnlyHint": True, "destructiveHint": False,
                     "idempotentHint": True, "openWorldHint": False}},
]
"""
    if dispatch_src.startswith("{"):
        body = f"_dispatch = {dispatch_src}"
    else:
        body = (
            "async def _closure(args):\n"
            "    return args.get('path') or args.get('extra')\n"
            "_dispatch = {}\n"
            "_dispatch['renamed_tool'] = _closure\n"
        )
    server_src = schemas + "\ndef create_server(obj=None):\n" + "\n".join("    " + ln for ln in body.splitlines()) + "\n    return _dispatch\n"
    (pkg / "server.py").write_text(server_src)
    handler_src = """
class H:
    def _impl(self, args):
        return args.get("path") or args.get("extra")

    async def _impl_async(self, args):
        return args.get("path") or args.get("extra")
"""
    (pkg / "handlers" / "demo.py").write_text(handler_src)
    report = _checker().audit(root)
    assert report["drift"] == [
        {"tool": "renamed_tool", "schema_not_read": [], "read_not_in_schema": ["extra"]}
    ], report["drift"]
