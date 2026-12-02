"""Regression tests for the Frida config protocol (extension E-PY-6).

No device needed: a fake session/script records what the handler posts,
so the Python side of the protocol is testable hermetically.
"""

import queue
import sys
import types

import pytest

from android_re_mcp.handlers import dynamic as dynamic_mod


class _FakeScript:
    """Records the loaded source and any post() calls."""

    def __init__(self, src):
        self.src = src
        self.posted: list[dict] = []
        self.handlers: list[tuple[str, object]] = []
        self.loaded = False
        self.unloaded = False

    def on(self, event, handler):
        self.handlers.append((event, handler))

    def set_log_handler(self, handler):
        # the real frida Script always has this (R7-1 wires it at every
        # create_script site); record it like the other handlers
        self.log_handler = handler

    def load(self):
        self.loaded = True

    def post(self, message):
        self.posted.append(message)

    def unload(self):
        self.unloaded = True


class _FakeSession:
    def __init__(self):
        self.created: list[_FakeScript] = []

    def create_script(self, src):
        script = _FakeScript(src)
        self.created.append(script)
        return script


@pytest.fixture()
def handler():
    h = dynamic_mod.DynamicHandler()
    h._frida_session = _FakeSession()
    return h


def test_run_script_posts_config_instead_of_patch(handler):
    """frida_run_script no longer str.replaces the source; it posts config."""
    calls: list[dict] = []
    original_spawn = dynamic_mod.DynamicHandler.frida_spawn

    def fake_spawn(self, args):
        calls.append(args)
        return {"status": "ok", "tool": "frida", "output": {"script_loaded": True}}

    dynamic_mod.DynamicHandler.frida_spawn = fake_spawn
    try:
        result = handler.frida_run_script(
            {
                "package": "com.example.app",
                "script_name": "memory_scan",
                "config": {"SEARCH_STRING": 'needle "with quotes"', "MAX_RESULTS": 5},
            }
        )
    finally:
        dynamic_mod.DynamicHandler.frida_spawn = original_spawn

    assert result["status"] == "ok"
    sent = calls[0]
    # The shipped source is untouched — the var-line contract stays intact.
    assert 'var SEARCH_STRING = "";' in sent["script"]
    assert 'needle "with quotes"' not in sent["script"]
    # The config travels as a first-class argument instead.
    assert sent["config"] == {"SEARCH_STRING": 'needle "with quotes"', "MAX_RESULTS": 5}


def test_load_script_posts_config_after_load(handler):
    handler._load_script("var X = 0;", config={"SEARCH_STRING": "abc"})
    script = handler._frida_session.created[0]
    assert script.loaded
    assert script.posted == [{"type": "config", "SEARCH_STRING": "abc"}]


def test_load_script_without_config_posts_nothing(handler):
    handler._load_script("var X = 0;")
    script = handler._frida_session.created[0]
    assert script.posted == []


def _completing_script(session):
    """A create_script that returns scripts firing scan_complete on load."""

    def create(src):
        script = _FakeScript(src)
        session.created.append(script)
        original_load = script.load

        def load_with_reply():
            original_load()
            for event, h in script.handlers:
                if event == "message":
                    h({"type": "send", "payload": {"type": "scan_complete",
                                                   "scanned_ranges": 1, "matches": 0}}, None)

        script.load = load_with_reply  # type: ignore[method-assign]
        return script

    return create


def test_find_bytes_uses_config_protocol(handler, monkeypatch):
    """frida_find_bytes loads unpatched and posts the search as config."""
    monkeypatch.setattr(
        handler._frida_session, "create_script",
        _completing_script(handler._frida_session)
    )

    result = handler.frida_find_bytes({"search_string": "token"})

    assert result["status"] == "ok"
    assert result["output"]["via"] == "config-protocol"
    script = handler._frida_session.created[0]
    # The shipped script is loaded UNPATCHED...
    assert 'var SEARCH_STRING = "";' in script.src
    # ...and the search arrives as a config message.
    assert script.posted == [{"type": "config", "SEARCH_STRING": "token",
                              "SEARCH_HEX": "", "MAX_RESULTS": 20}]


def test_find_bytes_falls_back_to_var_line_contract(handler, monkeypatch):
    """When script.post is unsupported, the var-line replace path still runs."""
    session = handler._frida_session

    def create(src):
        script = _FakeScript(src)
        session.created.append(script)
        original_load = script.load

        def boom(_msg):
            raise RuntimeError("no post in this runtime")

        def load_with_reply():
            original_load()
            for event, h in script.handlers:
                if event == "message":
                    h({"type": "send", "payload": {"type": "scan_complete",
                                                   "scanned_ranges": 1, "matches": 0}}, None)

        script.post = boom  # type: ignore[method-assign]
        script.load = load_with_reply  # type: ignore[method-assign]
        return script

    monkeypatch.setattr(session, "create_script", create)

    result = handler.frida_find_bytes({"search_string": "needle", "max_results": 7})
    assert result["status"] == "ok"
    assert result["output"]["pattern"] == "needle"
    # The fallback loaded a second, patched source.
    assert len(session.created) == 2
    patched = session.created[1]
    assert 'var SEARCH_STRING = "needle";' in patched.src
    assert 'var MAX_RESULTS = 7;' in patched.src


def test_find_bytes_requires_session():
    h = dynamic_mod.DynamicHandler()
    result = h.frida_find_bytes({"search_string": "x"})
    assert result["status"] == "error"
    assert "frida_attach" in result["error"]


# ── frida_memdump: per-range cap prevents device-side OOM (D-7) ──────────

def test_memdump_caps_range_size_and_reports_skips(handler, monkeypatch):
    """The dump script must embed the range cap and the summary reports skips."""
    session = handler._frida_session
    script_holder: list = []

    def create(src):
        script = _FakeScript(src)
        session.created.append(script)
        original_load = script.load

        def load_with_reply():
            original_load()
            for event, cb in script.handlers:
                if event == "message":
                    cb({"type": "send", "payload": {
                        "type": "done", "total_ranges": 760, "skipped_large": 6,
                    }}, None)

        script.load = load_with_reply  # type: ignore[method-assign]
        script_holder.append(script)
        return script

    monkeypatch.setattr(session, "create_script", create)
    handler._frida_session = session
    handler._attached_package = "com.example.app"

    result = handler.frida_memdump({})
    assert result["status"] == "ok"
    out = result["output"]
    assert out["skipped_large"] == 6
    assert out["total_ranges"] == 760
    assert out["max_range_mb"] == 32  # the new default cap
    src = script_holder[0].src
    assert "var MAX_RANGE = " in src and "skipped" in src
    assert "32 * 1024 * 1024" in src or str(32 * 1024 * 1024) in src

    custom = handler.frida_memdump({"max_range_mb": 8})
    assert custom["status"] == "ok"
    assert custom["output"]["max_range_mb"] == 8

    # schema bounds match the handler: 1..1024, non-integer falls back to 32
    for value, expected in ((0, 1), (-5, 1), (10**9, 1024), ("abc", 32)):
        clamped = handler.frida_memdump({"max_range_mb": value})
        assert clamped["status"] == "ok"
        assert clamped["output"]["max_range_mb"] == expected, value


def test_memdump_reports_write_failures_and_sanitizes_names(handler, monkeypatch, tmp_path):
    import builtins

    session = handler._frida_session
    real_open = builtins.open

    def create(src):
        script = _FakeScript(src)

        def load_with_range():
            script.loaded = True
            for event, cb in script.handlers:
                if event == "message":
                    cb({"type": "send", "payload": {
                        "type": "range", "base": "0x1000", "size": 4,
                        "module": "x" * 300 + "/../evil",
                    }}, b"data")
                    cb({"type": "send", "payload": {
                        "type": "done", "total_ranges": 1, "skipped_large": 0,
                        "skipped_cap": 0,
                    }}, None)

        script.load = load_with_range  # type: ignore[method-assign]
        session.created.append(script)
        return script

    def bad_open(path, *args, **kwargs):
        if str(path).endswith(".bin"):
            raise OSError("disk full")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(session, "create_script", create)
    monkeypatch.setattr(builtins, "open", bad_open)
    out = handler.frida_memdump({"output_dir": str(tmp_path / "dumps")})
    assert out["status"] == "error", out
    assert len(out["output"]["write_errors"]) == 1
    assert "disk full" in out["output"]["write_errors"][0]["error"]
    assert "var MAX_TOTAL" in session.created[0].src


def test_memdump_requires_session():
    h = dynamic_mod.DynamicHandler()
    result = h.frida_memdump({})
    assert result["status"] == "error"
    assert "frida_attach" in result["error"]


def test_max_range_mb_coercion_matrix(handler, monkeypatch):
    """Every coercible input lands in 1.._MAX_RANGE_MB; invalid falls back to 32.

    The reviewer's probe (scratch test_frida_review.py) plus the F4 residual:
    float('inf') raises OverflowError out of int(), not ValueError, so the
    except clause must name it — otherwise the raw error escapes the handler.
    """
    session = handler._frida_session

    def create(src):
        script = _FakeScript(src)
        session.created.append(script)
        original_load = script.load

        def load_with_reply():
            original_load()
            for event, callback in script.handlers:
                if event == "message":
                    callback({"type": "send", "payload": {
                        "type": "done", "total_ranges": 1, "skipped_large": 0}}, None)

        script.load = load_with_reply  # type: ignore[method-assign]
        return script

    monkeypatch.setattr(session, "create_script", create)
    handler._attached_package = "com.example.app"

    cases = {
        0: 1,
        -5: 1,
        "8": 8,
        "abc": 32,
        True: 1,
        10**9: dynamic_mod._MAX_RANGE_MB,
        float("inf"): 32,
        float("nan"): 32,  # int(nan) raises ValueError, not OverflowError
    }
    for value, expected in cases.items():
        result = handler.frida_memdump({"max_range_mb": value})
        assert result["status"] == "ok", (value, result)
        assert result["output"]["max_range_mb"] == expected, value
        marker = "var MAX_RANGE = "
        embedded = int(session.created[-1].src.split(marker)[1].split(";")[0])
        assert embedded == expected * 1024 * 1024, value


# ── frida_spawn_hluda: the schema's `config` reaches _load_script ─────────

def test_spawn_hluda_forwards_config(monkeypatch, handler):
    """`config` is a real schema property: spawn must read and forward it."""
    loaded: list[dict] = []
    resumed: list[int] = []

    class _Device:
        def spawn(self, packages):
            return 4242

        def attach(self, pid):
            return object()

        def resume(self, pid):
            resumed.append(pid)

        def enumerate_processes(self):
            return []

    class _DeviceManager:
        def add_remote_device(self, *args, **kwargs):
            return _Device()

    fake_frida = types.ModuleType("frida")
    fake_frida.get_device_manager = lambda: _DeviceManager()
    monkeypatch.setitem(sys.modules, "frida", fake_frida)

    def fake_load_script(self, src, config=None):
        loaded.append({"src": src, "config": config})
        return {"script_loaded": True}

    monkeypatch.setattr(dynamic_mod.DynamicHandler, "_load_script", fake_load_script)

    result = handler.frida_spawn_hluda(
        {"package": "com.example.app", "script": "var a = 1;",
         "config": {"SEARCH_STRING": "tok"}})
    assert result["status"] == "ok", result
    assert result["output"]["hluda_port"] == 27043
    assert resumed == [4242]
    assert loaded[0]["config"] == {"SEARCH_STRING": "tok"}

    result = handler.frida_spawn_hluda({"package": "com.example.app", "script": "var a = 1;"})
    assert result["status"] == "ok", result
    assert loaded[1]["config"] is None


def test_read_output_drains_queue():
    h = dynamic_mod.DynamicHandler()
    h._output_queue = queue.Queue()
    h._output_queue.put("one")
    h._output_queue.put("two")
    out = h.frida_read_output({})
    assert out["output"]["messages"] == ["one", "two"]
    assert h.frida_read_output({})["output"]["count"] == 0


# ── D-6: attach by package identifier maps through enumerate_applications ──

class _FakeFridaDevice:
    def __init__(self, fail_by_name=True):
        self.fail_by_name = fail_by_name
        self.attached: list[object] = []

    def attach(self, target):
        if self.fail_by_name and isinstance(target, str):
            raise RuntimeError(f"unable to find process with name '{target}'")
        self.attached.append(target)
        return object()

    def enumerate_applications(self):
        return [
            types.SimpleNamespace(identifier="com.android.chrome", name="Chrome", pid=11),
            types.SimpleNamespace(identifier="com.termux.api", name="Termux:API", pid=28081),
        ]

    def enumerate_processes(self):
        return [
            types.SimpleNamespace(pid=1, name="Termux:API"),
            types.SimpleNamespace(pid=2, name="com.android.chrome"),
        ]


def test_attach_maps_package_identifier_to_pid(monkeypatch):
    """D-6: identifier attach fails on labels — the handler maps id → pid."""
    handler = dynamic_mod.DynamicHandler()
    device = _FakeFridaDevice()
    fake = types.ModuleType("frida")
    fake.get_usb_device = lambda timeout=10: device
    monkeypatch.setitem(sys.modules, "frida", fake)

    result = handler.frida_attach({"package": "com.termux.api"})
    assert result["status"] == "ok"
    assert device.attached == [28081], "must retry with the mapped pid"


def test_attach_direct_when_name_lookup_works(monkeypatch):
    """When frida's own lookup succeeds there is no second enumeration."""
    handler = dynamic_mod.DynamicHandler()
    device = _FakeFridaDevice(fail_by_name=False)
    fake = types.ModuleType("frida")
    fake.get_usb_device = lambda timeout=10: device
    monkeypatch.setitem(sys.modules, "frida", fake)

    result = handler.frida_attach({"package": "com.termux.api"})
    assert result["status"] == "ok"
    assert device.attached == ["com.termux.api"]


def test_attach_reports_failure_when_nothing_matches(monkeypatch):
    handler = dynamic_mod.DynamicHandler()

    class Dead(_FakeFridaDevice):
        def enumerate_applications(self):
            return []

    device = Dead()
    fake = types.ModuleType("frida")
    fake.get_usb_device = lambda timeout=10: device
    monkeypatch.setitem(sys.modules, "frida", fake)

    result = handler.frida_attach({"package": "com.notrunning.app"})
    assert result["status"] == "error"
    assert "unable to find process" in result["error"]


# ── ANDROID_RE_MCP_FRIDA_ENDPOINT: stealth servers on non-default ports ──

def test_frida_endpoint_env(monkeypatch):
    monkeypatch.delenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", raising=False)
    assert dynamic_mod.frida_endpoint() is None
    monkeypatch.setenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", "127.0.0.1:31337")
    assert dynamic_mod.frida_endpoint() == "127.0.0.1:31337"
    monkeypatch.setenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", "   ")
    assert dynamic_mod.frida_endpoint() is None


def test_get_frida_device_is_stealth_first_with_usb_fallback(monkeypatch):
    """Explicit endpoint wins; without one, probe 31337 before USB."""
    monkeypatch.setenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", "127.0.0.1:31337")

    class Remote:
        def __init__(self, endpoint):
            self.endpoint = endpoint
            self.fail = False

        def enumerate_processes(self):
            if self.fail:
                raise RuntimeError("nothing listening")
            return []

    fake = types.ModuleType("frida")
    remotes: list[Remote] = []

    def add_remote(endpoint):
        remote = Remote(endpoint)
        remotes.append(remote)
        return remote

    manager = types.SimpleNamespace(add_remote_device=add_remote)
    manager.fail = False

    def add_remote2(endpoint):
        remote = add_remote(endpoint)
        remote.fail = manager.fail
        return remote

    manager.add_remote_device = add_remote2
    fake.get_device_manager = lambda: manager
    calls = []
    fake.get_usb_device = lambda timeout=10: calls.append(timeout) or "usb"
    monkeypatch.setitem(sys.modules, "frida", fake)

    assert dynamic_mod._get_frida_device().endpoint == "127.0.0.1:31337"
    assert calls == [], "must not probe USB when an endpoint is configured"

    monkeypatch.delenv("ANDROID_RE_MCP_FRIDA_ENDPOINT")
    assert dynamic_mod._get_frida_device().endpoint == "127.0.0.1:31337"
    assert calls == [], "the stealth endpoint answers, so USB is not used"

    manager.fail = True  # stealth endpoint down
    assert dynamic_mod._get_frida_device() == "usb"
    assert calls, "USB fallback must run when the stealth endpoint is down"
