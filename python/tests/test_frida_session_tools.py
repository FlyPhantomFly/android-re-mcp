"""Round-7 Task 11: frida_spawn_hluda honesty and ssl_kill_switch reuse.

1.10.0's frida_spawn_hluda reported 'Using hluda/StrongR-Frida —
Frida detection bypassed' even when the hluda endpoint was dead and
the tool fell back to the stock USB device; it also left the spawned
process suspended when attach/load failed after spawn, and replaced a
live session without detaching it. ssl_kill_switch bypassed the
configured ANDROID_RE_MCP_FRIDA_ENDPOINT and the id→pid attach
fallback. All reproduced here with a fake frida module.
"""

from __future__ import annotations

import sys
import types

from android_re_mcp.handlers.dynamic import DynamicHandler
from android_re_mcp.handlers.network import NetworkHandler


class FakeScript:
    exports_sync = types.SimpleNamespace(run=lambda source: None)  # the Java bridge bundle's entry point

    def __init__(self, src):
        self.src = src
        self.loaded = False
        self.handler = None
        self.posted = []

    def set_log_handler(self, handler):  # noqa: ANN001
        self.handler = handler

    def on(self, kind, fn):  # noqa: ANN001
        pass

    def load(self):
        self.loaded = True

    def post(self, msg):  # noqa: ANN001
        self.posted.append(msg)

    def unload(self):
        self.loaded = False


class FakeSession:
    def __init__(self, device, pid):
        self.device = device
        self.pid = pid
        self.detached = False

    def create_script(self, src):  # noqa: ANN001
        return FakeScript(src)

    def detach(self):
        self.detached = True


class FakeDevice:
    def __init__(self, label, fail_attach=False, probe_fails=False):
        self.label = label
        self.fail_attach = fail_attach
        self.probe_fails = probe_fails
        self.spawned = []
        self.resumed = []
        self.killed = []

    def enumerate_processes(self):
        if self.probe_fails:
            raise RuntimeError("endpoint unreachable")
        return []

    def spawn(self, pkgs):  # noqa: ANN001
        pid = 4000 + len(self.spawned)
        self.spawned.extend(pkgs)
        return pid

    def kill(self, pid):  # noqa: ANN001
        self.killed.append(pid)

    def attach(self, pkg):  # noqa: ANN001
        if self.fail_attach:
            raise RuntimeError("attach by name failed")
        return FakeSession(self, None)

    def resume(self, pid):  # noqa: ANN001
        self.resumed.append(pid)


class _FakeApp:
    def __init__(self, identifier, pid):
        self.identifier = identifier
        self.pid = pid


def install_fake_frida(monkeypatch, *, remote_ok=True, remote_probe_fails=False,
                       usb_fail=False):
    """A fake frida module: remote endpoint + one USB device."""
    usb = FakeDevice("usb")
    remote = (FakeDevice("remote", probe_fails=remote_probe_fails)
              if remote_ok else None)

    class FakeDM:
        def add_remote_device(self, endpoint, **kw):  # noqa: ANN001 — the real call passes kwargs
            if remote is None:
                raise RuntimeError(f"cannot connect to {endpoint}")
            return remote

    if usb_fail:
        def _usb(timeout=10):  # noqa: ANN001
            raise RuntimeError("no usb")
    else:
        def _usb(timeout=10):  # noqa: ANN001
            return usb

    fake = types.ModuleType("frida")
    fake.get_device_manager = lambda: FakeDM()
    fake.get_usb_device = _usb
    monkeypatch.setitem(sys.modules, "frida", fake)
    return {"usb": usb, "remote": remote}


def test_spawn_hluda_reports_which_server_and_omits_note_on_fallback(monkeypatch):
    install_fake_frida(monkeypatch, remote_ok=False)  # hluda endpoint dead
    h = DynamicHandler()
    out = h.frida_spawn_hluda({"package": "com.example.app", "script": ""})
    assert out["status"] == "ok"
    output = out["output"]
    assert output.get("server") == "default-device-fallback", output
    assert "Using hluda" not in output.get("note", ""), (
        "the bypass claim must be omitted when the hluda endpoint was dead")
    assert "NOT bypassed" in output.get("note", ""), (
        "the fallback note must say the detection bypass is not active")
    assert output.get("note", "").startswith("fallback") or "fallback" in output.get("note", "")


def test_spawn_hluda_reports_hluda_when_endpoint_works(monkeypatch):
    install_fake_frida(monkeypatch, remote_ok=True)
    h = DynamicHandler()
    out = h.frida_spawn_hluda({"package": "com.example.app", "script": ""})
    assert out["status"] == "ok"
    output = out["output"]
    assert output.get("server") == "hluda-endpoint"
    assert output.get("server_build_verified") is False, (
        "the Frida API cannot prove the server build; do not claim it did")
    assert "expected, not verified" in output.get("note", "")


def test_spawn_hluda_falls_back_when_the_lazy_endpoint_is_dead(monkeypatch):
    """add_remote_device succeeds without connecting; the probe must catch it."""
    install_fake_frida(monkeypatch, remote_ok=True, remote_probe_fails=True)
    h = DynamicHandler()
    out = h.frida_spawn_hluda({"package": "com.example.app", "script": ""})
    assert out["status"] == "ok", out
    output = out["output"]
    assert output.get("server") == "default-device-fallback", output
    assert "NOT bypassed" in output.get("note", "")


def test_spawn_hluda_resumes_the_pid_when_load_fails(monkeypatch):
    devices = install_fake_frida(monkeypatch, remote_ok=True)
    remote = devices["remote"]  # kept: the resume assertions read its recorder
    h = DynamicHandler()

    def failing_load(src, config=None):  # noqa: ANN001
        raise RuntimeError("script load failed")

    h._load_script = failing_load
    out = h.frida_spawn_hluda({"package": "com.example.app", "script": "console.log(1)"})
    assert out["status"] == "error"
    assert remote.resumed, "the spawned process was left suspended after the failure"


def test_spawn_hluda_detaches_the_previous_session(monkeypatch):
    install_fake_frida(monkeypatch, remote_ok=True)
    h = DynamicHandler()
    first = h.frida_spawn_hluda({"package": "com.example.app", "script": ""})
    assert first["status"] == "ok"
    old_session = h._frida_session
    second = h.frida_spawn_hluda({"package": "com.example.app2", "script": ""})
    assert second["status"] == "ok"
    assert old_session.detached, "the previous session was replaced without detaching"
    assert h._frida_session is not old_session


# ── frida_spawn / frida_attach: no frozen pids, no leaked sessions ──────

def test_frida_spawn_kills_the_pid_when_the_script_fails(monkeypatch):
    devices = install_fake_frida(monkeypatch, remote_ok=True)
    remote = devices["remote"]
    h = DynamicHandler()

    def failing_load(src, config=None):  # noqa: ANN001
        raise RuntimeError("script load failed")

    h._load_script = failing_load
    out = h.frida_spawn({"package": "com.example.app", "script": "console.log(1)"})
    assert out["status"] == "error", out
    assert out["output"]["pid"] == 4000 and out["output"]["killed"] is True, out
    assert remote.killed == [4000], "the spawned process was left frozen"
    assert h._frida_session is None, "handler state survived the failure"


def test_frida_spawn_kills_the_pid_when_attach_fails(monkeypatch):
    devices = install_fake_frida(monkeypatch, remote_ok=True)
    remote = devices["remote"]
    remote.fail_attach = True
    h = DynamicHandler()
    out = h.frida_spawn({"package": "com.example.app"})
    assert out["status"] == "error", out
    assert out["output"]["killed"] is True, out
    assert remote.killed == [4000]


def test_frida_spawn_detaches_the_previous_session(monkeypatch):
    install_fake_frida(monkeypatch, remote_ok=True)
    h = DynamicHandler()
    assert h.frida_spawn({"package": "com.example.app"})["status"] == "ok"
    old_session = h._frida_session
    assert h.frida_spawn({"package": "com.example.app2"})["status"] == "ok"
    assert old_session.detached, "the previous session was replaced without detaching"
    assert h._frida_session is not old_session


def test_frida_attach_detaches_the_previous_session(monkeypatch):
    install_fake_frida(monkeypatch, remote_ok=True)
    h = DynamicHandler()
    assert h.frida_spawn({"package": "com.example.app"})["status"] == "ok"
    old_session = h._frida_session
    assert h.frida_attach({"package": "com.example.app2"})["status"] == "ok"
    assert old_session.detached, "the previous session was replaced without detaching"


# ── ssl_kill_switch: endpoint + id→pid fallback + session reference ──────

def test_ssl_kill_switch_uses_the_endpoint_and_keeps_the_session(monkeypatch):
    devices = install_fake_frida(monkeypatch, remote_ok=True)
    remote = devices["remote"]
    monkeypatch.setenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", "127.0.0.1:27043")

    h = NetworkHandler()
    out = h.ssl_kill_switch({"package": "com.example.app"})
    assert out["status"] == "ok", out
    # the remote (endpoint) device was used — it spawned nothing, but its
    # attach was called; a kept reference exists on the handler
    assert getattr(h, "_frida_session", None) is not None, "no session reference kept"
    assert getattr(h, "_frida_device", None) is remote, "the endpoint was ignored"


def test_ssl_kill_switch_falls_back_to_pid(monkeypatch):
    devices = install_fake_frida(monkeypatch, remote_ok=True)
    remote = devices["remote"]
    monkeypatch.setenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", "127.0.0.1:27043")  # the handler must reach `remote`

    calls = []

    def attach_first_by_name_then_by_pid(pkg):
        # attach-by-name fails for the identifier; attach-by-pid works
        if isinstance(pkg, str):
            calls.append(pkg)
            raise RuntimeError("attach by name failed")
        calls.append(f"pid:{pkg}")
        return FakeSession(remote, pkg)

    remote.attach = attach_first_by_name_then_by_pid
    remote.enumerate_applications = lambda: [_FakeApp("com.example.app", 4321)]
    remote.enumerate_processes = lambda: []

    h = NetworkHandler()
    out = h.ssl_kill_switch({"package": "com.example.app"})
    assert out["status"] == "ok", out
    assert getattr(h, "_frida_session", None) is not None, "no session after pid fallback"
    assert calls == ["com.example.app", "pid:4321"], calls


# ── R8-U3: ssl_kill_switch surfaces the script's console.log in messages ─

def test_ssl_kill_switch_console_lines_land_in_messages(monkeypatch):
    install_fake_frida(monkeypatch, remote_ok=True)
    monkeypatch.delenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", raising=False)

    class ConsoleScript:
        """A script whose load emits console.log through the log handler."""

        def __init__(self, src):  # noqa: ANN001
            self.handler = None

        exports_sync = types.SimpleNamespace(run=lambda source: None)

        def set_log_handler(self, handler):  # noqa: ANN001
            self.handler = handler

        def on(self, kind, fn):  # noqa: ANN001
            pass

        def load(self):
            self.handler("info", "[SSL-KS] TrustManager replaced")

        def post(self, msg):  # noqa: ANN001
            pass

    session = types.SimpleNamespace(
        create_script=lambda src: ConsoleScript(src),
        detach=lambda: None)
    device = types.SimpleNamespace(attach=lambda pkg: session)

    # the tool imports these FROM dynamic at call time — patch the source module
    import android_re_mcp.handlers.dynamic as dyn

    monkeypatch.setattr(dyn, "_get_frida_device", lambda timeout=10: device)
    monkeypatch.setattr(dyn, "attach_with_pid_fallback", lambda dev, pkg: session)

    h = NetworkHandler()
    out = NetworkHandler.ssl_kill_switch(h, {"package": "com.example.app"})
    assert out["status"] == "ok"
    assert any("[SSL-KS] TrustManager replaced" in m for m in out["output"]["messages"]), (
        "the script's console.log did not reach messages")


def test_ssl_kill_switch_note_is_native_only_when_java_bridge_is_absent(monkeypatch):
    install_fake_frida(monkeypatch, remote_ok=True)
    monkeypatch.delenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", raising=False)

    class ConsoleScript:
        def __init__(self, src):  # noqa: ANN001
            self.handler = None

        exports_sync = types.SimpleNamespace(run=lambda source: None)

        def set_log_handler(self, handler):  # noqa: ANN001
            self.handler = handler

        def on(self, kind, fn):  # noqa: ANN001
            pass

        def load(self):
            self.handler("info", "[SSL-KS] SSL_CTX_set_verify patched")
            self.handler(
                "info",
                "[SSL-KS] no Java runtime in this process: only native-layer pinning "
                "is bypassed",
            )

        def post(self, msg):  # noqa: ANN001
            pass

    session = types.SimpleNamespace(
        create_script=lambda src: ConsoleScript(src), detach=lambda: None)
    device = types.SimpleNamespace(attach=lambda pkg: session)

    import android_re_mcp.handlers.dynamic as dyn

    monkeypatch.setattr(dyn, "_get_frida_device", lambda timeout=10: device)
    monkeypatch.setattr(dyn, "attach_with_pid_fallback", lambda dev, pkg: session)

    out = NetworkHandler.ssl_kill_switch(NetworkHandler(), {"package": "com.example.app"})
    assert "Native-layer" in out["output"]["note"], out
    assert "no Java-layer pinning to hook" in out["output"]["note"]


# ── R8-U3: the script survives frida 17 (native first, Java guarded) ────

def test_ssl_script_native_hook_runs_before_the_java_block():
    """Live finding (R8-U3): on frida 17 the Java block ran FIRST, its
    ReferenceError killed the script, and the native SSL_CTX hook never
    installed. The native hook must come first and the Java leg must be
    guarded."""
    from android_re_mcp.handlers.network import _SSL_KILL_SWITCH_SCRIPT

    native_pos = _SSL_KILL_SWITCH_SCRIPT.index("SSL_CTX_set_verify")
    java_pos = _SSL_KILL_SWITCH_SCRIPT.index("Java.perform")
    assert native_pos < java_pos, "the Java block runs before the native hook — a frida-17 ReferenceError kills both"

    assert 'typeof Java !== "undefined"' in _SSL_KILL_SWITCH_SCRIPT, (
        "the Java block is unguarded — a runtime without the bridge kills the script")
    assert "only native-layer pinning" in _SSL_KILL_SWITCH_SCRIPT, (
        "the degraded path must say that Java-layer pinning was not touched")


def test_ssl_script_resolves_the_export_per_module():
    """Live finding: frida 17 removed Module.findExportByName and its
    getGlobalExportByName does NOT see Conscrypt's /apex libssl — the
    per-module instance API finds it (0x… in the live run). The script
    must search the loaded TLS libs per module, with the global APIs only
    as the fallback."""
    from android_re_mcp.handlers.network import _SSL_KILL_SWITCH_SCRIPT

    code = _SSL_KILL_SWITCH_SCRIPT[_SSL_KILL_SWITCH_SCRIPT.index("var findExportGlobal"):]
    per_module = code.index("Process.enumerateModules()")
    module_find = code.index("tlsModules[i].findExportByName(")
    global_find = code.index("findExportGlobal(")
    assert per_module < global_find and module_find < global_find, (
        "the script relies on the global export search, which misses /apex libs on Android 16")
