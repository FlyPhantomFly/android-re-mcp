"""Regression tests for the F-10 review finding (2026-12-03).

The Frida handler's session/script/package state went stale:

- `_frida_script` was not reset on re-attach/spawn: attaching WITHOUT a
  script after a scripted session left `frida_status` reporting
  `script_loaded: true` for a session with no script.
- a failed `frida_spawn_hluda` left the (already detached) session
  object assigned, so status kept reporting the dead session.

State now resets on session replacement (`_detach_existing` clears the
script that belonged to it) and in every failure path that kills or
detaches the session.
"""

from __future__ import annotations

import sys
import types


from android_re_mcp.handlers.dynamic import DynamicHandler


class FakeScript:
    def __init__(self, src, fail_load=False):
        self.src = src
        self.loaded = False
        self.handler = None
        self.fail_load = fail_load

    def set_log_handler(self, handler):  # noqa: ANN001
        self.handler = handler

    def on(self, kind, fn):  # noqa: ANN001
        pass

    def load(self):
        if self.fail_load:
            raise RuntimeError("script load failed")
        self.loaded = True

    def post(self, msg):  # noqa: ANN001
        pass


class FakeSession:
    def __init__(self, device, pid=None):
        self.device = device
        self.pid = pid
        self.detached = False

    def create_script(self, src):  # noqa: ANN001
        return FakeScript(src)

    def detach(self):
        self.detached = True

    @property
    def is_detached(self):
        return self.detached


class FakeDevice:
    def __init__(self, label, fail_attach=False, fail_load=False):
        self.label = label
        self.fail_attach = fail_attach
        self.fail_load = fail_load
        self.spawned = []
        self.resumed = []
        self.killed = []

    def enumerate_processes(self):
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
        session = FakeSession(self, None)
        if self.fail_load:
            session.create_script = lambda src: FakeScript(src, fail_load=True)
        return session

    def resume(self, pid):  # noqa: ANN001
        self.resumed.append(pid)


def install_fake_frida(monkeypatch, *, fail_load=False, fail_attach=False):
    usb = FakeDevice("usb", fail_attach=fail_attach, fail_load=fail_load)

    class FakeDM:
        def add_remote_device(self, endpoint, **kw):  # noqa: ANN001
            return usb

    fake = types.ModuleType("frida")
    fake.__version__ = "17.0.0-fake"
    fake.get_device_manager = lambda: FakeDM()
    fake.get_usb_device = lambda timeout=10: usb
    monkeypatch.setitem(sys.modules, "frida", fake)
    return {"usb": usb}


def test_status_script_loaded_is_false_after_reattach_without_script(monkeypatch):
    install_fake_frida(monkeypatch)
    h = DynamicHandler()
    h.frida_spawn({"package": "com.example.app", "script": "console.log('hi')"})
    assert h._frida_script is not None

    # re-attach WITHOUT a script: the old script belonged to the old
    # session and must not be reported for the new one
    h.frida_attach({"package": "com.example.app"})
    assert h._frida_script is None, "_frida_script survived the re-attach"
    info = h.frida_status({})["output"]["session"]
    assert info["script_loaded"] is False


def test_status_script_loaded_is_false_after_respawn_without_script(monkeypatch):
    install_fake_frida(monkeypatch)
    h = DynamicHandler()
    h.frida_spawn({"package": "com.example.app", "script": "console.log('hi')"})
    h.frida_spawn({"package": "com.example.app"})
    assert h._frida_script is None
    info = h.frida_status({})["output"]["session"]
    assert info["script_loaded"] is False


def test_failed_spawn_resets_script_and_package(monkeypatch):
    install_fake_frida(monkeypatch, fail_load=True)
    h = DynamicHandler()
    result = h.frida_spawn({"package": "com.example.app",
                            "script": "console.log('hi')"})
    assert result["status"] == "error"
    assert h._frida_session is None
    assert h._frida_script is None
    assert h._attached_package is None
    assert h.frida_status({})["output"]["session"] is None


def test_failed_attach_leaves_honest_state(monkeypatch):
    install_fake_frida(monkeypatch, fail_load=True)
    h = DynamicHandler()
    result = h.frida_attach({"package": "com.example.app",
                             "script": "console.log('hi')"})
    assert result["status"] == "error"
    # the session is live (attach succeeded, the load failed) but no
    # script was loaded — script_loaded must be False, not a stale claim
    info = h.frida_status({})["output"]["session"]
    assert info is not None and info["script_loaded"] is False


def test_failed_hluda_spawn_leaves_no_stale_session(monkeypatch):
    fr = install_fake_frida(monkeypatch)
    h = DynamicHandler()
    # seed a live session first, then let the hluda flow replace it and
    # fail on attach — the replaced (detached) session must not stay assigned
    h.frida_attach({"package": "com.example.app"})
    assert h._frida_session is not None
    fr["usb"].fail_attach = True
    result = h.frida_spawn_hluda({"package": "com.example.app"})
    assert result["status"] == "error"
    assert h._frida_session is None, "the detached session stayed assigned"
    assert h._frida_script is None
    assert h._attached_package is None
    assert h.frida_status({})["output"]["session"] is None
