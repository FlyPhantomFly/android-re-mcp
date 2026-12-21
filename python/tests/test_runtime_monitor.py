"""Supervised runtime_monitor wrapper and helper tests."""

from __future__ import annotations

import pytest

import types

from android_re_mcp.handlers import runtime as runtime_mod
from android_re_mcp.handlers.runtime import (
    RuntimeMonitorHandler,
    _LogcatCapture,
    _collect_device_state,
    _run_frida_monitor,
)


class FakeLogcat:
    instances: list["FakeLogcat"] = []

    def __init__(self, serial, filter_text):
        self.serial = serial
        self.filter_text = filter_text
        self.started = False
        self.stopped = False
        FakeLogcat.instances.append(self)

    def start_capture(self):
        self.started = True
        return True

    def stop_capture(self):
        self.stopped = True
        return {"enabled": True, "filter": self.filter_text, "started": True,
                "lines": ["01-01 ActivityManager: start"], "total": 1, "truncated": False}


def _ok_frida(messages=None, total=None):
    messages = messages if messages is not None else [{"type": "send", "text": "event-1"}]
    return {
        "status": "ok", "frida_version": "17.0", "pid": 123, "attached": True,
        "resumed": True, "script_loaded": True, "config_sent": True, "detached": True,
        "messages": messages, "total_messages": total if total is not None else len(messages),
        "truncated": False,
    }


def test_runtime_monitor_success_orchestrates_state_logcat_and_observations(monkeypatch):
    captured = {}
    monkeypatch.setattr(runtime_mod, "_collect_device_state",
                        lambda serial=None: {"available": True, "identity": "uid=0(root)",
                                             "selinux": "Enforcing", "sdk": "36"})
    monkeypatch.setattr(runtime_mod, "_LogcatCapture", FakeLogcat)

    def fake_frida(package, content, config, duration_s, serial=None):
        captured.update(serial=serial, package=package, content=content, config=config, duration_s=duration_s)
        return _ok_frida()

    monkeypatch.setattr(runtime_mod, "_run_frida_monitor", fake_frida)
    result = RuntimeMonitorHandler().runtime_monitor({
        "package": "com.example.app", "script_name": "storage_monitor", "duration_s": 1,
        "config": {"classes": ["a.b"]}, "serial": "dev1", "logcat_filter": "*:V",
    })
    assert result["status"] == "ok", result
    out = result["output"]
    assert captured["package"] == "com.example.app"
    assert captured["duration_s"] == 1.0
    assert captured["config"] == {"classes": ["a.b"]}
    assert captured["content"]  # built-in script source was resolved
    assert out["device_state"]["identity"] == "uid=0(root)"
    assert out["device_state"]["serial"] == "dev1"
    assert out["frida"]["version"] == "17.0" and out["frida"]["pid"] == 123
    assert out["frida"]["detached"] is True and out["frida"]["config_sent"] is True
    assert out["messages"] == [{"type": "send", "text": "event-1"}]
    assert out["logcat"]["lines"] == ["01-01 ActivityManager: start"]
    assert [o["source"] for o in out["observations"]] == ["frida", "logcat"]
    assert all(o["provenance"] == "device_observed" for o in out["observations"])
    assert out["observations_total"] == 2
    assert out["cleanup"] == {"frida_detached": True, "logcat_stopped": True}
    capture = FakeLogcat.instances[-1]
    assert capture.started and capture.stopped and capture.filter_text == "*:V"
    assert out["limitations"]


def test_runtime_monitor_logcat_failure_is_reported_not_fatal(monkeypatch):
    monkeypatch.setattr(runtime_mod, "_collect_device_state", lambda serial=None: {"available": False})
    monkeypatch.setattr(runtime_mod, "_LogcatCapture", FakeLogcat)
    monkeypatch.setattr(runtime_mod, "_run_frida_monitor",
                        lambda *a, **k: _ok_frida())
    # Make the fake capture fail on start and report error from stop.
    class FailingLogcat(FakeLogcat):
        def start_capture(self):
            self.started = False
            return False

        def stop_capture(self):
            return {"enabled": True, "filter": self.filter_text, "started": False,
                    "lines": [], "total": 0, "truncated": False, "error": "logcat failed"}
    monkeypatch.setattr(runtime_mod, "_LogcatCapture", FailingLogcat)
    result = RuntimeMonitorHandler().runtime_monitor({
        "package": "com.example.app", "script_name": "storage_monitor", "duration_s": 0.1,
        "logcat_filter": "*:V",
    })
    assert result["status"] == "ok"
    assert result["output"]["logcat"]["error"] == "logcat failed"
    assert result["output"]["cleanup"]["logcat_stopped"] is False


def test_runtime_monitor_missing_tool_error_and_exception_paths(monkeypatch):
    monkeypatch.setattr(runtime_mod, "_collect_device_state", lambda serial=None: {"available": True})
    monkeypatch.setattr(runtime_mod, "_LogcatCapture", FakeLogcat)

    monkeypatch.setattr(runtime_mod, "_run_frida_monitor",
                        lambda *a, **k: {"status": "missing_tool", "error": "frida missing",
                                         "hint": "pip install frida"})
    missing = RuntimeMonitorHandler().runtime_monitor({
        "package": "com.example.app", "script_name": "storage_monitor", "duration_s": 0.1,
        "logcat_filter": "*:V",
    })
    assert missing["status"] == "missing_tool"
    assert missing["hint"] == "pip install frida"
    assert missing["output"]["cleanup"]["logcat_stopped"] is True
    assert FakeLogcat.instances[-1].stopped is True

    monkeypatch.setattr(runtime_mod, "_run_frida_monitor",
                        lambda *a, **k: {"status": "error", "error": "spawn failed",
                                         "detached": True, "messages": []})
    err = RuntimeMonitorHandler().runtime_monitor({
        "package": "com.example.app", "script_name": "storage_monitor", "duration_s": 0.1,
    })
    assert err["status"] == "error" and "spawn failed" in err["error"]
    assert err["output"]["cleanup"]["frida_detached"] is True

    def boom(*a, **k):
        raise RuntimeError("internal boom")
    monkeypatch.setattr(runtime_mod, "_run_frida_monitor", boom)
    raised = RuntimeMonitorHandler().runtime_monitor({
        "package": "com.example.app", "script_name": "storage_monitor", "duration_s": 0.1,
    })
    assert raised["status"] == "error" and "internal boom" in raised["error"]


def test_runtime_monitor_validation_and_unknown_script():
    h = RuntimeMonitorHandler()
    unknown = h.runtime_monitor({"package": "com.example.app", "script_name": "no_such_script"})
    assert unknown["status"] == "error"
    assert "no_such_script" in unknown["error"]
    assert "storage_monitor" in unknown["available"]
    for args in (
        {"package": "", "script_name": "storage_monitor"},
        {"package": "com.example.app", "script_name": ""},
        {"package": "com.example.app", "script_name": "storage_monitor", "duration_s": 0},
        {"package": "com.example.app", "script_name": "storage_monitor", "duration_s": 301},
        {"package": "com.example.app", "script_name": "storage_monitor", "duration_s": True},
        {"package": "com.example.app", "script_name": "storage_monitor", "duration_s": "1"},
        {"package": "com.example.app", "script_name": "storage_monitor", "config": []},
        {"package": "com.example.app", "script_name": "storage_monitor", "config": {"x": object()}},
        {"package": "com.example.app", "script_name": "storage_monitor", "config": {"x": "a" * 70000}},
        {"package": "com.example.app", "script_name": "storage_monitor", "logcat_filter": "a\nb"},
        {"package": "com.example.app", "script_name": "storage_monitor", "logcat_filter": "x " * 20},
        {"package": "com.example.app", "script_name": "storage_monitor", "serial": ""},
    ):
        assert h.runtime_monitor(args)["status"] == "error", args


def test_collect_device_state_parses_and_degrades(monkeypatch):
    monkeypatch.setattr(runtime_mod, "find_adb", lambda: "/fake/adb")

    class Proc:
        returncode = 0
        stdout = "uid=0(root)\nEnforcing\n16\n36\nCPH2487\n"
        stderr = ""

    monkeypatch.setattr(runtime_mod.subprocess, "run", lambda *a, **k: Proc())
    state = _collect_device_state("dev1")
    assert state == {
        "available": True, "lines": ["uid=0(root)", "Enforcing", "16", "36", "CPH2487"],
        "identity": "uid=0(root)", "selinux": "Enforcing", "android_release": "16",
        "sdk": "36", "model": "CPH2487",
    }

    monkeypatch.setattr(runtime_mod, "find_adb", lambda: None)
    assert _collect_device_state()["available"] is False

    monkeypatch.setattr(runtime_mod, "find_adb", lambda: "/fake/adb")

    def timeout(*a, **k):
        raise runtime_mod.subprocess.TimeoutExpired(["adb"], 1)

    monkeypatch.setattr(runtime_mod.subprocess, "run", timeout)
    timed = _collect_device_state()
    assert timed["available"] is False and "timed out" in timed["error"]


def test_logcat_capture_reads_caps_and_stops(monkeypatch):
    monkeypatch.setattr(runtime_mod, "find_adb", lambda: "/fake/adb")
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "1")

    class FakeStdout(list):
        pass

    class FakeProc:
        def __init__(self, *a, **k):
            self.stdout = FakeStdout(["line1\n", "line2\n"])
            self.returncode = None

        def terminate(self):
            pass

        def wait(self, timeout=None):
            self.returncode = -15
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(runtime_mod.subprocess, "Popen", FakeProc)
    capture = _LogcatCapture("dev1", "*:V")
    assert capture.start_capture() is True
    out = capture.stop_capture()
    assert out["started"] is True
    assert out["lines"] == ["line1"]
    assert out["total"] == 2 and out["truncated"] is True

    monkeypatch.setattr(runtime_mod, "find_adb", lambda: None)
    failed = _LogcatCapture(None, "*:V")
    assert failed.start_capture() is False
    assert failed.stop_capture()["started"] is False


@pytest.mark.parametrize("date_out, since", [("1797874874\r\n", "1797874874.000"), ("date: bad\n", "1")])
def test_logcat_capture_starts_at_the_run_not_the_buffer(monkeypatch, date_out, since):
    # Without -T, `adb logcat` replays the whole buffer first (14,494 lines in 2 s on an
    # Android 16 phone), filling the 5000-line capture with history before the run.
    monkeypatch.setattr(runtime_mod, "find_adb", lambda: "/fake/adb")
    seen = {}

    class FakeProc:
        def __init__(self, cmd, *a, **k):
            seen["cmd"] = cmd
            self.stdout = []
            self.returncode = None

        def terminate(self):
            pass

        def wait(self, timeout=None):
            self.returncode = -15
            return 0

        def kill(self):
            pass

    def fake_run(cmd, *a, **k):
        seen["date"] = cmd
        return runtime_mod.subprocess.CompletedProcess(cmd, 0, stdout=date_out, stderr="")

    monkeypatch.setattr(runtime_mod.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(runtime_mod.subprocess, "run", fake_run)
    capture = _LogcatCapture("dev1", "*:V")
    assert capture.start_capture() is True
    assert seen["date"] == ["/fake/adb", "-s", "dev1", "shell", "date", "+%s"]
    assert seen["cmd"] == ["/fake/adb", "-s", "dev1", "logcat", "-T", since, "*:V"]
    assert capture.stop_capture()["since"] == since


def _fake_frida_env(monkeypatch, result_box):
    class FakeScript:
        def __init__(self, src):
            self.src = src
            self.loaded = False
            self.posted = []
            self._cb = None

        def set_log_handler(self, handler):
            self.log_handler = handler

        def on(self, event, cb):
            if event == "message":
                self._cb = cb

        def load(self):
            self.loaded = True
            if result_box.get("load_error"):
                raise RuntimeError("script load failed")

        def post(self, payload):
            self.posted.append(payload)

    class FakeSession:
        def __init__(self, fail_attach=False):
            self.detached = False
            self.script = None
            if fail_attach:
                raise RuntimeError("attach failed")

        def create_script(self, src):
            self.script = FakeScript(src)
            result_box["script"] = self.script
            return self.script

        def detach(self):
            self.detached = True
            result_box["session_detached"] = True

    class FakeDevice:
        def __init__(self):
            self.killed = []
            self.resumed = []
            self.attached_session = None

        def spawn(self, argv):
            return 42

        def attach(self, pid):
            self.attached_session = FakeSession(fail_attach=result_box.get("fail_attach", False))
            result_box["session"] = self.attached_session
            return self.attached_session

        def resume(self, pid):
            self.resumed.append(pid)
            script = result_box.get("script")
            if script and script._cb:
                script._cb({"type": "send", "payload": "hello"}, None)
                script._cb({"type": "error", "description": "boom"}, None)
                script._cb({"type": "send", "payload": {"a": 1}}, None)

        def kill(self, pid):
            self.killed.append(pid)

    device = FakeDevice()
    result_box["device"] = device
    fake_frida = types.SimpleNamespace(__version__="17.0")
    monkeypatch.setattr(runtime_mod, "importlib",
                        types.SimpleNamespace(import_module=lambda name: fake_frida))
    from android_re_mcp.handlers import dynamic as dynamic_mod
    monkeypatch.setattr(dynamic_mod, "_get_frida_device", lambda timeout=10, serial=None: device)
    return device


def test_run_frida_monitor_success_with_fake_frida(monkeypatch):
    box = {}
    _fake_frida_env(monkeypatch, box)
    result = _run_frida_monitor("com.example.app", "console.log('x')", {"classes": ["a"]}, 0.1)
    assert result["status"] == "ok", result
    assert result["pid"] == 42 and result["attached"] and result["resumed"]
    assert result["script_loaded"] and result["config_sent"] and result["detached"]
    assert box["script"].posted == [{"type": "config", "classes": ["a"]}]
    assert box["device"].resumed == [42]
    assert box["session_detached"] is True
    assert [m["type"] for m in result["messages"]] == ["send", "error", "send"]
    assert result["messages"][1]["text"].startswith("[FRIDA ERROR]")
    assert result["total_messages"] == 3 and result["truncated"] is False


def test_run_frida_monitor_error_paths_clean_up(monkeypatch):
    box = {"fail_attach": True}
    device = _fake_frida_env(monkeypatch, box)
    failed = _run_frida_monitor("com.example.app", "x", None, 0.05)
    assert failed["status"] == "error" and "attach failed" in failed["error"]
    assert device.killed == [42]

    box2 = {"load_error": True}
    device2 = _fake_frida_env(monkeypatch, box2)
    failed2 = _run_frida_monitor("com.example.app", "x", None, 0.05)
    assert failed2["status"] == "error" and "script load failed" in failed2["error"]
    assert box2["session_detached"] is True
    assert device2.killed == [42]  # it was never resumed: left alive it would stay frozen

    monkeypatch.setattr(runtime_mod, "importlib",
                        types.SimpleNamespace(import_module=lambda name: (_ for _ in ()).throw(ImportError("no frida"))))
    missing = _run_frida_monitor("com.example.app", "x", None, 0.05)
    assert missing["status"] == "missing_tool" and "frida" in missing["hint"]
