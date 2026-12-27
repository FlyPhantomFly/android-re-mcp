"""Regression tests for 2026-12-26 device/UI/runtime/crash/content findings (part 3)."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from types import SimpleNamespace

import pytest


from android_re_mcp.handlers import crashlog, device as device_mod, device_extra, runtime as runtime_mod
from android_re_mcp.handlers.appdata import summarize_prefs
from android_re_mcp.handlers.content import ContentHandler, parse_content_query
from android_re_mcp.handlers.device import DeviceHandler, _parse_ui_xml
from android_re_mcp.handlers.device_extra import DeviceExtraHandler
from android_re_mcp.handlers.runtime import RuntimeMonitorHandler, _LogcatCapture, _run_frida_monitor


# ── D5: node requests URL bound + honest non-JSON HTTP error ──────────────────

def _node_handler(monkeypatch, http_response):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_extra, "ui_resident_service", lambda: True)
    calls = []

    def fake_http(port, path, timeout, token=None):
        calls.append((port, path))
        return http_response

    monkeypatch.setattr(device_mod, "_http_get_sync", fake_http)
    extra = DeviceExtraHandler(DeviceHandler())
    monkeypatch.setattr(extra.device, "_resident_dump_sync", lambda serial, tool, deadline: ("<hierarchy/>", None))
    monkeypatch.setattr(extra.device, "_ui_service_key", lambda serial: "default")
    extra.device._ui_services["default"] = {"port": 12345, "token": None}
    return extra, calls


def test_node_action_too_long_value_refused_before_http(monkeypatch):
    extra, calls = _node_handler(monkeypatch, (200, {}, b'{"status":"ok"}', None))
    out = extra.ui_node_action({"text": "Field", "action": "set_text", "value": "中" * 600})
    assert out["status"] == "error", out
    assert calls == [], f"oversized GET request was still sent (len={len(calls[0][1]) if calls else 0})"


def test_node_action_non_json_500_is_not_reported_as_outdated(monkeypatch):
    extra, _calls = _node_handler(monkeypatch, (500, {}, b"request line too long or internal error\n", None))
    out = extra.ui_node_action({"text": "OK", "action": "click"})
    assert out["status"] == "error"
    assert out.get("reason") != "resident_outdated", out
    assert "500" in out["error"], out

    extra2, _ = _node_handler(monkeypatch, (200, {}, b"[1, 2, 3]", None))
    out2 = extra2.ui_node_action({"text": "OK", "action": "click"})
    assert out2["status"] == "error" and out2.get("reason") != "resident_outdated", out2

    extra3, _ = _node_handler(monkeypatch, (404, {}, b"not found\n", None))
    out3 = extra3.ui_node_action({"text": "OK", "action": "click"})
    assert out3.get("reason") == "resident_outdated", out3


# ── D6: ADBKeyboard partial_text counts caller's characters ───────────────────

def test_ui_text_adbkeyboard_partial_count_in_callers_chars_sync(monkeypatch):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    comp = "com.android.adbkeyboard/.AdbIME"
    h = DeviceHandler()
    monkeypatch.setattr(h, "_adbkeyboard_probe_sync", lambda s: (comp, comp, "", False))
    monkeypatch.setattr(h, "_adbkeyboard_wait_ready_sync", lambda s, c: (True, ""))
    monkeypatch.setattr(h, "_android_api_sync", lambda s: 33)
    monkeypatch.setattr(h, "_adbkeyboard_restore_sync", lambda *a, **k: None)
    monkeypatch.setattr(h, "_input", lambda *a, **k: {"status": "ok"})

    broadcasts = []

    def fake_adb(*args, **kw):
        broadcasts.append(args)
        if len(broadcasts) == 1:
            return SimpleNamespace(returncode=0, stdout="Broadcast completed", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="broadcast failed")

    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    text = "ab\r\n中ef"
    out = h.ui_text({"text": text})
    assert out["reason"] == "partial_text", out
    typed = out["output"]["typed_chars"]
    total = out["output"]["total_chars"]
    assert total == len(text), out
    assert text[typed:] == "中ef", f"typed_chars={typed} resumes at {text[typed:]!r} instead of '中ef'"
    assert "ADBKeyboard" in out["error"]


def test_ui_text_adbkeyboard_partial_count_in_callers_chars_async(monkeypatch):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    comp = "com.android.adbkeyboard/.AdbIME"
    h = DeviceHandler()
    monkeypatch.setattr(h, "_adbkeyboard_probe_async", lambda s: _aret((comp, comp, "", False)))
    monkeypatch.setattr(h, "_adbkeyboard_wait_ready_async", lambda s, c: _aret((True, "")))
    monkeypatch.setattr(h, "_android_api_async", lambda s: _aret(33))
    monkeypatch.setattr(h, "_adb_restore_ime_async", lambda *a, **k: _aret(None))
    monkeypatch.setattr(h, "_input_unlocked_async", lambda *a, **k: _aret({"status": "ok"}))

    state = {"n": 0}

    async def fake_adb_async(*args, **kw):
        state["n"] += 1
        if state["n"] == 1:
            return SimpleNamespace(returncode=0, stdout="Broadcast completed", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="failed")

    monkeypatch.setattr(device_mod, "_adb_async", fake_adb_async)
    text = "ab\r\n中ef"
    out = asyncio.run(h.ui_text_async({"text": text}))
    assert out["reason"] == "partial_text", out
    typed = out["output"]["typed_chars"]
    assert out["output"]["total_chars"] == len(text)
    assert text[typed:] == "中ef"


async def _aret(v):
    return v


# ── D7: crashlog dedupe never merges distinct same-source or distant crashes ──

def test_crashlog_dedupe_keeps_same_source_and_hours_apart_crashes():
    base = {"kind": "native", "pid": 1234, "signal": "signal 11 (SIGSEGV)", "source": "logcat",
            "process": "a", "frames": []}
    c1 = {**base, "time": "2026-12-26 10:00:00"}
    c2 = {**base, "time": "2026-12-26 13:30:00"}  # PID reused hours later
    kept = crashlog._dedupe([c1, c2])
    assert len(kept) == 2, kept

    java_base = {"kind": "java", "pid": 999, "exception": "java.lang.NullPointerException", "source": "logcat"}
    j1 = {**java_base, "time": "2026-12-26 10:00:00"}
    j2 = {**java_base, "time": "2026-12-26 10:00:01"}
    kept_java = crashlog._dedupe([j1, j2])
    assert len(kept_java) == 2 and all("also_in" not in k for k in kept_java), kept_java

    # Cross-source duplicate of the SAME crash (same pid/signal, within seconds) still merges.
    tomb = {**base, "source": "tombstones", "time": "2026-12-26 10:00:02"}
    cross = crashlog._dedupe([c1, tomb])
    assert len(cross) == 1 and cross[0]["source"] == "tombstones" and cross[0]["also_in"] == ["logcat"]


# ── D8: tombstone failures get honest notes and no bogus empty entries ────────

def test_tombstones_errors_recorded_in_notes(monkeypatch):
    def fake_adb(*args, **kw):
        cmd = " ".join(str(a) for a in args)
        if "su -c id" in cmd:
            return SimpleNamespace(returncode=0, stdout="uid=0(root)\n", stderr="")
        if "ls -t /data/tombstones" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="Permission denied")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(crashlog, "_adb", fake_adb)
    notes: dict[str, str] = {}
    out = crashlog.CrashLogHandler._tombstones(None, None, 5, notes)
    assert out == [] and "tombstones" in notes and "Permission denied" in notes["tombstones"]

    def fake_adb_probe(*args, **kw):
        cmd = " ".join(str(a) for a in args)
        if "su -c id" in cmd:
            return SimpleNamespace(returncode=0, stdout="uid=0(root)\n", stderr="")
        if "ls -t /data/tombstones" in cmd:
            return SimpleNamespace(returncode=0, stdout="tombstone_01\n", stderr="")
        if "Cmdline:" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="probe denied")
        if "head -n" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="vanished")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(crashlog, "_adb", fake_adb_probe)
    notes2: dict[str, str] = {}
    crashlog.CrashLogHandler._tombstones(None, "com.x", 5, notes2)
    assert "tombstones" in notes2 and "probe denied" in notes2["tombstones"]

    notes3: dict[str, str] = {}
    out3 = crashlog.CrashLogHandler._tombstones(None, None, 5, notes3)
    # head failed on all -> no bogus native crash dict, note present
    assert out3 == [] and "tombstones" in notes3, (out3, notes3)


# ── D9: content_query error marker after leading banner/whitespace ────────────

def test_content_query_finds_error_marker_not_at_byte_zero(monkeypatch):
    parsed = parse_content_query("\nError while accessing provider: com.x\njava.lang.SecurityException: denied\n\tat a.b")
    assert "error" in parsed, parsed

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    import android_re_mcp.handlers.content as content_mod

    monkeypatch.setattr(content_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(content_mod, "_adb", lambda *a, **k: SimpleNamespace(
        returncode=0,
        stdout="",
        stderr="some banner line\nError while accessing provider: com.x\njava.lang.SecurityException: Permission Denial\n\tat android.app...",
    ))
    out = ContentHandler().content_query({"uri": "content://com.x/items"})
    assert out["status"] == "error" and out.get("reason") == "permission_denied", out


# ── D10: shared_prefs <set> values are capped with honest count ───────────────

def test_summarize_prefs_caps_set_items(tmp_path):
    prefs = tmp_path / "prefs.xml"
    items = "".join(f'<string>p{"v" * 300}{i}</string>' for i in range(400))
    prefs.write_text(f'<map><set name="bigset">{items}</set></map>', encoding="utf-8")
    out = summarize_prefs(tmp_path)
    entry = out[0]["entries"][0]
    assert len(entry["value"]) < 400, f"unbounded set list emitted {len(entry['value'])} items"
    assert entry.get("value_total") == 400, entry


# ── D11: _LogcatCapture buffer drops reflected in truncated/dropped ───────────

def test_logcat_capture_internal_buffer_drop_marks_truncated(monkeypatch):
    cap = _LogcatCapture(None, "*:V")
    cap._lines = [f"l{i}" for i in range(5000)]
    cap._total = 6000
    cap.started = True
    cap._proc = None
    monkeypatch.setattr(runtime_mod, "output_cap", lambda: 10000)
    out = cap.stop_capture()
    assert out["truncated"] is True, out
    assert out.get("dropped") == 1000, out


# ── D13: runtime config dict cannot overwrite message envelope 'type' ─────────

def test_runtime_frida_config_type_envelope_preserved(monkeypatch):
    import sys
    from android_re_mcp.handlers import dynamic

    posted = []

    class FakeScript:
        def on(self, ev, cb):
            pass

        def load(self):
            pass

        def post(self, msg):
            posted.append(msg)

        def unload(self):
            pass

    class FakeSession:
        def on(self, *a):
            pass

        def detach(self):
            pass

    class FakeDevice:
        id = "fake"

        def spawn(self, argv):
            return 42

        def attach(self, pid):
            return FakeSession()

        def resume(self, pid):
            pass

        def kill(self, pid):
            pass

    monkeypatch.setitem(sys.modules, "frida", SimpleNamespace(__version__="17.0.0"))
    monkeypatch.setattr(dynamic, "_get_frida_device", lambda **kw: FakeDevice())
    monkeypatch.setattr(dynamic, "create_agent", lambda session, content: FakeScript())
    monkeypatch.setattr(dynamic, "attach_log_handler", lambda script, *a, **k: script)

    res = _run_frida_monitor("com.x", "// js", {"type": "wrong", "classes": ["a"]}, 0.1)
    assert res["config_sent"] is True and posted and posted[0]["type"] == "config", posted


# ── D14: target dying early ends wait early and surfaces detach failures ──────

def test_runtime_frida_early_detach_and_detach_error_surfaced(monkeypatch):
    import sys
    import threading
    from android_re_mcp.handlers import dynamic

    class FakeScript:
        def on(self, ev, cb):
            pass

        def load(self):
            pass

        def post(self, msg):
            pass

        def unload(self):
            pass

    class FakeSession:
        def __init__(self):
            self.cbs = []

        def on(self, ev, cb):
            if ev == "detached":
                self.cbs.append(cb)

        def detach(self):
            raise RuntimeError("session already closed")

        def fire(self):
            for cb in self.cbs:
                cb("process_gone", None)

    session = FakeSession()

    class FakeDevice:
        id = "fake"

        def spawn(self, argv):
            return 42

        def attach(self, pid):
            return session

        def resume(self, pid):
            threading.Timer(0.1, session.fire).start()

        def kill(self, pid):
            pass

    monkeypatch.setitem(sys.modules, "frida", SimpleNamespace(__version__="17.0.0"))
    monkeypatch.setattr(dynamic, "_get_frida_device", lambda **kw: FakeDevice())
    monkeypatch.setattr(dynamic, "create_agent", lambda s, c: FakeScript())
    monkeypatch.setattr(dynamic, "attach_log_handler", lambda script, *a, **k: script)

    t0 = time.monotonic()
    res = _run_frida_monitor("com.x", "// js", None, 2.0)
    elapsed = time.monotonic() - t0
    assert elapsed < 1.5, f"waited {elapsed:.2f}s after target died at 0.1s"
    assert res.get("detach_error"), res

    monkeypatch.setattr(runtime_mod, "_collect_device_state", lambda serial=None: {"available": True})
    monkeypatch.setattr(runtime_mod, "_run_frida_monitor", lambda *a, **k: res)
    out = RuntimeMonitorHandler().runtime_monitor({
        "package": "com.x", "script_name": "intent_monitor", "duration_s": 2.0,
    })["output"]
    assert out["frida"].get("detach_error"), out["frida"]
    assert "warning" in out or out["frida"].get("detached_early") or out["frida"].get("detach_reason"), out


# ── D15: XML parser bounds/depth errors return structured errors ──────────────

def test_ui_xml_giant_bounds_and_deep_nesting_handled():
    bounds_xml = '<hierarchy><node text="A" bounds="[' + "9" * 5000 + ',0][10,20]"/></hierarchy>'
    result, tree = _parse_ui_xml(bounds_xml, "adb_ui_dump")
    assert result["status"] == "ok", result

    deep_xml = "<hierarchy>" + "<node>" * 3000 + "</node>" * 3000 + "</hierarchy>"
    r2, t2 = _parse_ui_xml(deep_xml, "adb_ui_dump")
    assert isinstance(r2, dict) and r2["status"] == "error" and r2.get("reason") == "ui_xml_parse_error", r2
    assert t2 is None


# ── D16: ungrouped fallback keeps every window header and doesn't misattribute ─

def test_adb_ui_dump_ungrouped_fallback_keeps_window_headers(monkeypatch):
    xml = '<hierarchy><node text="One" bounds="[0,0][10,10]"/></hierarchy>'
    parsed, roots = _parse_ui_xml(xml, "adb_ui_dump")
    elements = list(parsed["elements"])
    dumped = {
        "status": "ok",
        "package": "com.x",
        "rotation": 0,
        # flat_index from roots will be 1 != len(elements) 3 -> ungrouped fallback
        "elements": [elements[0], dict(elements[0]), dict(elements[0])],
        "windows": [{"id": 11, "type": "APPLICATION", "pkg": "com.a"},
                    {"id": 22, "type": "APPLICATION", "pkg": "com.b"}],
        "degraded": False,
        "_tree": roots,
    }
    h = DeviceHandler()
    monkeypatch.setattr(h, "_dump_ui", lambda serial, tool: dumped)
    monkeypatch.setattr(h, "_screen_info", lambda serial: None)
    out = h.adb_ui_dump({})
    assert out["status"] == "ok"
    report = out["output"]["report"]
    assert "window 11 (" in report and "window 22 (" in report, report


# ── D17: annotated screenshot honors quality when default filename chosen ────

def test_scrcpy_annotate_quality_defaults_to_jpeg(monkeypatch):
    pytest.importorskip("PIL")
    from PIL import Image, ImageDraw, ImageFont

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_extra, "_pillow", lambda: (Image, ImageDraw, ImageFont))
    h = DeviceExtraHandler(DeviceHandler())
    monkeypatch.setattr(h.device, "_dump_ui", lambda serial, tool: {"status": "ok", "elements": []})
    monkeypatch.setattr(h, "_capture", lambda tool, serial: (Image.new("RGB", (120, 120), (255, 255, 255)), None))
    out = h.annotated_screenshot("scrcpy_screenshot", {"quality": 80})
    assert out["status"] == "ok", out
    path = Path(out["output"]["screenshot_path"])
    assert path.suffix.lower() in (".jpg", ".jpeg"), path
    assert path.read_bytes()[:3] == b"\xff\xd8\xff"
