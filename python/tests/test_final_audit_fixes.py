"""Fixes from the last review before the merge to master."""
import re
import socket
import struct
import time
import types
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import apkdiff, apkops, apkscan, dex, device, dynamic, network

DEMO = Path(__file__).parent / "fixtures" / "notesdemo.apk"


def _edit_headers(source, target, change):
    """Copy a zip and let *change* edit each central record (at its offset)."""
    data = bytearray(source.read_bytes())
    for match in list(re.finditer(rb"PK\x01\x02", bytes(data))):
        change(data, match.start())
    target.write_bytes(data)
    return target


def _fake_encrypted(target):
    def flag(data, at):
        data[at + 8] |= 1
        data[struct.unpack_from("<I", data, at + 42)[0] + 6] |= 1  # and the local header

    return _edit_headers(DEMO, target, flag)


def test_clearing_the_fake_encryption_flag_restores_the_file(tmp_path):
    fake, plain = _fake_encrypted(tmp_path / "fake.apk"), tmp_path / "plain.apk"
    assert fake.read_bytes() != DEMO.read_bytes()
    assert apkscan.clear_encryption_flags(fake, plain) is True
    assert plain.read_bytes() == DEMO.read_bytes()
    assert apkscan.clear_encryption_flags(DEMO, tmp_path / "none.apk") is False
    assert not (tmp_path / "none.apk").exists()


def test_the_jar_gets_a_plain_copy_and_the_answer_names_the_callers_file(tmp_path, monkeypatch, isolated_env):
    fake = _fake_encrypted(tmp_path / "fake.apk")
    seen = {}

    def run(cmd, **kwargs):
        seen["path"] = cmd[4]
        seen["flags"] = [i.flag_bits & 1 for i in zipfile.ZipFile(cmd[4]).infolist()]
        return types.SimpleNamespace(returncode=0, stdout='{"input": "%s"}' % cmd[4], stderr="")

    handler = dex.DexHandler()
    monkeypatch.setattr(handler, "_require", lambda tool: ("x.jar", "java"))
    monkeypatch.setattr(dex.subprocess, "run", run)
    out = handler._run("dex_strings", ["strings", str(fake), "--limit", "1"])
    assert seen["flags"] and not any(seen["flags"])
    assert out["result"]["input"] == str(fake)
    assert not Path(seen["path"]).exists()


def test_dex_swap_answers_for_an_unreadable_apk(tmp_path):
    apk, new = tmp_path / "a.apk", tmp_path / "x.dex"
    apk.write_bytes(DEMO.read_bytes()[:900])
    new.write_bytes(b"dex\n035\x00")
    out = dex.DexHandler().dex_swap({"apk_path": str(apk), "dex_path": str(new)})
    assert out["status"] == "error" and "cannot read apk_path" in out["error"]


def test_build_check_does_not_blame_the_cap_for_a_corrupt_manifest(tmp_path):
    def crc(data, at):
        data[at + 16] ^= 0xFF

    apk = _edit_headers(DEMO, tmp_path / "crc.apk", crc)
    codes = [b["code"] for b in apkops.ApkOpsHandler().apk_build_check({"apk_path": str(apk)})["output"]["blockers"]]
    assert "MANIFEST_UNREADABLE" in codes and "MANIFEST_OVER_CAP" not in codes


def test_hermes_names_an_unreadable_apk(tmp_path, isolated_env):
    apk = tmp_path / "a.apk"
    apk.write_bytes(DEMO.read_bytes()[:900])
    out = device.DeviceHandler().hermes_decode({"apk_path": str(apk)})
    assert out["status"] == "error" and "could not be read" in out["error"]


def test_jwt_pattern_is_not_quadratic():
    rx = next(rx for name, rx, _risk in apkdiff._SECRET_PATTERNS if "eyJ[" in rx.pattern)
    token = "eyJ" + "a" * 40 + ".eyJ" + "b" * 40 + "." + "c" * 40
    assert rx.search("x" + token).group(0) == token
    started = time.monotonic()
    assert not rx.search("eyJ" * 60_000)  # about 25 s before the bound
    assert time.monotonic() - started < 8


def test_a_failed_mitm_start_leaves_nothing_to_stop(monkeypatch, isolated_env):
    monkeypatch.setattr(network, "_check_tool", lambda name: True)
    monkeypatch.setattr(network, "_host_port_open", lambda *a, **k: (False, ""))
    monkeypatch.setattr(network.subprocess, "Popen",
                        lambda *a, **k: types.SimpleNamespace(poll=lambda: 1, returncode=1, pid=3))
    handler = network.NetworkHandler()
    assert handler.mitm_start({"port": 8080})["status"] == "error"
    assert handler.mitm_stop({})["output"] == {"message": "not running"}
    assert handler._mitm_capture_path is None


def test_the_proxy_stops_with_the_server():
    calls = []
    handler = network.NetworkHandler()
    handler._mitm_proc = types.SimpleNamespace(
        poll=lambda: None, terminate=lambda: calls.append("terminate"), wait=lambda timeout: 0)
    handler.shutdown()
    handler.shutdown()
    assert calls == ["terminate"]


def test_a_failed_ssl_kill_switch_detaches(monkeypatch):
    detached = []

    class Script:
        def set_log_handler(self, handler): pass
        def on(self, *args): pass
        def load(self): raise RuntimeError("script is destroyed")

    pytest.importorskip("frida")
    session = types.SimpleNamespace(detach=lambda: detached.append(True))
    monkeypatch.setattr(dynamic, "_get_frida_device", lambda timeout=10: object())
    monkeypatch.setattr(dynamic, "attach_with_pid_fallback", lambda device, package: session)
    monkeypatch.setattr(dynamic, "create_agent", lambda session, source: Script())
    handler = network.NetworkHandler()
    assert handler.ssl_kill_switch({"package": "a.b"})["status"] == "error"
    assert detached == [True] and handler._frida_session is None


def test_a_second_logcat_start_says_the_filter_did_not_change(monkeypatch):
    monkeypatch.setattr(device, "_check_adb", lambda: True)
    handler = device.DeviceHandler()
    handler._logcat_running, handler._logcat_filter = True, "*:V"
    same = handler.adb_logcat_start({})["output"]
    other = handler.adb_logcat_start({"filter": "MyTag:D *:S"})["output"]
    assert "warning" not in same and same["filter"] == "*:V"
    assert "adb_logcat_stop first" in other["warning"]


def _late_exit_popen(polls):
    """A mitmdump that is still starting for *polls* checks, then exits on the bind error."""
    left = iter([None] * polls)
    return lambda *a, **k: types.SimpleNamespace(poll=lambda: next(left, 1), returncode=1, pid=3)


def test_mitm_start_waits_for_a_late_bind_failure(monkeypatch, isolated_env):
    monkeypatch.setattr(network, "_check_tool", lambda name: True)
    monkeypatch.setattr(network.time, "sleep", lambda s: None)
    monkeypatch.setattr(network, "_host_port_open", lambda *a, **k: (False, ""), raising=False)
    monkeypatch.setattr(network.subprocess, "Popen", _late_exit_popen(5))
    out = network.NetworkHandler().mitm_start({"port": 8080})
    assert out["status"] == "error" and "exited during startup" in out["error"]


def test_mitm_start_refuses_a_port_in_use(monkeypatch, isolated_env):
    monkeypatch.setattr(network, "_check_tool", lambda name: True)
    monkeypatch.setattr(network.subprocess, "Popen", lambda *a, **k: pytest.fail("started mitmdump"))
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        out = network.NetworkHandler().mitm_start({"port": taken.getsockname()[1]})
    assert out["reason"] == "port_in_use"
