"""Regression tests for 2026-12-26 dynamic/network/native/sosec/rasp findings (part 6)."""

from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import sys
import time
import warnings
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import dynamic, network as network_mod, native, proxypin as proxypin_mod, rasp
from android_re_mcp.handlers.dynamic import DynamicHandler
from android_re_mcp.handlers.native import NativeHandler
from android_re_mcp.handlers.network import NetworkHandler
from android_re_mcp.handlers.proxypin import ProxyPinHandler
from android_re_mcp.handlers.sosec import SoSecHandler

from test_sosec import _elf64, _elf64_phdr, _elf64_with_dynsym


# ── DYN1 + config envelope: _load_script post failure unloads; config type safe ─

def _patch_agent(monkeypatch, script):
    monkeypatch.setattr(dynamic, "create_agent", lambda session, src: script)
    monkeypatch.setattr(dynamic, "attach_log_handler", lambda s, **kw: s)


def test_load_script_post_failure_unloads_loaded_hooks(monkeypatch):
    class S:
        def __init__(self):
            self.unloaded = False

        def on(self, *a):
            pass

        def load(self):
            pass

        def post(self, msg):
            raise RuntimeError("post failed")

        def unload(self):
            self.unloaded = True

    s = S()
    _patch_agent(monkeypatch, s)
    h = DynamicHandler()
    h._frida_session = object()
    import queue as _q
    h._output_queue = _q.Queue()
    with pytest.raises(RuntimeError, match="post failed"):
        h._load_script("// src", config={"SEARCH_STRING": "x"})
    assert s.unloaded is True and getattr(h, "_frida_script", None) is None


def test_load_script_config_type_cannot_clobber_envelope(monkeypatch):
    posted = []

    class S:
        def on(self, *a):
            pass

        def load(self):
            pass

        def post(self, msg):
            posted.append(msg)

    _patch_agent(monkeypatch, S())
    h = DynamicHandler()
    h._frida_session = object()
    import queue as _q
    h._output_queue = _q.Queue()
    out = h._load_script("// src", config={"type": "other", "K": 1})
    assert out == {"script_loaded": True}
    assert posted[0] == {"type": "config", "K": 1}


# ── DYN2: frida_server_push refuses when frida --version fails or is empty ─────

@pytest.mark.parametrize("rc,stdout", [(1, "16.5.9\n"), (0, ""), (0, "not-a-version\n")])
def test_frida_server_push_refuses_bad_version_probe(monkeypatch, rc, stdout):
    monkeypatch.setattr(dynamic, "_check_tool", lambda name: True)
    monkeypatch.setattr(dynamic, "find_cli", lambda name: "/fake/frida" if name == "frida" else "/fake/adb")
    monkeypatch.setattr(dynamic.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=rc, stdout=stdout, stderr="boom"))
    monkeypatch.setattr(dynamic, "find_frida_server",
                        lambda *a, **k: pytest.fail("find_frida_server called despite invalid frida version"))
    out = DynamicHandler().frida_server_push({"abi": "arm64"})
    assert out["status"] == "error" and "frida" in out["error"].lower(), out


# ── DYN3: objection_run timeout kills whole process group (real child) ────────

def test_objection_run_timeout_kills_grandchildren(tmp_path, monkeypatch):
    script = tmp_path / "objection-stub.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import subprocess, sys, time, os\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "open(os.environ['OBJ_GC_PID'], 'w').write(str(p.pid))\n"
        "time.sleep(30)\n"
    )
    script.chmod(0o755)
    pid_file = tmp_path / "gc.pid"
    monkeypatch.setenv("OBJ_GC_PID", str(pid_file))
    monkeypatch.setattr(dynamic, "_check_tool", lambda name: True)
    monkeypatch.setattr(dynamic, "find_cli", lambda name: str(script) if name == "objection" else None)
    monkeypatch.setattr(dynamic, "frida_endpoint", lambda: None)
    monkeypatch.setattr(dynamic, "_TIMEOUT", 1)

    t0 = time.monotonic()
    out = DynamicHandler().objection_run({"package": "com.example.x", "command": "help"})
    elapsed = time.monotonic() - t0
    assert out["status"] == "error" and "timed out" in out["error"].lower() or "Timeout" in out["error"], out
    assert elapsed < 10
    gc_pid = int(pid_file.read_text().strip())
    try:
        deadline = time.monotonic() + 2.0
        last_state = None
        while time.monotonic() < deadline:
            try:
                last_state = Path(f"/proc/{gc_pid}/stat").read_text().split()[2]
            except (FileNotFoundError, ProcessLookupError):
                last_state = None  # already gone and reaped
                break
            if last_state in ("Z", "X"):
                break
            time.sleep(0.02)
        assert last_state is None or last_state in ("Z", "X"), (
            f"grandchild still running (state={last_state}) after objection timeout"
        )
    finally:
        try:
            os.kill(gc_pid, signal.SIGKILL)
        except OSError:
            pass


# ── DYN4: frida_spawn resumes + detaches when kill fails after script error ───

def test_frida_spawn_kill_failure_recovers_by_resume_and_detach(monkeypatch):
    monkeypatch.setitem(sys.modules, "frida", SimpleNamespace(__version__="17.0.0"))
    events = []

    class FakeSession:
        def detach(self):
            events.append("detach")

    class FakeDevice:
        def spawn(self, argv):
            return 77

        def attach(self, pid):
            return FakeSession()

        def resume(self, pid):
            events.append(("resume", pid))

        def kill(self, pid):
            raise RuntimeError("kill refused")

    monkeypatch.setattr(dynamic, "_get_frida_device", lambda **kw: FakeDevice())
    h = DynamicHandler()
    monkeypatch.setattr(h, "_load_script", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("bad js")))
    out = h.frida_spawn({"package": "com.example.app", "script": "//x"})
    assert out["status"] == "error" and out["output"]["killed"] is False, out
    assert ("resume", 77) in events and "detach" in events, events
    assert out["output"].get("resumed_after_kill_failed") is True


# ── DYN5: frida_find_bytes max_results bounded ────────────────────────────────

def test_frida_find_bytes_max_results_guarded_and_clamped():
    with pytest.raises(guard.GuardError):
        guard.validate("frida_find_bytes", {"max_results": 10**12})
    with pytest.raises(guard.GuardError):
        guard.validate("frida_find_bytes", {"max_results": 0})
    guard.validate("frida_find_bytes", {"max_results": 50})


# ── DYN6: mitm_install_ca on Android 13 already-active /system store ─────────

def test_mitm_install_ca_system_store_activation_not_apex_only(tmp_path, monkeypatch):
    from test_mitm_install_ca import FakeDevice, CERT_PEM, CERT_HASH

    monkeypatch.setattr(network_mod, "_check_tool", lambda name: True)
    import android_re_mcp.handlers.device as device_mod
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(network_mod.time, "sleep", lambda s: None)

    def fake_openssl(cmd, **kw):
        j = " ".join(cmd)
        if "-subject_hash_old" in j:
            return SimpleNamespace(returncode=0, stdout=f"{CERT_HASH}\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="subject=CN=mitmproxy\n", stderr="")

    monkeypatch.setattr(network_mod.subprocess, "run", fake_openssl)
    dev = FakeDevice(staged=False, activated=False)
    dev.activated_system = True  # active in /system/etc/security/cacerts only (Android 13 style)
    monkeypatch.setattr(device_mod, "_adb", dev)

    pem = tmp_path / "ca.pem"
    pem.write_bytes(CERT_PEM)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(pem)})
    assert out["status"] == "ok", out
    body = out["output"]
    assert body["activated_in_system_cacerts"] is True
    assert body["activated_in_apex_store"] is False
    assert body["reboot_required"] is False, body
    assert body["rebooted"] is False


# ── DYN7 + DYN11: real mitm flows read cap & HAR base64 binary bodies ─────────

@pytest.fixture
def mixed_capture(tmp_path):
    pytest.importorskip("mitmproxy")
    from mitmproxy import http, io as mio
    from mitmproxy.test.tflow import tflow

    flows = []
    binary = b"\x00\xff\x89PNG\r\n\x1a\n\x00\x01binary-payload"
    for i in range(10):
        f = tflow()
        f.request.method = "POST"
        f.request.url = f"https://example.com/item/{i}".encode()
        f.request.content = b"\x00\x01protobuf" if i == 0 else b"a=1"
        f.request.headers["content-type"] = "application/octet-stream" if i == 0 else "application/x-www-form-urlencoded"
        f.response = http.Response.make(200, binary if i == 0 else b'{"ok": true}')
        if i == 0:
            f.response.headers["content-type"] = "application/octet-stream"
        else:
            f.response.headers["content-type"] = "application/json"
        flows.append(f)
    path = tmp_path / "cap.mitm"
    with open(path, "wb") as fh:
        w = mio.FlowWriter(fh)
        for f in flows:
            w.add(f)
    return path, binary


def test_mitm_read_flows_caps_in_child_and_counts_total(mixed_capture):
    cap, _binary = mixed_capture
    out = NetworkHandler().mitm_read_flows({"capture_path": str(cap), "max_flows": 3})
    assert out["status"] == "ok", out
    body = out["output"]
    assert len(body["flows"]) == 3
    assert body["filtered_flows"] == 10 and body["total_flows"] == 10, body
    assert body.get("truncated") is True and "hint" in body


def test_mitm_export_har_base64_for_binary_bodies(mixed_capture, tmp_path):
    cap, binary = mixed_capture
    har_path = tmp_path / "out.har"
    out = NetworkHandler().mitm_export_har({"capture_path": str(cap), "output_path": str(har_path)})
    assert out["status"] == "ok", out
    har = json.loads(har_path.read_text(encoding="utf-8"))
    entries = har["log"]["entries"]
    assert len(entries) == 10
    e0 = entries[0]
    content = e0["response"]["content"]
    assert content.get("encoding") == "base64", content
    assert base64.b64decode(content["text"]) == binary
    assert content["size"] == len(binary), content
    # postData on binary request also base64 with a clear comment
    if "postData" in e0["request"]:
        assert "base64" in e0["request"]["postData"]["comment"].lower()
    # Text JSON flow stays plain text with no base64 encoding marker
    e1 = entries[1]["response"]["content"]
    assert e1.get("encoding") != "base64" and json.loads(e1["text"]) == {"ok": True}
    assert e1["size"] == len(b'{"ok": true}')


# ── DYN8: mitm_stop reaps after kill and reports unexited honestly ────────────

def test_mitm_stop_kills_and_reaps_and_resets_port():
    calls = []

    class Proc:
        returncode = None

        def terminate(self):
            calls.append("terminate")

        def wait(self, timeout=None):
            calls.append(("wait", timeout))
            if calls.count(("wait", timeout)) == 1 and len([c for c in calls if isinstance(c, tuple)]) == 1:
                raise network_mod.subprocess.TimeoutExpired("mitmdump", timeout)
            self.returncode = -9
            return -9

        def kill(self):
            calls.append("kill")

        def poll(self):
            return self.returncode

    h = NetworkHandler()
    h._mitm_proc = Proc()
    h._mitm_port = 18080
    out = h.mitm_stop({})
    assert out["status"] == "ok" and "kill" in calls, (out, calls)
    assert h._mitm_proc is None and h._mitm_port is None


# ── DYN9: mitm_start does not blame previous run's mitm.err ───────────────────

def test_mitm_start_reads_only_this_runs_stderr(tmp_path, monkeypatch):
    (tmp_path / "mitm.err").write_text("OLD_TRACEBACK_FROM_YESTERDAY\n" * 20)
    monkeypatch.setattr(network_mod, "_check_tool", lambda name: True)
    monkeypatch.setattr(network_mod, "find_cli", lambda name: "/fake/mitmdump")
    monkeypatch.setattr(network_mod, "captures_dir", lambda: tmp_path)
    monkeypatch.setattr(network_mod, "_host_port_open", lambda *a, **k: (False, ""))
    monkeypatch.setattr(network_mod.time, "sleep", lambda s: None)

    class Proc:
        pid = 4321
        returncode = 1

        def poll(self):
            return 1

    monkeypatch.setattr(network_mod.subprocess, "Popen",
                        lambda cmd, stderr=None, **kw: (stderr.write(b"NEW_SILENT_CRASH_REASON\n") or Proc()))
    # stderr is a real binary file handle from open(..., 'ab') -> .write returns int (0 -> falsy) so use function
    def fake_popen(cmd, stderr=None, **kw):
        stderr.write(b"NEW_SILENT_CRASH_REASON\n")
        stderr.flush()
        return Proc()

    monkeypatch.setattr(network_mod.subprocess, "Popen", fake_popen)
    out = NetworkHandler().mitm_start({"port": 18091})
    assert out["status"] == "error", out
    assert "NEW_SILENT_CRASH_REASON" in out["error"] and "OLD_TRACEBACK" not in out["error"], out


# ── DYN12: repeated ssl_kill_switch detaches old sessions; failure keeps previous ─

def test_ssl_kill_switch_replaces_old_session_and_keeps_previous_on_failure(monkeypatch):
    sessions = []
    mode = {"fail": False}

    class FakeScript:
        def __init__(self):
            self.q = None
            self.cbs = []
            self.unloaded = False

        def set_log_handler(self, q):
            self.q = q

        def on(self, ev, cb):
            self.cbs.append(cb)

        def load(self):
            if mode["fail"]:
                raise RuntimeError("inject failed")
            if self.q is not None:
                self.q.put("SSL_CTX_set_verify patched")

        def unload(self):
            self.unloaded = True

    class FakeSession:
        def __init__(self):
            self.detached = False
            self.script = FakeScript()
            sessions.append(self)

        def detach(self):
            self.detached = True

    monkeypatch.setitem(__import__("sys").modules, "frida", SimpleNamespace(__version__="17.0"))
    monkeypatch.setattr(network_mod.time, "sleep", lambda s: None)
    import sys

    fake_frida_mod = SimpleNamespace(__version__="17.0")
    monkeypatch.setitem(sys.modules, "frida", fake_frida_mod)
    monkeypatch.setattr(dynamic, "_get_frida_device", lambda **kw: SimpleNamespace())
    monkeypatch.setattr(dynamic, "attach_with_pid_fallback", lambda d, pkg: FakeSession())
    monkeypatch.setattr(dynamic, "create_agent", lambda session, src: session.script)
    monkeypatch.setattr(dynamic, "attach_log_handler", lambda s: s)
    monkeypatch.setattr(dynamic, "quiet_log_handler", lambda q: q)

    h = NetworkHandler()
    r1 = h.ssl_kill_switch({"package": "com.a"})
    assert r1["status"] == "ok" and h._frida_session is sessions[0]
    r2 = h.ssl_kill_switch({"package": "com.b"})
    assert r2["status"] == "ok"
    assert sessions[0].detached is True, "first session left orphaned"
    assert h._frida_session is sessions[1] and not sessions[1].detached

    mode["fail"] = True
    r3 = h.ssl_kill_switch({"package": "com.c"})
    assert r3["status"] == "error"
    assert sessions[2].detached is True, "failed new session not detached"
    assert h._frida_session is sessions[1], "failed replacement wiped previous live session reference"

    h.shutdown()
    assert sessions[1].detached is True


# ── DYN13/14/15: ProxyPin SSE framing, id matching, shape guards, bounded reads ─

def test_proxypin_rpc_sse_multiline_and_progress_notifications(monkeypatch):
    sse = (
        "event: message\n"
        "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n"
        "data: {\"jsonrpc\":\"2.0\",\n"
        "data: \"id\":4,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n"
    ).encode()
    monkeypatch.setattr(proxypin_mod, "_request", lambda *a, **k: (200, "text/event-stream", None, sse))
    res, err = ProxyPinHandler()._rpc({"port": 1, "token": "t", "session_id": "s"}, "tools/call", {}, 4)
    assert err is None and res and res["content"][0]["text"] == "ok", (res, err)

    # Wrong id on SSE stream must not be accepted for our request
    wrong = b'data: {"jsonrpc":"2.0","id":99,"result":{"content":[]}}\n\n'
    monkeypatch.setattr(proxypin_mod, "_request", lambda *a, **k: (200, "text/event-stream", None, wrong))
    res2, err2 = ProxyPinHandler()._rpc({"port": 1, "token": "t", "session_id": "s"}, "tools/call", {}, 4)
    assert res2 is None and err2, (res2, err2)


def test_proxypin_malformed_shapes_do_not_raise_attributeerror(monkeypatch):
    monkeypatch.setattr(proxypin_mod, "_request",
                        lambda *a, **k: (200, "application/json", None, json.dumps({"jsonrpc": "2.0", "id": 1, "result": [1]}).encode()))
    sid, info, err = ProxyPinHandler()._initialize(1, "t")
    assert err is not None, (sid, info, err)

    monkeypatch.setattr(proxypin_mod, "_request",
                        lambda *a, **k: (200, "application/json", None, json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": "bad"}}).encode()))
    tools, err2 = ProxyPinHandler()._tools_list(1, "t", "s")
    assert tools is None and err2, (tools, err2)


def test_proxypin_request_enforces_deadline_and_byte_cap(monkeypatch):
    class DripResp:
        status = 200
        headers = SimpleNamespace(get_content_type=lambda: "application/json", get=lambda *a: None)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            time.sleep(0.04)
            return b"x" * 100

    monkeypatch.setattr(proxypin_mod, "_opener", SimpleNamespace(open=lambda req, timeout=10: DripResp()))
    t0 = time.monotonic()
    with pytest.raises(OSError):
        proxypin_mod._request(1, "t", {"method": "x"}, timeout=0.12)
    assert time.monotonic() - t0 < 1.5, "slow-drip read ignored wall-clock deadline"

    class BigResp(DripResp):
        def read(self, n=-1):
            return b"a" * min(n if n > 0 else 4096, 4096)

    monkeypatch.setattr(proxypin_mod, "_opener", SimpleNamespace(open=lambda req, timeout=10: BigResp()))
    monkeypatch.setattr(proxypin_mod, "_MAX_HTTP_BODY", 1000)
    with pytest.raises(OSError, match="cap"):
        proxypin_mod._request(1, "t", {"method": "x"}, timeout=5)


# ── DYN16: native_strings strings rc fallback and min_len bounds ──────────────

def test_native_strings_falls_back_on_strings_failure_and_validates_min_len(tmp_path, monkeypatch):
    so = tmp_path / "libx.so"
    payload = b"\x7fELF\x00\x00\x00\x00" + b"IMPORTANT_HIDDEN_STRING_12345" + b"\x00" * 20
    so.write_bytes(payload)
    monkeypatch.setattr(native, "_check", lambda name: name == "strings")
    monkeypatch.setattr(native.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=2, stdout="", stderr="strings: invalid option"))
    h = NativeHandler()
    out = h.native_strings({"so_path": str(so), "min_len": 8, "interesting_only": False})
    assert out["status"] == "ok"
    strings_list = out["output"]["results"]["libx.so"]["strings"]
    assert any("IMPORTANT_HIDDEN_STRING_12345" in s for s in strings_list), strings_list

    assert h.native_strings({"so_path": str(so), "min_len": 0})["status"] == "error"
    assert h.native_strings({"so_path": str(so), "min_len": 10**20})["status"] == "error"
    with pytest.raises(guard.GuardError):
        guard.validate("native_strings", {"min_len": 0})


# ── DYN17: native_exports symbol dict shape consistent across all 3 backends ──

@pytest.mark.skipif(__import__("shutil").which("readelf") is None or __import__("shutil").which("nm") is None,
                    reason="needs GNU readelf and nm (Linux binutils)")
def test_native_exports_consistent_shape_across_readelf_nm_and_fallback(monkeypatch):
    fixture = Path(__file__).parent / "fixtures" / "libjni_fixture.so"
    h = NativeHandler()
    expected_keys = {"name", "type", "size", "bind"}

    readelf_out = subprocess.run(["readelf", "--dyn-syms", "--wide", str(fixture)],
                                 capture_output=True, text=True, check=True).stdout
    rows_re = h._parse_readelf(readelf_out)
    assert rows_re and all(set(r) == expected_keys for r in rows_re)

    nm_out = subprocess.run(["nm", "--dynamic", "--defined-only", "-S", str(fixture)],
                            capture_output=True, text=True, check=True).stdout
    rows_nm = h._parse_nm(nm_out)
    assert rows_nm and all(set(r) == expected_keys for r in rows_nm), rows_nm[:3]
    assert {r["type"] for r in rows_nm} <= {"FUNC", "OBJECT", "IFUNC"}
    # Same real exports from the fixture via readelf and nm agree on names and types
    assert {(r["name"], r["type"]) for r in rows_re} == {(r["name"], r["type"]) for r in rows_nm}

    # Force pure-Python fallback in _get_exports
    monkeypatch.setattr(native, "_check", lambda name: False)
    rows_py = NativeHandler()._get_exports(fixture)
    assert rows_py and all(set(r) == expected_keys for r in rows_py), rows_py[:3]
    assert {(r["name"], r["type"]) for r in rows_py} == {(r["name"], r["type"]) for r in rows_re}


# ── DYN18: duplicate library entry names refused, not overwritten ─────────────

def test_duplicate_lib_entries_refused_not_silently_dropped(tmp_path):
    so_bytes = Path(__file__).parent.joinpath("fixtures/libjni_fixture.so").read_bytes()
    apk = tmp_path / "dup.apk"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("lib/arm64-v8a/libdup.so", so_bytes)
            zf.writestr("lib/arm64-v8a/libdup.so", so_bytes + b"\x00" * 32)
    for tool_name in ("native_strings", "native_exports"):
        out = getattr(NativeHandler(), tool_name)({"apk_path": str(apk)})
        assert out["status"] == "error" and "libdup.so" in out["error"], (tool_name, out)


# ── DYN19/20: native_disasm bounded by n_instructions (no pif) and VA wording ──

def test_native_disasm_asm_does_not_append_pif(tmp_path, monkeypatch):
    so = tmp_path / "lib.so"
    so.write_bytes(b"\x7fELF")
    seen = []
    monkeypatch.setattr(native, "_check", lambda name: name == "r2")
    monkeypatch.setattr(native, "find_cli", lambda name: "/usr/bin/r2")

    def fake_run(cmd, **kw):
        seen.append(cmd)
        return SimpleNamespace(returncode=0, stdout="0x1 mov x0, 0", stderr="")

    monkeypatch.setattr(native.subprocess, "run", fake_run)
    out = NativeHandler().native_disasm({"so_path": str(so), "target": "0x1000", "n_instructions": 2})
    assert out["status"] == "ok", out
    cmds = seen[0][seen[0].index("-c") + 1]
    assert "pif" not in cmds and "pd 2" in cmds and cmds.endswith(";"), cmds

    bad = NativeHandler().native_disasm({"so_path": str(so), "target": "bad;target"})
    assert bad["status"] == "error" and "virtual address" in bad["error"]


# ── DYN21: il2cpp_dump unique staging and move errors are clean dicts ─────────

def test_il2cpp_dump_unique_staging_and_clean_move_errors(tmp_path, monkeypatch):
    apk = tmp_path / "il2cpp.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", b"metadata")
        zf.writestr("lib/arm64-v8a/libil2cpp.so", b"so-bytes")
    out_dir = tmp_path / "dump_out"
    pre_staging = Path(str(out_dir) + ".staging")
    pre_staging.mkdir(parents=True)
    (pre_staging / "sentinel.txt").write_text("keep me")

    monkeypatch.setattr(native, "_il2cpp_dumper_command", lambda: (["/fake/dotnet"], None))

    def fake_dumper(cmd, **kw):
        cwd = Path(kw["cwd"])
        (cwd / "dump.cs").write_text("// dump.cs generated")
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(native.subprocess, "run", fake_dumper)
    out = NativeHandler().il2cpp_dump({"apk_path": str(apk), "output_dir": str(out_dir)})
    assert out["status"] == "ok", out
    assert (pre_staging / "sentinel.txt").read_text() == "keep me", "pre-existing .staging dir was touched"
    leftovers = list(tmp_path.glob("dump_out.staging-*"))
    assert leftovers == [], f"staging temp dirs left behind: {leftovers}"

    def fail_move(*a, **k):
        raise OSError("disk full on move")

    monkeypatch.setattr(native.shutil, "move", fail_move)
    out2 = NativeHandler().il2cpp_dump({"apk_path": str(apk), "output_dir": str(tmp_path / "dump_out2")})
    assert isinstance(out2, dict) and out2["status"] == "error" and "disk full" in out2["error"], out2
    assert list(tmp_path.glob("dump_out2.staging-*")) == []


# ── DYN22: elf_checksec canary/fortify from dynsym, not .rodata strings ────────

def test_elf_checksec_ignores_rodata_decoy_strings(tmp_path):
    decoy = b"__stack_chk_fail\x00__memcpy_chk\x00"
    blob = _elf64_with_dynsym(["malloc", "printf"], extra_blob=decoy)
    p = tmp_path / "decoy.so"
    p.write_bytes(blob)
    out = SoSecHandler().elf_checksec({"so_path": str(p)})["output"]
    assert out["features"]["canary"]["value"] is False, out["features"]["canary"]
    assert out["features"]["fortify"]["value"] is False, out["features"]["fortify"]


@pytest.mark.skipif(__import__("shutil").which("gcc") is None or not __import__("sys").platform.startswith("linux"),
                    reason="needs a gcc that builds ELF (on macOS gcc is clang and builds Mach-O)")
def test_elf_checksec_real_gcc_canary_fortify_and_string_decoy(tmp_path):
    src = tmp_path / "p.c"
    src.write_text(
        '#include <string.h>\n'
        'const char msg[] = "__stack_chk_fail __memcpy_chk";\n'
        'void f(char *d, const char *s) { char b[32]; strcpy(b, s); memcpy(d, s, 8); }\n')
    good = tmp_path / "good.so"
    bad = tmp_path / "decoy_str.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong",
                    str(src), "-o", str(good)], check=True, capture_output=True)
    subprocess.run(["gcc", "-shared", "-fPIC", "-O0", "-U_FORTIFY_SOURCE", "-fno-stack-protector",
                    str(src), "-o", str(bad)], check=True, capture_output=True)
    f_good = SoSecHandler().elf_checksec({"so_path": str(good)})["output"]["features"]
    f_bad = SoSecHandler().elf_checksec({"so_path": str(bad)})["output"]["features"]
    assert f_good["canary"]["value"] is True and f_good["fortify"]["value"] is True, f_good
    assert f_bad["canary"]["value"] is False and f_bad["fortify"]["value"] is False, f_bad


# ── DYN23: native_map_address refuses BSS VAs and past-EOF offsets ────────────

def test_native_map_address_bss_and_past_eof_errors():
    fixture = Path(__file__).parent / "fixtures" / "libjni_fixture.so"
    h = SoSecHandler()
    bss = h.native_map_address({"so_path": str(fixture), "address": "0x2e00", "address_kind": "va"})
    assert bss["status"] == "error" and "BSS" in bss["error"], bss

    ok = h.native_map_address({"so_path": str(fixture), "address": "0x1ad0", "address_kind": "va"})
    assert ok["status"] == "ok" and ok["output"]["file_offset"] == "0xad0", ok

    past = h.native_map_address({"so_path": str(fixture), "address": str(fixture.stat().st_size + 16),
                                 "address_kind": "file_offset"})
    assert past["status"] == "error", past


# ── DYN24: native_patch_string caps sites while keeping total occurrences ─────

def test_native_patch_string_sites_capped_honest_total(tmp_path, monkeypatch):
    so = tmp_path / "libstr.so"
    so.write_bytes(b"MARK" * 30)
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "5")
    out = SoSecHandler().native_patch_string({
        "so_path": str(so), "expected_text": "MARK", "replacement_text": "NEW", "output_path": str(tmp_path / "out.so"),
    })
    assert out["status"] == "ok", out
    body = out["output"]
    assert body["occurrences"] == 30 and len(body["sites"]) == 5 and body.get("shown") == 5
    assert body.get("truncated") is True and body.get("hint")


# ── DYN25/26: native_patch_instructions alignment & Thumb branches & thumb arg ─

def _instruction_so(tmp_path: Path, machine: int = 183):
    code = b"\x1f\x20\x03\xd5" * 32  # 128 bytes of NOPs
    blob = _elf64_phdr([(1, 5, code)], machine=machine)
    p = tmp_path / "libinsn.so"
    p.write_bytes(blob)
    segs = SoSecHandler()._program_headers(blob)
    seg = next(s for s in segs if s["type"] == 1)
    return p, seg["vaddr"]


def test_aarch64_patch_instructions_rejects_half_nop_and_unaligned(tmp_path):
    pytest.importorskip("keystone")
    h = SoSecHandler()
    so, va = _instruction_so(tmp_path, machine=183)
    data = so.read_bytes()
    seg = next(s for s in h._program_headers(data) if s["type"] == 1)
    fo = seg["offset"]
    orig = so.read_bytes()

    r1 = h.native_patch_instructions({
        "so_path": str(so), "address": hex(va), "expected_hex": data[fo:fo + 6].hex(),
        "replacement_assembly": "mov x0, #1",
    })
    assert r1["status"] == "error" and so.read_bytes() == orig and not Path(str(so) + ".bak").exists(), r1

    r2 = h.native_patch_instructions({
        "so_path": str(so), "address": hex(va + 2), "expected_hex": data[fo:fo + 4].hex(), "replacement_assembly": "nop",
    })
    assert r2["status"] == "error" and so.read_bytes() == orig, r2

    # Valid whole-block patch still works and pads a full 4-byte NOP
    r3 = h.native_patch_instructions({
        "so_path": str(so), "address": hex(va), "expected_hex": data[fo:fo + 8].hex(), "replacement_assembly": "mov x0, #1",
    })
    assert r3["status"] == "ok", r3
    assert r3["output"]["after_hex"].endswith("1f2003d5"), r3["output"]


def test_thumb_branch_and_explicit_thumb_mode(tmp_path):
    ks = pytest.importorskip("keystone")

    h = SoSecHandler()
    so, va = _instruction_so(tmp_path, machine=40)
    expected_seg = next(s for s in SoSecHandler()._program_headers(so.read_bytes()) if s["type"] == 1)
    data = so.read_bytes()
    # Thumb patch at an ODD VA on an ARM32 file
    odd_va = va + 1
    effective = va
    exp_hex = data[expected_seg["offset"]:expected_seg["offset"] + 2].hex()
    k = ks.Ks(ks.KS_ARCH_ARM, ks.KS_MODE_THUMB)
    enc, _ = k.asm(f"b {effective + 8}", addr=effective)
    want_hex = bytes(bytearray(enc)).hex()

    out = h.native_patch_instructions({
        "so_path": str(so), "address": hex(odd_va), "expected_hex": exp_hex,
        "replacement_assembly": f"b {effective + 8}", "output_path": str(tmp_path / "thumb_odd.so"),
    })
    assert out["status"] == "ok", out
    assert out["output"]["after_hex"].startswith(want_hex), out["output"]

    # Explicit thumb=True at an EVEN address uses Thumb (2-byte mov r0, r2), not ARM mode
    exp_hex4 = data[expected_seg["offset"]:expected_seg["offset"] + 4].hex()
    out2 = h.native_patch_instructions({
        "so_path": str(so), "address": hex(va), "expected_hex": exp_hex4, "thumb": True,
        "replacement_assembly": "mov r0, r2", "output_path": str(tmp_path / "thumb_even.so"),
    })
    assert out2["status"] == "ok" and out2["output"]["after_hex"] == "104600bf", out2
    out3 = h.native_patch_instructions({
        "so_path": str(so), "address": hex(va), "expected_hex": exp_hex4, "thumb": True,
        "replacement_assembly": "mov r0, r2\nmov r3, r4", "output_path": str(tmp_path / "thumb_even2.so"),
    })
    assert out3["status"] == "ok" and out3["output"]["after_hex"].startswith("1046") and out3["output"].get("thumb") is True, out3

    # Guard schema/bool check
    guard.validate("native_patch_instructions", {"thumb": True})
    with pytest.raises(guard.GuardError):
        guard.validate("native_patch_instructions", {"thumb": "yes"})


# ── DYN27: rop_gadgets handles ARM64 retaa/retab terminators ──────────────────

def test_rop_gadgets_finds_retaa_and_does_not_splice_across_it(tmp_path):
    pytest.importorskip("capstone")
    retaa = bytes.fromhex("FF0B5FD6")
    retab = bytes.fromhex("FF0F5FD6")
    mov01 = bytes.fromhex("E00301AA")  # mov x0, x1
    mov23 = bytes.fromhex("E20302AA")  # mov x2, x3
    ret = bytes.fromhex("C0035FD6")
    text = mov23 + ret + mov01 + retaa + mov01 + retab
    blob = _elf64([(".text", text, 0x1000, 0x4)])
    so = tmp_path / "pac.so"
    so.write_bytes(blob)
    out = SoSecHandler().rop_gadgets({"so_path": str(so)})["output"]
    gadgets = [g["gadget"] for g in out["gadgets"]]
    assert any(g.endswith("retaa") and "mov x0" in g for g in gadgets), gadgets
    assert any(g.endswith("retab") and "mov x0" in g for g in gadgets), gadgets
    assert not any("ret; mov x0, x1; retaa" in g for g in gadgets), gadgets


# ── DYN28: so_xrefs finds decimal-immediate branch targets (#8) ───────────────

def test_so_xrefs_finds_decimal_branch_target(tmp_path):
    pytest.importorskip("capstone")
    b_to_8 = (0x14000000 | (8 // 4)).to_bytes(4, "little")  # b #8 at address 0 -> capstone prints '#8'
    text = b_to_8 + b"\x00" * 4 + bytes.fromhex("C0035FD6")  # target at 0x8 is RET
    blob = _elf64([(".text", text, 0, 0x4)])
    so = tmp_path / "branches.so"
    so.write_bytes(blob)
    out = SoSecHandler().so_xrefs({"so_path": str(so), "address": "8"})
    assert out["status"] == "ok", out
    branches = [r for r in out["output"]["refs"] if r["kind"] == "branch"]
    assert any(r["address"] == 0 for r in branches), out


# ── DYN29: rasp fopen templates return NULL, not a misleading open file ───────

@pytest.mark.skipif(__import__("shutil").which("node") is None, reason="node not installed")
def test_rasp_fopen_templates_return_null_for_frida_paths_only(tmp_path):
    templates = [s for per in rasp._BYPASS_SCRIPTS.values() for k, s in per.items() if k == "frida_detection"]
    assert len(templates) == 3
    harness = r"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync(process.argv[2], 'utf8');
let captured = null;
const sandbox = {
    Process: { getModuleByName: (name) => ({ getExportByName: (fn) => ({ name: fn }) }) },
    Interceptor: { attach: (target, hooks) => { captured = hooks; } },
    ptr: (v) => ({ isNull: () => v === 0, val: v }),
    console: { log: () => {} },
};
vm.createContext(sandbox);
vm.runInContext(code, sandbox);
if (!captured) { console.log(JSON.stringify({error: 'no Interceptor.attach'})); process.exit(2); }
function run(pathVal, isNullArg) {
    const ctx = {};
    const replaced = [];
    const arg0 = {
        isNull: () => !!isNullArg,
        readUtf8String: () => { if (isNullArg) throw new Error('null read'); return pathVal; },
    };
    const retval = { isNull: () => false, replace: (p) => replaced.push(p.val) };
    captured.onEnter.call(ctx, [arg0]);
    if (captured.onLeave) captured.onLeave.call(ctx, retval);
    return replaced;
}
const out = {
    frida: run('/data/local/tmp/frida-server', false),
    normal: run('/system/etc/hosts', false),
    nullArg: run(null, true),
};
console.log(JSON.stringify(out));
"""
    for i, tpl in enumerate(templates):
        f = tmp_path / f"tpl-{i}.js"
        f.write_text(tpl, encoding="utf-8")
        chk = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True)
        assert chk.returncode == 0, chk.stderr
        runner = tmp_path / "runner.js"
        runner.write_text(harness, encoding="utf-8")
        proc = subprocess.run(["node", str(runner), str(f)], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, proc.stderr
        res = json.loads(proc.stdout.strip())
        assert res["frida"] == [0], f"template {i} did not replace frida fopen retval with NULL: {res}"
        assert res["normal"] == [], f"template {i} touched non-frida fopen retval: {res}"
        assert res["nullArg"] == [], f"template {i} failed on null args[0]: {res}"
