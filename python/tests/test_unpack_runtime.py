"""unpack_runtime: the carrier classifier ported from AndroidDecryptHub (its own cases first), the
count readers, the report, and the spawn sequence with a fake Frida device."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import threading
from types import SimpleNamespace
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers import dynamic as dyn
from android_re_mcp.handlers import runtime_dex as rd
from android_re_mcp.handlers.dynamic import DynamicHandler

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SCRIPTS = Path(__file__).resolve().parents[1] / "src" / "android_re_mcp" / "frida_scripts"

# ── AndroidDecryptHub's dex_artifact_shape.test.ts (the Chaoxing/SecNeo numbers) ──

def test_the_secneo_carrier_is_flagged_and_a_real_dex_from_the_same_target_is_not():
    carrier = rd.classify_dex(120_451_440, 17, 216)
    assert carrier["carrier"] is True and carrier["bytes_per_class"] == round(120_451_440 / 17)
    assert "carrier, not code" in carrier["reason"]
    real = rd.classify_dex(13_705_120, 9093, 64_912)
    assert real["carrier"] is False and real["bytes_per_class"] == round(13_705_120 / 9093) and real["classes"] == 9093


def test_a_dex_that_declares_no_classes_is_a_carrier():
    r = rd.classify_dex(4096, 0, 0)
    assert r["carrier"] is True and r["bytes_per_class"] == 0 and "no classes" in r["reason"]


def test_the_threshold_is_per_class_and_exclusive():
    at = rd.classify_dex(rd.CARRIER_BYTES_PER_CLASS * 100, 100, 100)
    assert at["bytes_per_class"] == rd.CARRIER_BYTES_PER_CLASS and at["carrier"] is False
    assert rd.classify_dex(rd.CARRIER_BYTES_PER_CLASS * 100 + 100, 100, 100)["carrier"] is True


def test_size_alone_does_not_decide_it():
    big = rd.classify_dex(100 * 1024 * 1024, 60_000, 70_000)
    assert big["carrier"] is False and big["bytes_per_class"] < rd.CARRIER_BYTES_PER_CLASS


def test_bytes_per_class_rounds_halves_up_like_math_round():
    assert rd.classify_dex(5, 2, None)["bytes_per_class"] == 3  # Python's round() would say 2


# ── count readers ───────────────────────────────────────────────────────────

def test_header_counts_read_a_standard_dex_and_skip_containers():
    data = (FIXTURES / "jni_fixture.dex").read_bytes()
    # dexfile-cli info on this fixture: DEX035, classes 2, methods 11
    assert rd.header_counts(data) == {"version": "DEX035", "classes": 2, "methods": 11}
    assert rd.header_counts((FIXTURES / "container041.dex").read_bytes()) is None
    assert rd.header_counts(b"not a dex" * 20) is None


def test_cli_counts_sum_a_containers_parts():
    # what dexfile-cli 0.8.4 info printed for the two fixtures
    flat = {"version": "DEX035", "target_api": 34, "container": False, "detected": "flat",
            "counts": {"classes": 2, "methods": 11, "fields": 0, "strings": 21}}
    container = {"container": True, "version": "DEX041", "part_count": 2, "parts": [
        {"label": "part0", "version": "DEX041", "container": True, "counts": {"classes": 1}},
        {"label": "part1", "version": "DEX041", "container": True, "counts": {"classes": 1}}]}
    assert rd.cli_counts(flat) == {"version": "DEX035", "classes": 2, "methods": 11}
    assert rd.cli_counts(container) == {"version": "DEX041", "classes": 2, "methods": None, "parts": 2}
    assert rd.cli_counts({"version": "DEX035"}) is None


# ── report ─────────────────────────────────────────────────────────────────

def _dex(classes: int, size: int = 0x70) -> bytes:
    data = bytearray(max(size, 0x70))
    data[:8] = b"dex\n035\x00"
    struct.pack_into("<I", data, 0x20, len(data))
    struct.pack_into("<I", data, 0x58, classes * 3)
    struct.pack_into("<I", data, 0x60, classes)
    return bytes(data)


def test_the_report_dedupes_by_sha256_and_flags_carriers(tmp_path, monkeypatch):
    monkeypatch.setattr("android_re_mcp.handlers.dex.DexHandler._run",
                        lambda self, tool, args: {"status": "missing_tool", "error": "dexfile-cli not found"})
    raw = tmp_path / "out" / "raw"
    raw.mkdir(parents=True)
    events = []
    for i, data in enumerate([_dex(5, 4096), _dex(5, 4096), _dex(0), _dex(2, 3 << 20)]):
        (raw / f"{i}.dex").write_bytes(data)
        events.append({"file": str(raw / f"{i}.dex"), "base": hex(0x1000 * (i + 1)), "size": len(data),
                       "location": "/data/app/x/base.apk", "magic": "dex035"})
    events[3]["truncated"] = True
    events.append({"base": "0x9000", "size": 64, "error": "access violation"})
    out = DynamicHandler._unpack_report("com.x", 1, tmp_path / "out", events, None, 5)
    assert out["dumped_events"] == 5 and out["unique"] == 3
    first, empty, big = out["dexes"]
    assert first["seen_at"] == ["0x1000", "0x2000"] and first["carrier"] is False and first["reader"] == "header"
    assert first["sha256"] == hashlib.sha256(_dex(5, 4096)).hexdigest() and Path(first["path"]).is_file()
    assert empty["carrier"] is True and empty["reason"] == "declares no classes"
    assert big["carrier"] is True and big["truncated"] is True
    assert out["real_count"] == 1 and out["carrier_count"] == 2 and out["truncated_count"] == 1
    assert out["failed"] == [{"base": "0x9000", "size": 64, "location": None, "error": "access violation"}]
    assert out["reader_missing"] == "dexfile-cli not found"
    assert not raw.exists() and sorted(p.name for p in (tmp_path / "out").iterdir()) == sorted(
        Path(d["path"]).name for d in out["dexes"])


def test_an_empty_report_says_what_to_try():
    out = DynamicHandler._unpack_report("com.x", 1, Path("/nonexistent"), [], "process-terminated", 5)
    assert out["unique"] == 0 and "wait_seconds" in out["hint"]
    assert out["detach_reason"] == "process-terminated" and "ended before" in out["warning"]


# ── the spawn sequence ─────────────────────────────────────────────────────

class _FakeScript:
    def __init__(self, device):
        self.device = device
        self.handler = None

    def on(self, _signal, handler):
        self.handler = handler

    def load(self):
        self.device.log.append("load")

    def post(self, message):
        self.device.log.append(("post", message["SEND_BYTES"], message["WRITE_FILES"]))
        if self.device.ack:
            self.handler({"type": "send", "payload": {"type": "dex_dump", "event": "config"}}, None)

    def unload(self):
        self.device.log.append("unload")

    def emit(self, payload, data):
        self.handler({"type": "send", "payload": payload}, data)


class _FakeSession:
    def __init__(self, device):
        self.device = device
        self.on_detached = None

    def on(self, _signal, cb):
        self.on_detached = cb

    def detach(self):
        self.device.log.append("detach")
        if self.on_detached:
            self.on_detached("application-requested")


class _FakeDevice:
    def __init__(self, ack=True, dexes=(), die=False):
        self.ack, self.dexes, self.die = ack, dexes, die
        self.log: list = []
        self.script = None
        self.session = None

    def spawn(self, argv):
        self.log.append(("spawn", argv[0]))
        return 4242

    def attach(self, pid):
        self.session = _FakeSession(self)
        return self.session

    def resume(self, pid):
        self.log.append("resume")
        for i, data in enumerate(self.dexes):
            self.script.emit({"type": "dex_dump", "event": "dumped", "size": len(data), "base": hex(0x7000 + i),
                              "magic": "dex035", "location": "/data/app/x/base.apk", "sent": len(data),
                              "truncated": False}, data)
        if self.die:
            threading.Timer(0.1, lambda: self.session.on_detached("process-terminated")).start()

    def kill(self, pid):
        self.log.append("kill")


@pytest.fixture
def fake_device(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_HOME", str(tmp_path))
    monkeypatch.setitem(sys.modules, "frida", SimpleNamespace(__version__="17.0.0"))  # CI installs no frida
    holder: dict = {}

    def install(device):
        holder["device"] = device
        monkeypatch.setattr(dyn, "_get_frida_device", lambda **kw: device)

        def agent(session, source):
            assert "SEND_BYTES" in source  # the dex_dump bundle
            device.script = _FakeScript(device)
            return device.script

        monkeypatch.setattr(dyn, "create_agent", agent)
        monkeypatch.setattr("android_re_mcp.handlers.dex.DexHandler._run",
                            lambda self, tool, args: {"status": "missing_tool", "error": "no jar"})
        return device

    return install


def test_the_app_resumes_only_after_dex_dump_took_its_config(fake_device):
    device = fake_device(_FakeDevice(dexes=[_dex(4), _dex(4)]))
    r = DynamicHandler().unpack_runtime({"package": "com.x", "wait_seconds": 3})
    assert r["status"] == "ok"
    assert device.log[:4] == [("spawn", "com.x"), "load", ("post", "true", "false"), "resume"]
    assert device.log[-2:] == ["unload", "detach"]
    out = r["output"]
    assert out["dumped_events"] == 2 and out["unique"] == 1 and out["dexes"][0]["seen_at"] == ["0x7000", "0x7001"]
    assert "detach_reason" not in out  # our own detach after the wait is not an early end


def test_no_config_ack_kills_the_spawned_app(fake_device, monkeypatch):
    device = fake_device(_FakeDevice(ack=False))
    monkeypatch.setattr(dyn, "_UNPACK_ACK_SECONDS", 0.05)
    r = DynamicHandler().unpack_runtime({"package": "com.x", "wait_seconds": 3})
    assert r["status"] == "error" and "acknowledge" in r["error"] and r["output"]["killed"] is True
    assert "kill" in device.log and "resume" not in device.log


def test_a_process_that_dies_ends_the_wait_and_is_reported(fake_device):
    fake_device(_FakeDevice(dexes=[_dex(3)], die=True))
    r = DynamicHandler().unpack_runtime({"package": "com.x", "wait_seconds": 30})
    assert r["status"] == "ok" and r["output"]["detach_reason"] == "process-terminated"
    assert r["output"]["unique"] == 1


def test_guard_checks_unpack_runtime(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "runtime-extra")
    for bad, message in (({}, "'package' is required"), ({"package": "a;b"}, "package name"),
                         ({"package": "a.b", "wait_seconds": 1}, "between 3"),
                         ({"package": "a.b", "max_dex_bytes": 10}, "between")):
        with pytest.raises(guard.GuardError, match=message):
            guard.validate("unpack_runtime", bad)
    assert guard.tool_group("unpack_runtime") == "runtime-extra"


# ── dex_dump's send mode, in the node harness ──────────────────────────────

NODE = find_cli("node")


@pytest.mark.skipif(not NODE, reason="needs node")
def test_dex_dump_sends_each_dex_once_and_writes_nothing_when_asked():
    program = r"""
const vm = require("vm"), fs = require("fs");
const dex = new Uint8Array(0x70); dex.set([0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00]);
new DataView(dex.buffer).setUint32(0x20, 0x70, true);
function ptr(a) {
    a = typeof a === "object" ? a.addr : Number(a);
    const inDex = (x) => x >= 0x7000 && x < 0x7070;
    return {addr: a, add: (n) => ptr(a + n), isNull: () => a === 0, toString: () => "0x" + a.toString(16),
        readByteArray(n) { if (!inDex(a)) throw new Error("access violation"); return dex.slice(a - 0x7000, a - 0x7000 + n).buffer; },
        readInt() { if (!inDex(a)) throw new Error("access violation"); return new DataView(dex.buffer).getInt32(a - 0x7000, true); },
        readU8() { throw new Error("access violation"); }, readPointer() { throw new Error("access violation"); },
        readCString: () => "com.x"};
}
const sent = [], attached = [], written = [];
let onConfig = null;
const mods = {
    "libdexfile.so": {enumerateExports: () => [{name: "_ZN3art13DexFileLoader10OpenCommonEPKhm", type: "function", address: ptr(0x100)}]},
    "libart.so": {enumerateExports: () => [], getExportByName: (n) => { throw new Error("no " + n); }},
    "libc.so": {getExportByName: (n) => n},
};
const ctx = {
    Java: {available: true, androidVersion: "16"}, console: {log() {}}, Date, String, JSON, Array, Uint8Array, Math, parseInt,
    send: (m, data) => sent.push([m, data ? new Uint8Array(data).length : null]), recv: (n, cb) => { onConfig = cb; }, ptr,
    Process: {pointerSize: 8, getModuleByName: (n) => mods[n]},
    Memory: {allocUtf8String: () => ptr(1), alloc: () => ptr(2)},
    NativeFunction: function (name) { return name === "fopen" ? () => ptr(3) : () => 1; },
    Interceptor: {attach: (addr, cb) => attached.push(cb)},
    File: function (path) { return {write: () => written.push(path), flush() {}, close() {}}; },
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
onConfig({payload: {SEND_BYTES: "true", WRITE_FILES: "false", MAX_BYTES: "64"}});
attached[0].onEnter([ptr(0x7000), ptr(0), ptr(0), ptr(0)]);
attached[0].onEnter([ptr(0x7000), ptr(0), ptr(0), ptr(0)]);   // the same dex opened again
process.stdout.write(JSON.stringify({sent, written}));
"""
    out = subprocess.run([NODE, "-e", program, "--", str(SCRIPTS / "src" / "dex_dump.js")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    assert result["written"] == []
    assert result["sent"][0] == [{"type": "dex_dump", "event": "config", "write_files": "false", "send_bytes": "true",
                                  "max_bytes": 64}, None]
    assert result["sent"][1:] == [[{"type": "dex_dump", "event": "dumped", "size": 112, "base": "0x7000",
                                    "magic": "dex035", "ext": "dex", "location": None, "sent": 64,
                                    "truncated": True}, 64]]
