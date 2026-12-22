"""Process and descriptor lifecycle regressions.

Covers the logcat start/stop state machine, the mitmdump stderr handle, and
the ELF string-table choice in native_exports. None of these need adb,
mitmdump or a real device: the subprocess layer is faked.
"""

from __future__ import annotations

import io
import struct
from types import SimpleNamespace

from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import network as network_mod
from android_re_mcp.handlers.device import DeviceHandler
from android_re_mcp.handlers.native import NativeHandler
from android_re_mcp.handlers.network import NetworkHandler


def _logcat_proc(output: str, alive: bool = True):
    return SimpleNamespace(
        stdout=io.StringIO(output),
        pid=4242,
        returncode=None if alive else 1,
        poll=(lambda: None) if alive else (lambda: 1),
        terminate=lambda: None,
        wait=lambda timeout=None: 0,
        kill=lambda: None,
    )


def _patch_adb(monkeypatch, procs):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
    monkeypatch.setattr(device_mod.time, "sleep", lambda seconds: None)
    queue_of_procs = list(procs)
    monkeypatch.setattr(device_mod.subprocess, "Popen", lambda cmd, **kw: queue_of_procs.pop(0))


# ── adb_logcat_start ─────────────────────────────────────────────────────


def test_logcat_start_reports_an_adb_that_dies_immediately(monkeypatch):
    _patch_adb(monkeypatch, [_logcat_proc("error: no devices/emulators found\n", alive=False)])
    h = DeviceHandler()
    out = h.adb_logcat_start({})
    assert out["status"] == "error"
    assert "no devices/emulators found" in out["error"]
    assert h._logcat_running is False
    assert h._logcat_proc is None


def test_logcat_start_can_be_retried_after_a_failed_start(monkeypatch):
    _patch_adb(monkeypatch, [_logcat_proc("error: device offline\n", alive=False), _logcat_proc("")])
    h = DeviceHandler()
    assert h.adb_logcat_start({})["status"] == "error"
    again = h.adb_logcat_start({})
    assert again["status"] == "ok"
    assert again["output"].get("logcat_started") is True


def test_logcat_filter_becomes_multiple_argv_elements(monkeypatch):
    """A multi-spec filter inside ONE argv element silently matched nothing
    (verified live on the device); adb needs each spec as its own element."""
    seen = {}

    def popen(cmd, **kwargs):
        seen["cmd"] = cmd
        return _logcat_proc("")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
    monkeypatch.setattr(device_mod.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(device_mod.subprocess, "Popen", popen)
    h = DeviceHandler()
    out = h.adb_logcat_start({"filter": "ActivityManager:I MyApp:D *:S"})
    assert out["status"] == "ok"
    tail = seen["cmd"][seen["cmd"].index("logcat") + 1:]
    assert tail == ["ActivityManager:I", "MyApp:D", "*:S"], tail


def test_logcat_single_spec_stays_one_element(monkeypatch):
    seen = {}

    def popen(cmd, **kwargs):
        seen["cmd"] = cmd
        return _logcat_proc("")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
    monkeypatch.setattr(device_mod.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(device_mod.subprocess, "Popen", popen)
    h = DeviceHandler()
    assert h.adb_logcat_start({"filter": "*:V"})["status"] == "ok"
    tail = seen["cmd"][seen["cmd"].index("logcat") + 1:]
    assert tail == ["*:V"], tail


def test_logcat_start_merges_stderr_into_the_captured_stream(monkeypatch):
    seen = {}

    def popen(cmd, **kwargs):
        seen.update(kwargs)
        return _logcat_proc("")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
    monkeypatch.setattr(device_mod.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(device_mod.subprocess, "Popen", popen)
    DeviceHandler().adb_logcat_start({})
    # an unread stderr pipe could fill up and stall adb
    assert seen["stderr"] == device_mod.subprocess.STDOUT
    assert seen["errors"] == "replace", "one invalid UTF-8 byte must not kill the reader"


def test_logcat_reader_failure_clears_the_running_flag(monkeypatch):
    class BadStream:
        def __iter__(self):
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    proc = _logcat_proc("")
    proc.stdout = BadStream()
    _patch_adb(monkeypatch, [proc])
    h = DeviceHandler()
    assert h.adb_logcat_start({})["status"] == "ok"
    h._logcat_thread.join(timeout=5)
    assert h._logcat_running is False, "a dead reader must not block the next start"


def test_logcat_reader_clears_the_running_flag_when_adb_exits(monkeypatch):
    _patch_adb(monkeypatch, [_logcat_proc("line one\nline two\n"), _logcat_proc("")])
    h = DeviceHandler()
    assert h.adb_logcat_start({})["status"] == "ok"
    h._logcat_thread.join(timeout=5)
    assert h._logcat_running is False  # EOF means the capture is over
    assert h.adb_logcat_read({"lines": 10})["output"]["lines"] == ["line one", "line two"]
    # a dead capture must not answer "already running" forever
    assert h.adb_logcat_start({})["output"].get("logcat_started") is True


def test_logcat_stop_reaps_the_child(monkeypatch):
    calls = []
    proc = _logcat_proc("")
    proc.terminate = lambda: calls.append("terminate")
    proc.wait = lambda timeout=None: calls.append("wait") or 0
    _patch_adb(monkeypatch, [proc])
    h = DeviceHandler()
    h.adb_logcat_start({})
    h.adb_logcat_stop({})
    assert calls == ["terminate", "wait"]
    assert h._logcat_proc is None


# ── mitm_start ───────────────────────────────────────────────────────────


def test_mitm_start_does_not_leak_the_stderr_handle(monkeypatch):
    seen = {}

    def popen(cmd, **kwargs):
        seen["stderr"] = kwargs["stderr"]
        assert not kwargs["stderr"].closed  # still open for the child to inherit
        return SimpleNamespace(pid=4242, poll=lambda: None)

    monkeypatch.setattr(network_mod, "_check_tool", lambda name: True)
    monkeypatch.setattr(network_mod.time, "sleep", lambda seconds: None)
    states = iter([False, True])  # free before the start, listening after it
    monkeypatch.setattr(network_mod, "_host_port_open", lambda *a, **k: (next(states), ""))
    monkeypatch.setattr(network_mod.subprocess, "Popen", popen)
    out = NetworkHandler().mitm_start({"port": 8080})
    assert out["status"] == "ok"
    assert seen["stderr"].closed  # the parent's copy is released once the child has started


# ── native_exports: string table selection ───────────────────────────────


def _elf64_with_decoy_strtab_first(path):
    """A tiny ELF64 whose first SHT_STRTAB is NOT the one .dynsym links to."""
    decoy = b"\0decoy\0"
    dynstr = b"\0real_fn\0"
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x1000, 8)
    header_size, sh_size = 64, 64
    off_decoy = header_size
    off_dynstr = off_decoy + len(decoy)
    off_dynsym = off_dynstr + len(dynstr)
    shoff = off_dynsym + len(dynsym)

    def sh(sh_type, offset, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", 0, sh_type, 0, 0, offset, size, link, 0, 1, entsize)

    sections = [
        b"\0" * sh_size,                                   # 0: SHN_UNDEF
        sh(3, off_decoy, len(decoy)),                      # 1: SHT_STRTAB (decoy, first)
        sh(3, off_dynstr, len(dynstr)),                    # 2: SHT_STRTAB (the real .dynstr)
        sh(11, off_dynsym, len(dynsym), link=2, entsize=24),  # 3: SHT_DYNSYM -> section 2
    ]
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr = ident + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, shoff, 0, 64, 0, 0, sh_size, len(sections), 0)
    assert len(ehdr) == header_size
    path.write_bytes(ehdr + decoy + dynstr + dynsym + b"".join(sections))


def test_native_exports_use_the_string_table_the_dynsym_links_to(tmp_path):
    so = tmp_path / "libdecoy.so"
    _elf64_with_decoy_strtab_first(so)
    names = [e["name"] for e in NativeHandler()._parse_elf_exports(so)]
    assert names == ["real_fn"]
