"""GAP-25: frida_server start/stop/status, against adb output captured on f982678d (fixtures/frida_server)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import frida_server as fs

FIX = Path(__file__).parent / "fixtures" / "frida_server"
SERIAL = "f982678d"
MSGSVC = "/data/local/tmp/msgsvc"


def _text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8", errors="surrogateescape")


class FakePhone:
    """adb as the phone answered it, with the state the commands change."""

    def __init__(self, *, running=False, forwarded=False, root_id="su_id.stdout"):
        self.running = running
        self.forwarded = forwarded
        self.root_id = root_id
        self.calls: list[tuple] = []

    def __call__(self, *args, serial=None, timeout=20):
        self.calls.append(args)
        out, err, rc = self.answer(args)
        return subprocess.CompletedProcess(["adb", *args], rc, out, err)

    def answer(self, args):
        if args == ("get-serialno",):
            return _text("get_serialno.stdout"), "", 0
        if args == ("forward", "--list"):
            return _text("forward_list_added.txt" if self.forwarded else "forward_list_idle.txt"), "", 0
        if args == ("forward", "tcp:31337", "tcp:31337"):
            self.forwarded = True
            return _text("forward_add.stdout"), "", 0
        if args == ("forward", "--remove", "tcp:31337"):
            self.forwarded = False
            return "", "", 0
        assert args[0] == "shell", args
        cmd = args[1]
        if cmd == "id":
            return _text("shell_id.stdout"), "", 0
        if cmd == "su -c id":
            return _text(self.root_id), "", 0
        if cmd == "su -c 'netstat -tlnp'":
            return _text("netstat_running.txt" if self.running else "netstat_idle.txt"), "", 0
        if cmd == f"su -c '{MSGSVC} --version'":
            return _text("version.stdout"), "", 0
        if cmd == "su -c '/data/local/tmp/msgsvc_missing --version'":
            return "", _text("missing_version.stderr"), 127
        if cmd == f"su -c '{MSGSVC} -l 127.0.0.1:31337 >/dev/null 2>&1 & echo $!'":
            self.running = True
            return _text("start.stdout"), "", 0
        if cmd == "su -c 'cat /proc/25323/cmdline'":
            if self.running:
                return (FIX / "cmdline.bin").read_bytes().decode("latin-1"), "", 0
            return "", _text("cmdline_gone.stderr"), 1
        if cmd == "su -c 'kill 25323'":
            if not self.running:
                return "", _text("kill_gone.stderr"), 1
            self.running = False
            return "", "", 0
        raise AssertionError(f"unexpected adb call {args}")


@pytest.fixture
def phone(monkeypatch):
    def make(**kw):
        fake = FakePhone(**kw)
        handler = fs.FridaServerHandler()
        monkeypatch.setattr(handler, "_adb", fake)
        monkeypatch.setattr(handler, "_host_frida_version", lambda: "17.32.1")
        monkeypatch.setattr(handler, "_frida_answers", lambda port: (fake.running and fake.forwarded, None))
        monkeypatch.setattr(handler, "_sleep", lambda s: None)
        monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
        return handler, fake
    return make


def _starts(fake):
    return [c for c in fake.calls if c[0] == "shell" and "echo $!" in c[1]]


def test_status_idle_reports_versions_and_changes_nothing(phone):
    handler, fake = phone()
    out = handler.frida_server({"action": "status", "serial": SERIAL})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["listening"] is False and o["listener"] is None
    assert o["server_version"] == "17.32.1" and o["host_frida_version"] == "17.32.1" and o["version_match"] is True
    assert o["port_forwarded"] is False and o["root"] is True
    assert {"serial": SERIAL, "local": "tcp:19810", "remote": "tcp:19810"} in o["forwards"]
    assert not _starts(fake) and not [c for c in fake.calls if c[0] == "forward" and c[1] != "--list"]


def test_start_then_stop_undoes_exactly_what_start_did(phone):
    handler, fake = phone()
    started = handler.frida_server({"action": "start", "serial": SERIAL})
    assert started["status"] == "ok", started
    o = started["output"]
    assert o["started"]["pid"] == 25323 and o["started"]["forward_added"] is True
    assert o["frida_answers"] is True and o["listening"] is True
    assert o["listener"] == {"address": "127.0.0.1:31337", "pid": 25323, "program": "msgsvc"}
    assert ("forward", "tcp:31337", "tcp:31337") in fake.calls

    stopped = handler.frida_server({"action": "stop", "serial": SERIAL})
    assert stopped["status"] == "ok", stopped
    s = stopped["output"]
    assert s["killed_pid"] == 25323 and s["exited"] is True and s["forward_removed"] is True
    assert s["listening"] is False and s["started_here"] is None
    assert ("shell", "su -c 'kill 25323'") in fake.calls
    removed = [c for c in fake.calls if c[:2] == ("forward", "--remove")]
    assert removed == [("forward", "--remove", "tcp:31337")]  # tcp:19810 untouched


def test_start_refuses_when_a_server_already_listens(phone):
    handler, fake = phone(running=True, forwarded=True)
    out = handler.frida_server({"action": "start", "serial": SERIAL})
    assert out["status"] == "error" and out["reason"] == "already_running", out
    assert out["output"]["listener"]["pid"] == 25323
    assert not _starts(fake)
    assert ("forward", "tcp:31337", "tcp:31337") not in fake.calls


def test_start_reports_a_missing_binary(phone):
    handler, fake = phone()
    out = handler.frida_server({"action": "start", "serial": SERIAL, "remote_path": "/data/local/tmp/msgsvc_missing"})
    assert out["status"] == "error" and out["reason"] == "server_missing", out
    assert "inaccessible or not found" in out["error"] and "frida_server_push" in out["hint"]
    assert not _starts(fake)


def test_version_mismatch_is_flagged_not_fatal(phone, monkeypatch):
    handler, fake = phone()
    monkeypatch.setattr(handler, "_host_frida_version", lambda: "17.32.3")
    status = handler.frida_server({"action": "status", "serial": SERIAL})["output"]
    assert status["version_match"] is False and "17.32.3" in status["version_note"]
    started = handler.frida_server({"action": "start", "serial": SERIAL})
    assert started["status"] == "ok" and started["output"]["version_match"] is False


def test_an_existing_forward_is_neither_added_nor_removed(phone):
    handler, fake = phone(forwarded=True)
    started = handler.frida_server({"action": "start", "serial": SERIAL})
    assert started["status"] == "ok", started
    assert started["output"]["started"]["forward_added"] is False
    assert ("forward", "tcp:31337", "tcp:31337") not in fake.calls
    stopped = handler.frida_server({"action": "stop", "serial": SERIAL})
    assert stopped["output"]["forward_removed"] is False
    assert not [c for c in fake.calls if c[:2] == ("forward", "--remove")]
    assert fake.forwarded is True


def test_stop_without_start_refuses_and_force_stops_the_listener(phone):
    handler, fake = phone(running=True, forwarded=True)
    out = handler.frida_server({"action": "stop", "serial": SERIAL})
    assert out["status"] == "error" and out["reason"] == "not_started_here", out
    assert ("shell", "su -c 'kill 25323'") not in fake.calls
    forced = handler.frida_server({"action": "stop", "serial": SERIAL, "force": True})
    assert forced["status"] == "ok", forced
    assert forced["output"]["killed_pid"] == 25323 and forced["output"]["forced"] is True
    # force never removes a forward it did not add
    assert not [c for c in fake.calls if c[:2] == ("forward", "--remove")]


def test_stop_does_not_kill_a_pid_that_no_longer_runs_the_server(phone):
    handler, fake = phone()
    assert handler.frida_server({"action": "start", "serial": SERIAL})["status"] == "ok"
    fake.running = False  # the server exited on its own
    out = handler.frida_server({"action": "stop", "serial": SERIAL})
    assert out["status"] == "ok", out
    assert out["output"]["killed_pid"] is None and "no longer runs" in out["output"]["note"]
    assert ("shell", "su -c 'kill 25323'") not in fake.calls
    assert out["output"]["forward_removed"] is True


def test_parsers_read_the_captured_output():
    assert fs.parse_netstat_listener(_text("netstat_idle.txt"), 31337) is None
    assert fs.parse_netstat_listener(_text("netstat_running.txt"), 31337) == {
        "address": "127.0.0.1:31337", "pid": 25323, "program": "msgsvc"}
    assert fs.parse_netstat_listener(_text("netstat_running.txt"), 10162)["address"] == "[::]:10162"
    # toybox lists TIME_WAIT rows under -l too: the connection a stopped server leaves is not a listener
    assert "TIME_WAIT" in _text("netstat_time_wait.txt")
    assert fs.parse_netstat_listener(_text("netstat_time_wait.txt"), 31337) is None
    assert fs.parse_proc_net_tcp_listener(_text("proc_net_tcp_running.txt"), 31337) == {
        "address": "127.0.0.1:31337", "pid": None, "program": None}
    assert fs.parse_proc_net_tcp_listener(_text("proc_net_tcp_running.txt"), 6969)["address"] == "0.0.0.0:6969"
    assert fs.parse_proc_net_tcp_listener(_text("proc_net_tcp_running.txt"), 31338) is None
    assert fs.parse_forwards(_text("forward_list_added.txt")) == [
        {"serial": SERIAL, "local": "tcp:19810", "remote": "tcp:19810"},
        {"serial": SERIAL, "local": "tcp:31337", "remote": "tcp:31337"}]


@pytest.mark.parametrize("bad", [{"remote_path": "/data/local/tmp/../x"}, {"remote_path": "relative"},
                                 {"remote_path": "/data/x;reboot"}, {"port": 80}, {"port": 70000},
                                 {"force": "yes"}])
def test_guard_refuses_bad_arguments(bad):
    with pytest.raises(guard.GuardError):
        guard.validate("frida_server", {"action": "status", **bad})


class FakeEmulator:
    """emulator-5554 (AOSP userdebug, adbd unrooted): AOSP su refuses -c, so there is no root."""

    def __init__(self):
        self.calls: list[tuple] = []

    def __call__(self, *args, serial=None, timeout=20):
        self.calls.append(args)
        answers = {
            ("get-serialno",): (_text("emu_get_serialno.stdout"), "", 0),
            ("forward", "--list"): ("", "", 0),
            ("shell", "id"): (_text("emu_shell_id.stdout"), "", 0),
            ("shell", "su -c id"): ("", _text("emu_su_id.stderr"), 1),
            ("shell", "cat /proc/net/tcp /proc/net/tcp6"): (_text("emu_proc_net_tcp.txt"), "", 0),
            ("shell", f"{MSGSVC} --version"): ("", _text("emu_version.stderr"), 127),
        }
        if args not in answers:
            raise AssertionError(f"unexpected adb call {args}")
        out, err, rc = answers[args]
        return subprocess.CompletedProcess(["adb", *args], rc, out, err)


@pytest.fixture
def emulator(monkeypatch):
    fake = FakeEmulator()
    handler = fs.FridaServerHandler()
    monkeypatch.setattr(handler, "_adb", fake)
    monkeypatch.setattr(handler, "_host_frida_version", lambda: "17.32.1")
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    return handler, fake


def test_start_and_stop_refuse_without_root(emulator):
    handler, fake = emulator
    for action in ("start", "stop"):
        out = handler.frida_server({"action": action, "serial": "emulator-5554"})
        assert out["status"] == "error" and out["reason"] == "no_root", out
    assert not [c for c in fake.calls if c[0] == "shell" and ("echo $!" in c[1] or "kill" in c[1])]
    assert not [c for c in fake.calls if c[0] == "forward" and c[1] != "--list"]


def test_status_without_root_reads_proc_net_tcp(emulator):
    handler, fake = emulator
    out = handler.frida_server({"action": "status", "serial": "emulator-5554"})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["root"] is False and o["listening"] is False and o["server_missing"] is True
    assert o["server_version"] is None and o["version_match"] is None
    assert ("shell", "cat /proc/net/tcp /proc/net/tcp6") in fake.calls
    # the adb daemon's own tcp6 listener on 5555 is read from the same capture
    assert fs.parse_proc_net_tcp_listener(_text("emu_proc_net_tcp.txt"), 5555) is not None
