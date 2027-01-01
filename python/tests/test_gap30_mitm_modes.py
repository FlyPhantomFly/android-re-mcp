"""GAP-30: mitm_start modes, host filters and rewrite rules, the transparent redirect, and mitm_replay.

Device output in fixtures/mitm_modes/ was captured from f982678d (PROVENANCE.md); the WireGuard config is compared with
what mitmdump 12.3.2 printed for the same key file. Tests that run mitmdump skip when it is not installed (CI installs
only .[dev]).
"""
from __future__ import annotations

import http.server
import shlex
import shutil
import subprocess
import threading
import urllib.request
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import mitmmodes, network
from android_re_mcp.handlers.network import NetworkHandler

FIX = Path(__file__).parent / "fixtures" / "mitm_modes"


def _section(name: str, command: str) -> str:
    """The output printed under '### <command>' in a captured device transcript."""
    text = (FIX / name).read_text()
    block = text.split(f"### {command}\n", 1)[1]
    return block.split("\n### ", 1)[0].split("rc=")[0]


# ── arguments and argv ──────────────────────────────────────────────────────

@pytest.mark.parametrize("args,needle", [
    ({"mode": "socks5"}, "'mode' must be one of"),
    ({"ignore_hosts": "example.com"}, "must be a list of strings"),
    ({"ignore_hosts": ["("]}, "is not a regular expression"),
    ({"ignore_hosts": ["a"], "allow_hosts": ["b"]}, "cannot be combined"),
    ({"modify_headers": ["/~q/X/1\n--set=x"]}, "on one line"),
    ({"modify_body": ["x"] * 33}, "at most 32"),
    ({"mode": "transparent"}, "device-extra"),
    ({"mode": "transparent", "package": "x; reboot"}, "package name"),
    ({"mode": "wireguard", "wireguard_port": 70000}, "port number"),
])
def test_bad_arguments_are_refused(args, needle):
    assert needle in mitmmodes.check_args(args)


def test_good_arguments_pass():
    assert mitmmodes.check_args({}) is None
    assert mitmmodes.check_args({"mode": "transparent", "package": "com.termux"}) is None
    assert mitmmodes.check_args({"mode": "wireguard", "allow_hosts": [r"api\.example\.com"]}) is None


def test_regular_argv():
    argv = mitmmodes.mitmdump_argv("mitmdump", {"ignore_hosts": ["^a$", "^b$"], "modify_headers": ["/~q/X/1"],
                                                "modify_body": ["/~s/false/true"]}, 8080, "/c.mitm", None)
    assert argv == ["mitmdump", "--listen-host", "127.0.0.1", "-p", "8080", "--ignore-hosts", "^a$",
                    "--ignore-hosts", "^b$", "--set", "modify_headers=/~q/X/1", "--set", "modify_body=/~s/false/true",
                    "-w", "/c.mitm"]


def test_wireguard_argv():
    argv = mitmmodes.mitmdump_argv("mitmdump", {"mode": "wireguard", "wireguard_port": 51999,
                                                "allow_hosts": ["x"]}, 8080, "/c.mitm", Path("/k.json"))
    assert argv == ["mitmdump", "--mode", "wireguard:/k.json@51999", "--allow-hosts", "x", "-w", "/c.mitm"]


def test_transparent_runs_the_regular_proxy():
    argv = mitmmodes.mitmdump_argv("mitmdump", {"mode": "transparent", "package": "com.termux"}, 8090, "/c", None)
    assert argv[:5] == ["mitmdump", "--listen-host", "127.0.0.1", "-p", "8090"] and "--mode" not in argv


def test_wireguard_config_matches_what_mitmdump_printed():
    pytest.importorskip("mitmproxy_rs")
    printed = (FIX / "wireguard_mitmdump_printed.txt").read_text().strip()
    cfg = mitmmodes.wireguard_client_config(FIX / "wireguard_keys.json", "10.0.0.6", 51997)
    assert cfg["config"] == printed


# ── transparent mode pieces, on real device output ──────────────────────────

def test_uid_lookup_takes_the_exact_package():
    listed = _section("device_pkg_uid.txt", "adb shell cmd package list packages -U com.termux")
    assert mitmmodes.parse_package_uid(listed, "com.termux") == 10336  # not com.termux.x11 (10339)
    assert mitmmodes.parse_package_uid(listed, "com.termux.x11") == 10339
    missing = _section("device_pkg_uid.txt", "adb shell cmd package list packages -U no.such.package")
    assert mitmmodes.parse_package_uid(missing, "no.such.package") is None


def test_redirect_rules_and_their_removal():
    rules = mitmmodes.redirect_rules(10336, 8080)
    assert [shlex.join(r) for r in rules] == [
        "iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner 10336 --dport 80 -j DNAT --to-destination 127.0.0.1:8080",
        "iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner 10336 --dport 443 -j DNAT --to-destination 127.0.0.1:8080",
        "ip6tables -A OUTPUT -p tcp -m owner --uid-owner 10336 --dport 80 -j DROP",
        "ip6tables -A OUTPUT -p tcp -m owner --uid-owner 10336 --dport 443 -j DROP",
        "iptables -A OUTPUT -p udp -m owner --uid-owner 10336 --dport 443 -j DROP",
        "ip6tables -A OUTPUT -p udp -m owner --uid-owner 10336 --dport 443 -j DROP",
    ]
    assert mitmmodes.delete_spec(rules[0])[3] == "-D" and "-A" not in mitmmodes.delete_spec(rules[0])


class FakeAdb:
    """Answers adb calls with output captured on f982678d; iptables commands listed in ``fail`` answer with the
    error text the phone's iptables printed."""

    def __init__(self, fail: tuple[str, ...] = ()):
        self.calls: list[tuple[str, ...]] = []
        self.fail = fail

    def __call__(self, *args, serial=None, timeout=None):
        self.calls.append(args)
        out, rc = "", 0
        if args[:1] == ("shell",) and args[1].startswith("cmd package list packages -U"):
            out = _section("device_pkg_uid.txt", "adb shell " + args[1])
        elif args == ("shell", "su -c id"):
            out = _section("device_su_id.txt", "adb shell su -c id")
        elif args == ("reverse", "--list"):
            out = ""  # `adb reverse --list` printed nothing (device_pkg_uid capture session)
        elif args[:1] == ("shell",) and args[1].startswith("su -c ") and any(f in args[1] for f in self.fail):
            out, rc = "iptables: No chain/target/match by that name.\n", 1
        return subprocess.CompletedProcess(list(args), rc, out, "")


def _plan(monkeypatch, fake):
    monkeypatch.setattr("android_re_mcp.handlers.device._adb", fake)
    monkeypatch.setattr("android_re_mcp.handlers.device._check_adb", lambda: True)
    h = NetworkHandler()
    return h, h._redirect_prepare({"package": "com.termux", "serial": "f982678d"}, 8080)


def test_transparent_adds_and_removes_exactly_its_rules(monkeypatch):
    fake = FakeAdb()
    h, plan = _plan(monkeypatch, fake)
    assert plan["uid"] == 10336
    applied = h._redirect_apply(plan)
    assert applied["adb_reverse"] == "tcp:8080" and len(applied["rules"]) == 6
    h._mitm_redirect = applied
    undo = h._redirect_undo()
    shells = [c[1] for c in fake.calls if c[0] == "shell" and "tables" in c[1]]
    adds = [s for s in shells if " -A " in s]
    deletes = [s for s in shells if " -D " in s]
    assert [d.replace(" -D ", " -A ") for d in deletes] == list(reversed(adds))
    assert ("reverse", "--remove", "tcp:8080") in fake.calls and undo["failed"] == []


def test_a_failing_rule_undoes_the_ones_before_it(monkeypatch):
    fake = FakeAdb(fail=("--dport 443 -j DNAT",))
    h, plan = _plan(monkeypatch, fake)
    res = h._redirect_apply(plan)
    assert res["reason"] == "iptables_failed" and "No chain/target/match" in res["error"]
    assert len(res["undone"]["removed"]) == 2  # the port-80 rule and the adb reverse
    assert h._mitm_redirect is None


def test_an_existing_reverse_is_left_alone(monkeypatch):
    fake = FakeAdb()
    h, plan = _plan(monkeypatch, fake)
    orig = fake.__call__

    def with_reverse(*args, serial=None, timeout=None):
        if args == ("reverse", "--list"):
            return subprocess.CompletedProcess(list(args), 0, "UsbFfs tcp:8080 tcp:8080\n", "")
        return orig(*args, serial=serial, timeout=timeout)
    monkeypatch.setattr("android_re_mcp.handlers.device._adb", with_reverse)
    applied = h._redirect_apply(plan)
    assert applied["adb_reverse"] is None  # not ours, so mitm_stop will not remove it


def test_uninstalled_package_and_no_root(monkeypatch):
    fake = FakeAdb()
    monkeypatch.setattr("android_re_mcp.handlers.device._adb", fake)
    monkeypatch.setattr("android_re_mcp.handlers.device._check_adb", lambda: True)
    assert NetworkHandler()._redirect_prepare({"package": "no.such.package"}, 8080)["reason"] == "package_not_found"

    def no_root(*args, serial=None, timeout=None):
        if args == ("shell", "su -c id"):
            return subprocess.CompletedProcess(list(args), 127, "", "/system/bin/sh: su: inaccessible or not found\n")
        return fake(*args, serial=serial, timeout=timeout)
    monkeypatch.setattr("android_re_mcp.handlers.device._adb", no_root)
    assert NetworkHandler()._redirect_prepare({"package": "com.termux"}, 8080)["reason"] == "needs_root"


def test_package_is_a_device_extra_property(monkeypatch):
    monkeypatch.setattr(guard, "enabled_groups", lambda: set())
    assert "package" not in guard._group_properties("mitm_start", {"mode": "transparent", "package": "com.termux"})
    monkeypatch.setattr(guard, "enabled_groups", lambda: {"device-extra"})
    assert guard._group_properties("mitm_start", {"package": "com.termux"})["package"] == "com.termux"


def test_transparent_without_the_group_is_refused_before_anything_runs(monkeypatch):
    monkeypatch.setattr(network, "_check_tool", lambda name: True)
    res = NetworkHandler().mitm_start({"mode": "transparent"})
    assert res["status"] == "error" and res["reason"] == "bad_argument" and "device-extra" in res["error"]


# ── replay and captures (need mitmproxy) ────────────────────────────────────

def test_read_flows_gives_index_and_id_on_a_real_capture():
    pytest.importorskip("mitmproxy")
    if not shutil.which("mitmdump") and not network._check_tool("mitmdump"):
        pytest.skip("mitmdump not installed")
    out = NetworkHandler().mitm_read_flows({"capture_path": str(FIX / "regular_ignore_modify.mitm")})["output"]
    # recorded with ignore_hosts ^example\.org(:443)?$ and modify_headers /~q/X-Gap30/yes: the ignored host left
    # no flow and the intercepted one carries the added header
    assert [(f["index"], f["url"], f["request_headers"].get("X-Gap30")) for f in out["flows"]] == \
        [(0, "https://example.com/", "yes")]
    assert len(out["flows"][0]["id"]) == 36


def test_replay_check_edits():
    assert "must be an HTTP method" in network._check_replay_edits({"method": "GET /"})
    assert "http(s) URL" in network._check_replay_edits({"url": "file:///etc/passwd"})
    assert "null (remove)" in network._check_replay_edits({"headers": {"X": 1}})
    assert "on one line" in network._check_replay_edits({"headers": {"X": "a\r\nInjected: 1"}})
    assert "not cookies" in network._check_replay_edits({"cookies": {}})
    assert network._check_replay_edits({"headers": {"X": None}, "query": {"q": "1"}, "body": ""}) is None


class _Echo(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        _Echo.seen.append((self.command, self.path, dict(self.headers), self.rfile.read(length).decode()))
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer

    def log_message(self, *a):
        pass


def test_replay_sends_the_edited_request(tmp_path, monkeypatch):
    pytest.importorskip("mitmproxy")
    if not network._check_tool("mitmdump"):
        pytest.skip("mitmdump not installed")
    monkeypatch.setenv("ANDROID_RE_MCP_HOME", str(tmp_path / "home"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{server.server_port}"
    h = NetworkHandler()
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    try:
        assert h.mitm_start({"port": port})["status"] == "ok"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}))
        opener.open(urllib.request.Request(f"{target}/api?id=1", data=b"a=1", headers={"X-Old": "1"}), timeout=10)
        cap = h.mitm_stop({})["output"]["capture_path"]
        _Echo.seen.clear()
        res = h.mitm_replay({"capture_path": cap, "index": 0, "edits": {
            "headers": {"X-Old": None, "X-New": "2"}, "query": {"id": "2"}, "body": "a=2"}})
        assert res["status"] == "ok", res
        method, path, headers, body = _Echo.seen[-1]
        assert (method, path, body) == ("POST", "/api?id=2", "a=2")
        assert headers.get("X-New") == "2" and "X-Old" not in headers
        assert res["output"]["replayed"]["response_code"] == 200 and Path(res["output"]["capture_path"]).is_file()
        assert h.mitm_replay({"capture_path": cap, "index": 5})["reason"] == "flow_not_found"
    finally:
        h.shutdown()
        server.shutdown()


def test_replay_takes_exactly_one_of_index_and_flow_id(monkeypatch):
    monkeypatch.setattr(network, "_check_tool", lambda name: True)
    cap = str(FIX / "regular_ignore_modify.mitm")
    for args in ({}, {"index": 0, "flow_id": "x"}):
        res = NetworkHandler().mitm_replay({"capture_path": cap, **args})
        assert res["reason"] == "bad_argument" and "exactly one" in res["error"]
    assert NetworkHandler().mitm_replay({"capture_path": cap, "index": -1})["reason"] == "bad_argument"


@pytest.mark.parametrize("capture,expected", [
    # transparent mode on f982678d: Termux's curl (uid 10336) redirected by iptables, header rewritten by the proxy
    ("transparent_termux.mitm", [("http://example.com/", 200, "live"), ("https://example.com/api?from=termux", 404, "live")]),
    # WireGuard mode on f982678d: the same curl through the WireGuard app's tunnel (other apps' flows filtered out)
    ("wireguard_termux.mitm", [("https://example.com/wg?from=termux", 404, None)]),
])
def test_captures_from_the_phone_read_back(capture, expected):
    pytest.importorskip("mitmproxy")
    out = NetworkHandler().mitm_read_flows({"capture_path": str(FIX / capture)})["output"]
    assert [(f["url"], f["response_code"], f["request_headers"].get("X-Gap30")) for f in out["flows"]] == expected
    assert all({k.lower(): v for k, v in f["request_headers"].items()}["user-agent"] == "curl/8.23.0"
               for f in out["flows"])
