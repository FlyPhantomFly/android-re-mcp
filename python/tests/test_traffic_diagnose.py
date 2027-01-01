"""traffic_diagnose: the read-only capture-path check.

adb, openssl and the host socket probe are faked; the device outputs come
from fixtures/traffic (real captures, see PROVENANCE.md there). Covers every
argument (serial, port, pem_path), each check's pass/fail/skip branches, and
that no call changes device state.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from android_re_mcp.guard import GuardError, validate
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import network as network_mod
from android_re_mcp.handlers.network import NetworkHandler

FIX = Path(__file__).parent / "fixtures" / "traffic"
TCP = (FIX / "proc_net_tcp.txt").read_text()
TCP6 = (FIX / "proc_net_tcp6.txt").read_text()
REVERSE = (FIX / "adb_reverse_list.txt").read_text()
CONN_WIFI = (FIX / "dumpsys_connectivity_wifi.txt").read_text()
CA_A = (FIX / "test_ca_a.pem").read_bytes()
CA_B = (FIX / "test_ca_b.pem").read_bytes()
CA_HASH = "436864d2"
APEX = "/apex/com.android.conscrypt/cacerts"
SYSTEM = "/system/etc/security/cacerts"
MODULE = "/data/adb/modules/mitm-ca-system"
# what a missing file printed on the phone
NO_SUCH = "No such file or directory"

# Every device command traffic_diagnose may run; anything else (settings
# put, reverse tcp:, rm, push, reboot) would change state.
READ_ONLY_PREFIXES = (
    "getprop ro.build.version.sdk", "settings get global http_proxy", "cat /proc/net/tcp",
    "cmd package list packages --uid ", "ls /", "cat /apex/", "cat /system/",
    "su -c 'ls ", "dumpsys connectivity",
)


class FakeDevice:
    def __init__(self, *, sdk="36", http_proxy=":0", reverse="\n", tcp=TCP, tcp6=TCP6,
                 packages=None, store=None, staged=False, conn=CONN_WIFI, shell_rc=0):
        self.calls: list[tuple[tuple, str]] = []
        self.sdk, self.http_proxy, self.reverse = sdk, http_proxy, reverse
        self.tcp, self.tcp6, self.conn = tcp, tcp6, conn
        self.packages = packages or {}
        self.store = store if store is not None else {}
        self.staged = staged
        self.shell_rc = shell_rc

    @staticmethod
    def ok(out=""):
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    def __call__(self, *args, serial=None, timeout=None):  # noqa: ARG002
        self.calls.append((args, serial))
        if args[:2] == ("reverse", "--list"):
            return self.ok(self.reverse)
        assert args[0] == "shell" and len(args) == 2, args
        cmd = args[1]
        if self.shell_rc:
            return SimpleNamespace(returncode=self.shell_rc, stdout="",
                                   stderr="adb: device 'x' not found")
        if cmd == "getprop ro.build.version.sdk":
            return self.ok(self.sdk + "\n")
        if cmd == "settings get global http_proxy":
            return self.ok(self.http_proxy + "\n")
        if cmd == "cat /proc/net/tcp":
            return self.ok(self.tcp)
        if cmd == "cat /proc/net/tcp6":
            return self.ok(self.tcp6)
        if cmd.startswith("cmd package list packages --uid "):
            uid = cmd.rsplit(" ", 1)[1]
            return self.ok(self.packages.get(uid, ""))
        for store in (APEX, SYSTEM):
            if cmd == f"ls {store}":
                names = list(self.store.get(store, {})) + ["00673b5b.0", "02265526.0"]
                return self.ok("\n".join(names) + "\n")
            if cmd.startswith(f"cat {store}/"):
                name = cmd.rsplit("/", 1)[1]
                if name in self.store.get(store, {}):
                    return self.ok(self.store[store][name].decode())
                return SimpleNamespace(returncode=1, stdout="", stderr=f"cat: {name}: {NO_SUCH}")
        if cmd == f"su -c 'ls {MODULE}/certs/{CA_HASH}.0'":
            if self.staged:
                return self.ok(f"{MODULE}/certs/{CA_HASH}.0\n")
            return SimpleNamespace(returncode=1, stdout="",
                                   stderr=f"ls: {MODULE}/certs/{CA_HASH}.0: {NO_SUCH}")
        if cmd == "dumpsys connectivity":
            return self.ok(self.conn)
        raise AssertionError(f"unexpected adb shell: {cmd}")

    def shell_commands(self):
        return [a[1] for a, _ in self.calls if a[0] == "shell"]


@pytest.fixture
def env(monkeypatch, tmp_path, isolated_env):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(network_mod, "find_cli", lambda name: f"/usr/bin/{name}")
    openssl_calls: list[list[str]] = []

    def fake_openssl(cmd, **kwargs):  # noqa: ARG001
        openssl_calls.append(list(cmd))
        assert "-subject_hash_old" in cmd
        return SimpleNamespace(returncode=0, stdout=CA_HASH + "\n", stderr="")

    monkeypatch.setattr(network_mod.subprocess, "run", fake_openssl)
    ports: dict[tuple[str, int], bool] = {}
    probed: list[tuple[str, int]] = []

    def fake_open(host, port, timeout=1.5):  # noqa: ARG001
        probed.append((host, port))
        if ports.get((host, port)):
            return True, ""
        return False, "[Errno 111] Connection refused"

    monkeypatch.setattr(network_mod, "_host_port_open", fake_open)
    pem = tmp_path / "ca.pem"
    pem.write_bytes(CA_A)
    return SimpleNamespace(pem=pem, ports=ports, probed=probed, openssl=openssl_calls,
                           tmp=tmp_path, monkeypatch=monkeypatch)


@pytest.fixture
def device(monkeypatch):
    def install(**kwargs):
        dev = FakeDevice(**kwargs)
        monkeypatch.setattr(device_mod, "_adb", dev)
        return dev

    return install


def run(**args):
    return NetworkHandler().traffic_diagnose(args)


def by_check(out):
    return {c["check"]: c for c in out["output"]["checks"]}


# ── parsers on the real captures ──────────────────────────────────────────


@pytest.mark.parametrize("value,expected", [
    (":0", None), ("null", None), ("", None),
    ("127.0.0.1:8080", ("127.0.0.1", 8080)),
    ("192.0.2.10:8888", ("192.0.2.10", 8888)),
    ("127.0.0.1:0", None), ("127.0.0.1:99999", None), ("127.0.0.1", None),
])
def test_parse_http_proxy(value, expected):
    assert network_mod._parse_http_proxy(value) == expected


def test_parse_reverse_list_reads_the_real_line():
    assert network_mod._parse_reverse_list(REVERSE) == {8080: "tcp:8080"}
    assert network_mod._parse_reverse_list("\n") == {}


def test_device_listeners_keep_loopback_and_wildcard_listen_sockets_only():
    found = network_mod._device_listeners(TCP, TCP6)
    assert found[0x27AC] == 10116        # 127.0.0.1:10156
    assert found[0x7A69] == 0            # 0.0.0.0:31337
    assert found[0x93CB] == 10118        # [::]:37835
    assert 0xC123 not in found           # state 06 (TIME_WAIT), not a listener


def test_pem_ders_reads_every_certificate_block():
    ders = network_mod._pem_ders(CA_A + CA_B)
    assert len(ders) == 2 and ders[0] != ders[1]
    assert network_mod._pem_ders(b"no pem here") == []


# ── proxy and route ───────────────────────────────────────────────────────


@pytest.mark.parametrize("raw", [":0", "null"])
def test_no_global_proxy_fails_and_suggests_reverse_plus_proxy(env, device, raw):
    dev = device(http_proxy=raw)
    out = run(pem_path=str(env.pem))
    assert out["status"] == "ok"
    o = out["output"]
    assert o["verdict"] == "not_ready" and o["proxy"] is None
    proxy = by_check(out)["proxy"]
    assert proxy["result"] == "fail"
    assert proxy["fix"] == ("adb reverse tcp:8080 tcp:8080, then "
                            "adb shell settings put global http_proxy 127.0.0.1:8080; apps that ignore the "
                            "proxy (Flutter, Cronet) need mitm_start mode wireguard or transparent instead")
    assert "route" not in by_check(out)
    assert not any(a[0] == "reverse" for a, _ in dev.calls)


def test_ready_when_reverse_listener_and_ca_all_pass(env, device):
    env.ports[("127.0.0.1", 8080)] = True
    dev = device(http_proxy="127.0.0.1:8080", reverse=REVERSE,
                 store={APEX: {f"{CA_HASH}.0": CA_A}})
    out = run(serial="emulator-5554", pem_path=str(env.pem))
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["verdict"] == "ready" and o["next_steps"] == []
    assert {c["check"]: c["result"] for c in o["checks"]} == {
        "device": "pass", "proxy": "pass", "route": "pass", "listener": "pass",
        "ca": "pass", "vpn": "pass"}
    assert o["route"] == {"kind": "adb_reverse", "device_port": 8080, "host_port": 8080}
    assert o["ca"]["store"] == APEX and o["ca"]["subject_hash_old"] == CA_HASH
    assert env.probed == [("127.0.0.1", 8080)]
    # serial reaches every adb call
    assert dev.calls and all(serial == "emulator-5554" for _, serial in dev.calls)


def test_closed_host_listener_fails(env, device):
    device(http_proxy="127.0.0.1:8080", reverse=REVERSE)
    out = run(pem_path=str(env.pem))
    listener = by_check(out)["listener"]
    assert listener["result"] == "fail" and "Connection refused" in listener["detail"]
    assert listener["fix"] == "start the proxy on host port 8080 (mitm_start port=8080)"
    assert out["output"]["verdict"] == "not_ready"


def test_port_names_the_host_proxy_and_a_reverse_elsewhere_warns(env, device):
    env.ports[("127.0.0.1", 8080)] = True
    device(http_proxy="127.0.0.1:8080", reverse=REVERSE)
    out = run(port=9000, pem_path=str(env.pem))
    listener = by_check(out)["listener"]
    assert listener["result"] == "warn"
    assert "expected on 9000" in listener["detail"]
    assert listener["fix"] == "adb reverse tcp:8080 tcp:9000"
    assert by_check(out)["proxy"]["result"] == "pass"


def test_running_mitmdump_port_is_the_default_expectation(env, device):
    env.ports[("127.0.0.1", 8080)] = True
    device(http_proxy="127.0.0.1:8080", reverse=REVERSE)
    handler = NetworkHandler()
    handler._mitm_proc = SimpleNamespace(
        poll=lambda: None,
        args=["mitmdump", "--listen-host", "127.0.0.1", "-p", "8081", "-w", "/x.mitm"])
    out = handler.traffic_diagnose({"pem_path": str(env.pem)})
    assert out["output"]["mitm_port"] == 8081
    listener = by_check(out)["listener"]
    assert listener["result"] == "warn" and "mitmdump listens on 8081" in listener["detail"]


def test_no_reverse_but_an_app_listens_on_the_device(env, device):
    dev = device(http_proxy="127.0.0.1:10156",
                 packages={"10116": "package:com.heytap.accessory uid:10116\n"})
    out = run(pem_path=str(env.pem))
    route = by_check(out)["route"]
    assert route["result"] == "pass" and "com.heytap.accessory" in route["detail"]
    assert out["output"]["route"] == {"kind": "on_device", "device_port": 10156, "uid": 10116,
                                      "packages": ["com.heytap.accessory"]}
    assert "listener" not in by_check(out) and env.probed == []
    assert "cmd package list packages --uid 10116" in dev.shell_commands()


def test_no_reverse_and_no_device_listener_fails(env, device):
    device(http_proxy="127.0.0.1:8080")
    out = run(pem_path=str(env.pem))
    route = by_check(out)["route"]
    assert route["result"] == "fail"
    assert route["fix"] == "adb reverse tcp:8080 tcp:8080"


def test_lan_proxy_address_that_refuses_warns(env, device):
    env.monkeypatch.setattr(network_mod, "_is_host_address", lambda host: False)
    device(http_proxy="192.0.2.10:8080")
    out = run(pem_path=str(env.pem))
    listener = by_check(out)["listener"]
    assert listener["result"] == "warn" and "another machine" in listener["detail"]
    assert env.probed == [("192.0.2.10", 8080)]
    assert out["output"]["route"]["kind"] == "network"


def test_lan_proxy_address_of_this_host_that_refuses_fails(env, device):
    env.monkeypatch.setattr(network_mod, "_is_host_address", lambda host: True)
    device(http_proxy="192.0.2.10:8080")
    out = run(pem_path=str(env.pem))
    assert by_check(out)["listener"]["result"] == "fail"


# ── CA ────────────────────────────────────────────────────────────────────


def test_same_subject_but_different_cert_is_a_stale_ca(env, device):
    device(store={APEX: {f"{CA_HASH}.0": CA_B}})
    out = run(pem_path=str(env.pem))
    ca = by_check(out)["ca"]
    assert ca["result"] == "fail" and "older CA" in ca["detail"]


def test_ca_staged_in_the_module_but_not_live_asks_for_a_reboot(env, device):
    device(staged=True)
    ca = by_check(run(pem_path=str(env.pem)))["ca"]
    assert ca["result"] == "fail" and "staged" in ca["detail"]
    assert "reboot" in ca["fix"]


def test_ca_absent_everywhere_points_at_mitm_install_ca(env, device):
    device()
    ca = by_check(run(pem_path=str(env.pem)))["ca"]
    assert ca["result"] == "fail" and ca["fix"] == "mitm_install_ca, then reboot"


def test_api_33_reads_the_system_store(env, device):
    dev = device(sdk="33", store={SYSTEM: {f"{CA_HASH}.0": CA_A}})
    out = run(pem_path=str(env.pem))
    assert by_check(out)["ca"]["result"] == "pass"
    assert out["output"]["ca"]["store"] == SYSTEM
    assert f"ls {SYSTEM}" in dev.shell_commands()


def test_default_ca_missing_is_a_skip_not_an_error(env, device):
    device()
    out = run()
    assert out["status"] == "ok"
    ca = by_check(out)["ca"]
    assert ca["result"] == "skip" and "mitm_start" in ca["detail"]
    assert env.openssl == []


def test_default_ca_is_read_from_the_server_home(env, device):
    mitm = env.tmp / "home" / ".mitmproxy"
    mitm.mkdir(parents=True)
    (mitm / "mitmproxy-ca-cert.pem").write_bytes(CA_A)
    device(store={APEX: {f"{CA_HASH}.0": CA_A}})
    out = run()
    assert by_check(out)["ca"]["result"] == "pass"
    assert out["output"]["ca"]["pem_path"] == str(mitm / "mitmproxy-ca-cert.pem")


def test_no_openssl_skips_the_ca_check(env, device):
    env.monkeypatch.setattr(network_mod, "find_cli", lambda name: None)
    device()
    ca = by_check(run(pem_path=str(env.pem)))["ca"]
    assert ca["result"] == "skip" and "openssl" in ca["detail"]


@pytest.mark.parametrize("content,needle", [
    (b"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n" + CA_A, "PRIVATE KEY"),
    (b"not a certificate\n", "no CERTIFICATE block"),
])
def test_bad_explicit_pem_is_an_error(env, device, content, needle):
    device()
    bad = env.tmp / "bad.pem"
    bad.write_bytes(content)
    out = run(pem_path=str(bad))
    assert out["status"] == "error" and out["reason"] == "invalid_argument"
    assert needle in out["error"]


def test_missing_explicit_pem_is_an_error(env, device):
    device()
    out = run(pem_path=str(env.tmp / "nope.pem"))
    assert out["status"] == "error" and "cannot read CA PEM" in out["error"]


# ── device, VPN, read-only ────────────────────────────────────────────────


def test_unreachable_device_is_an_error(env, device):
    device(shell_rc=1)
    out = run()
    assert out["status"] == "error" and out["reason"] == "device_unreachable"


def test_wifi_only_dump_reports_no_vpn(env, device):
    device()
    assert by_check(run(pem_path=str(env.pem)))["vpn"]["result"] == "pass"


def test_every_device_call_is_read_only(env, device):
    env.ports[("127.0.0.1", 8080)] = True
    runs = [
        dict(http_proxy="127.0.0.1:8080", reverse=REVERSE, store={APEX: {f"{CA_HASH}.0": CA_B}}),
        dict(http_proxy="127.0.0.1:10156", staged=True),
        dict(http_proxy="127.0.0.1:8080"),
    ]
    for kwargs in runs:
        dev = device(**kwargs)
        run(pem_path=str(env.pem))
        for args, _ in dev.calls:
            if args[0] == "reverse":
                assert args == ("reverse", "--list")
                continue
            assert args[1].startswith(READ_ONLY_PREFIXES), args


# ── guard ─────────────────────────────────────────────────────────────────


def test_guard_checks_port_and_pem_path():
    validate("traffic_diagnose", {"port": 8080, "pem_path": "/tmp/ca.pem"})
    for bad in ({"port": 0}, {"port": 70000}, {"port": "8080"}, {"pem_path": "-noout"},
                {"pem_path": "/x\x00y"}):
        with pytest.raises(GuardError):
            validate("traffic_diagnose", bad)


def test_cli_passthrough_names_this_file():
    import test_cli_passthrough
    assert "test_traffic_diagnose.py" in test_cli_passthrough.EXEMPT_ARGV["traffic_diagnose"]


@pytest.mark.parametrize("mode", ["wireguard", "transparent"])
def test_no_proxy_is_fine_when_the_running_proxy_needs_none(env, device, mode):
    """GAP-30: in wireguard or transparent mode the device proxy stays unset on purpose."""
    device(http_proxy=":0")
    handler = NetworkHandler()
    from android_re_mcp.handlers import mitmmodes
    argv = mitmmodes.mitmdump_argv("mitmdump", {"mode": mode, "package": "com.termux"}, 8080, "/c.mitm",
                                   Path("/k.json"))
    handler._mitm_proc = SimpleNamespace(poll=lambda: None, pid=1, args=argv)
    handler._mitm_mode, handler._mitm_port = mode, 8080
    checks = by_check(handler.traffic_diagnose({}))
    assert checks["proxy"]["result"] == "skip" and mode in checks["proxy"]["detail"]
    handler._mitm_proc = None  # nothing to stop


def test_the_proxy_fix_names_the_modes_for_proxy_unaware_apps(env, device):
    device(http_proxy=":0")
    assert "mode wireguard or transparent" in by_check(run())["proxy"]["fix"]
