"""WP5 tests: adb_transport actions, the adb_devices parser, serial/address
guard rules, and adb discovery — all hermetic with scripted adb output.
"""

from __future__ import annotations

import os
import stat

import pytest

from android_re_mcp import guard
from android_re_mcp.clitools import (
    AdbResolutionError,
    adb_resolution,
    find_cli,
)
from android_re_mcp.handlers import device as device_mod


@pytest.fixture()
def adb_script(monkeypatch, tmp_path):
    """A fake adb answering per-command from a dict and logging argv.

    Optional ``state_keys`` makes a response conditional on a marker file:
    ``state_keys={"devices": "devices_after"}`` answers with
    ``responses["devices"]`` until a command listed in ``touch_state`` ran
    (it touches the marker), then with ``responses["devices_after"]``.
    """
    log = tmp_path / "argv.log"
    marker = tmp_path / "state-marker"

    def install(responses: dict[str, str], *, rc: dict[str, int] | None = None,
                state_keys: dict[str, str] | None = None,
                touch_state: set[str] | None = None):
        if log.exists():
            log.unlink()
        rc_map = rc or {}
        state_map = state_keys or {}
        touch = touch_state or set()
        bin_dir = tmp_path / f"bin-{len(list(tmp_path.iterdir()))}"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        lines = [
            "#!/bin/sh",
            f'for a in "$@"; do printf \'%s\\n\' "$a" >> "{log}"; done',
            f'printf \'%s\\n\' __END__ >> "{log}"',
            "case \"$*\" in",
        ]
        for pattern, payload in responses.items():
            safe = pattern.replace('"', '\\"')
            code = rc_map.get(pattern, 0)
            if pattern in touch:
                lines.append(
                    f'  *"{safe}"*) printf x >> "{marker}"; '
                    f'printf \'%s\' "{payload}"; exit {code} ;;'
                )
                continue
            if pattern in state_map:
                after = responses[state_map[pattern]]
                lines.append(
                    f'  *"{safe}"*)\n'
                    f'    if [ -f "{marker}" ]; then printf \'%s\' "{after}"; '
                    f'else printf \'%s\' "{payload}"; fi\n'
                    f'    exit {code} ;;'
                )
                continue
            lines.append(
                f'  *"{safe}"*) printf \'%s\' "{payload}"; exit {code} ;;'
            )
        lines.append('  *) exit 0 ;;')
        lines.append("esac")
        adb.write_text("\n".join(lines) + "\n")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        return log

    return install


def _calls(log) -> list[list[str]]:
    if not log.exists():
        return []
    calls: list[list[str]] = []
    current: list[str] = []
    for line in log.read_text().splitlines():
        if line == "__END__":
            calls.append(current)
            current = []
        else:
            current.append(line)
    return calls


# ── WP5.2: adb_devices parser ────────────────────────────────────────────

DEVICES_OUTPUT = (
    "* daemon not running; starting now at tcp:5037\n"
    "* daemon started successfully\n"
    "List of devices attached\n"
    "f982678d               device usb:1-1 product:CPH2487 model:CPH2487 device:abc\n"
    "emulator-5554          offline transport_id:2\n"
    "adb-RF8M5082abc-xYz1Qa._adb-tls-connect._tcp device product:eos model:eos\n"
    "192.168.1.10:5555      unauthorized transport_id:3\n"
    "123ABCDEF              recovery usb:2-2\n"
)


def test_adb_devices_lists_every_state(adb_script):
    adb_script({"devices -l": DEVICES_OUTPUT})
    result = device_mod.DeviceHandler().adb_devices({})
    assert result["status"] == "ok"
    devices = result["output"]["devices"]
    states = {d["serial"]: d["state"] for d in devices}
    assert states["f982678d"] == "device"
    assert states["emulator-5554"] == "offline"  # offline is no longer dropped
    assert states["192.168.1.10:5555"] == "unauthorized"
    assert states["123ABCDEF"] == "recovery"
    mdns = next(d for d in devices if "._adb-tls-connect._tcp" in d["serial"])
    assert mdns["state"] == "device"
    assert mdns["model"] == "eos"  # key=value tail parsed
    assert result["output"]["count"] == 5


def test_adb_devices_daemon_notices_are_skipped(adb_script):
    adb_script({"devices -l": DEVICES_OUTPUT})
    result = device_mod.DeviceHandler().adb_devices({})
    serials = [d["serial"] for d in result["output"]["devices"]]
    assert not any("daemon" in s for s in serials)
    assert not any("List of devices" in s for s in serials)


# ── WP5.1: serial + address guard rules ─────────────────────────────────

@pytest.mark.parametrize("serial", [
    "f982678d",
    "192.168.1.10:5555",
    "emulator-5554",
    "adb-RF8M5082abc-xYz1Qa (2)._adb-tls-connect._tcp",
    "host:5037",
])
def test_guard_accepts_mdns_and_host_port_serials(serial):
    args = guard.validate("adb_shell", {"command": "x", "serial": serial})
    assert args["serial"] == serial


@pytest.mark.parametrize("serial", [
    " leading-space",
    "trailing-space ",
    "double  space",
    "bad\ttab",
    "x" * 101,
])
def test_guard_refuses_bad_serials(serial):
    with pytest.raises(guard.GuardError):
        guard.validate("adb_shell", {"command": "x", "serial": serial})


@pytest.mark.parametrize("address", [
    "192.168.1.10",
    "192.168.1.10:5555",
    "localhost:5555",
    "adb-abc._adb-tls-connect._tcp",
])
def test_guard_accepts_addresses(address):
    args = guard.validate("adb_transport", {"action": "connect", "address": address})
    assert args["address"] == address


@pytest.mark.parametrize("args", [
    {"action": "connect", "address": "-bad"},
    {"action": "connect", "address": "host:99999"},
    {"action": "connect", "address": "host:0"},
    {"action": "connect"},
    {"action": "disconnect"},
    {"action": "mdns", "address": "host"},
    {"action": "to_wifi", "address": "host"},
    {"action": "to_usb", "port": 5555},
    {"action": "bogus"},
    {"action": "to_wifi", "port": 0},
    {"action": "disconnect", "address": "host:70000"},
])
def test_guard_refuses_bad_transport_args(args):
    with pytest.raises(guard.GuardError):
        guard.validate("adb_transport", args)


# ── WP5.3/5.5: connect / disconnect ──────────────────────────────────────

def test_transport_connect_normalizes_host_to_5555(adb_script):
    log = adb_script({"connect 192.168.1.10:5555":
                      "connected to 192.168.1.10:5555\n"})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "connect", "address": "192.168.1.10"},
    )
    assert result["status"] == "ok", result
    assert result["output"]["connected"] is True
    assert ["connect", "192.168.1.10:5555"] in _calls(log)


def test_transport_connect_to_a_silent_host_times_out_quickly(monkeypatch, tmp_path):
    """adb connect to a host that never answers must not hold the device queue for 120 s."""
    import time

    bin_dir = tmp_path / "bin-slow"
    bin_dir.mkdir()
    adb = bin_dir / "adb"
    adb.write_text('#!/bin/sh\nif [ "$1" = connect ]; then sleep 20; echo "connected to $2"; fi\nexit 0\n')
    adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setattr(device_mod, "_ADB_CONNECT_TIMEOUT", 1)
    start = time.monotonic()
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "connect", "address": "192.0.2.1:5555"},
    )
    assert time.monotonic() - start < 10
    assert result["status"] == "error", result
    assert result["reason"] == "adb_connect_failed"


def test_transport_connect_requires_the_connected_prefix(adb_script):
    adb_script({"connect 10.0.0.9:5555": "cannot connect to 10.0.0.9:5555: "
                "Connection refused\n"})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "connect", "address": "10.0.0.9:5555"},
    )
    assert result["status"] == "error"
    assert result["reason"] == "adb_connect_failed"


def test_transport_connect_mdns_serial_is_never_connected(adb_script):
    log = adb_script({"connect adb-abc._adb-tls-connect._tcp": "should not run"})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "connect", "address": "adb-abc._adb-tls-connect._tcp"},
    )
    assert result["status"] == "ok"
    assert result["output"]["connected"] is False
    assert "already managed" in result["output"]["note"]
    assert _calls(log) == [] or not any("connect" in c for c in _calls(log))


def test_transport_disconnect_absence_is_ok(adb_script):
    adb_script({"disconnect 10.0.0.9:5555": "error: no such peer '10.0.0.9:5555'\n"})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "disconnect", "address": "10.0.0.9:5555"},
    )
    assert result["status"] == "ok"
    assert result["output"]["raw"].startswith("error: no such peer")


def test_transport_disconnect_no_such_device_shape_is_ok(adb_script):
    """This build's absence shape is `error: no such device` (seen live)."""
    adb_script({"disconnect 10.255.255.9:5555":
                "error: no such device '10.255.255.9:5555'\n"})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "disconnect", "address": "10.255.255.9:5555"},
    )
    assert result["status"] == "ok"
    assert result["output"]["raw"].startswith("error: no such device")


def test_transport_disconnect_absence_with_nonzero_exit_is_ok(adb_script):
    """This build exits 1 on `no such device` — still an absence shape."""
    adb_script({"disconnect 10.255.255.9:5555":
                "error: no such device '10.255.255.9:5555'\n"},
               rc={"disconnect 10.255.255.9:5555": 1})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "disconnect", "address": "10.255.255.9:5555"},
    )
    assert result["status"] == "ok"


def test_transport_disconnect_unknown_output_is_an_error(adb_script):
    adb_script({"disconnect 10.0.0.9:5555": "something unrecognized\n"}, rc={"disconnect 10.0.0.9:5555": 1})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "disconnect", "address": "10.0.0.9:5555"},
    )
    assert result["status"] == "error"
    assert result["reason"] == "adb_disconnect_failed"


def test_transport_disconnect_success_shape(adb_script):
    adb_script({"disconnect 10.0.0.9:5555": "disconnected 10.0.0.9:5555\n"})
    result = device_mod.DeviceHandler().adb_transport(
        {"action": "disconnect", "address": "10.0.0.9:5555"},
    )
    assert result["status"] == "ok"


# ── WP5.4: mdns ──────────────────────────────────────────────────────────

MDNS_SERVICES = (
    "List of mdns services:\n"
    "\tadb-RF8M5082abc-xYz1Qa._adb-tls-connect._tcp\t192.168.1.20:5555\n"
    "\tadb-OTHER._adb-tls-connect._tcp\t192.168.1.21:5556\n"
)


def test_transport_mdns_connects_peers(adb_script):
    log = adb_script({
        "devices": "List of devices attached\n",
        "devices_after": (
            "List of devices attached\n"
            "192.168.1.20:5555\tdevice product:eos\n"
            "192.168.1.21:5556\tdevice product:eos\n"
        ),
        "mdns services": MDNS_SERVICES,
        "connect 192.168.1.20:5555": "connected to 192.168.1.20:5555\n",
        "connect 192.168.1.21:5556": "connected to 192.168.1.21:5556\n",
    }, state_keys={"devices": "devices_after"}, touch_state={"connect 192.168.1.20:5555"})
    result = device_mod.DeviceHandler().adb_transport({"action": "mdns"})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["peers"] == ["192.168.1.20:5555", "192.168.1.21:5556"]
    assert out["connected"] == out["peers"]
    assert "failures" not in out
    assert any("connect" in c for c in _calls(log))


def test_transport_mdns_reports_per_peer_failures(adb_script):
    adb_script({
        "devices": "List of devices attached\n",
        "devices_after": "List of devices attached\n192.168.1.20:5555\tdevice\n",
        "mdns services": MDNS_SERVICES,
        "connect 192.168.1.20:5555": "connected to 192.168.1.20:5555\n",
        "connect 192.168.1.21:5556": "cannot connect to 192.168.1.21:5556\n",
    }, state_keys={"devices": "devices_after"}, touch_state={"connect 192.168.1.20:5555"})
    result = device_mod.DeviceHandler().adb_transport({"action": "mdns"})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["connected"] == ["192.168.1.20:5555"]
    assert len(out["failures"]) == 1
    assert out["failures"][0]["peer"] == "192.168.1.21:5556"


def test_transport_mdns_noop_when_devices_attached(adb_script):
    adb_script({
        "devices": "List of devices attached\nf982678d\tdevice usb:1-1\n",
        "mdns services": MDNS_SERVICES,
    })
    result = device_mod.DeviceHandler().adb_transport({"action": "mdns"})
    assert result["status"] == "ok"
    assert result["output"]["devices"] == ["f982678d"]
    assert "nothing to do" in result["output"]["note"]


def test_transport_mdns_unavailable_reports_cleanly(adb_script):
    adb_script({
        "devices": "List of devices attached\n",
        "mdns services": "ERROR: mdns daemon not supported\n",
    }, rc={"mdns services": 1})
    result = device_mod.DeviceHandler().adb_transport({"action": "mdns"})
    assert result["status"] == "ok", result
    assert "mDNS discovery unavailable" in result["output"]["note"]


# ── WP5.6: to_wifi / to_usb ──────────────────────────────────────────────

def test_transport_to_wifi_switches_and_reconnects(adb_script):
    log = adb_script({
        "devices": "List of devices attached\nf982678d\tdevice usb:1-1 product:CPH2487\n",
        "ip -f inet addr": (
            "1: lo: <LOOPBACK,UP> mtu 65536\n"
            "    inet 127.0.0.1/8 scope host lo\n"
            "2: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500\n"
            "    inet 10.0.0.147/24 brd 10.0.0.255 scope global wlan0\n"
        ),
        "tcpip 5555": "restarting in TCP mode port: 5555\n",
        "connect 10.0.0.147:5555": "connected to 10.0.0.147:5555\n",
    })
    result = device_mod.DeviceHandler().adb_transport({"action": "to_wifi"})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["wifi_serial"] == "10.0.0.147:5555"
    assert out["attempts"] == 1
    assert ["-s", "f982678d", "tcpip", "5555"] in _calls(log)


def test_transport_to_wifi_refuses_mdns_serial(adb_script):
    adb_script({
        "devices": "List of devices attached\nadb-abc._adb-tls-connect._tcp\tdevice\n",
    })
    result = device_mod.DeviceHandler().adb_transport({"action": "to_wifi"})
    assert result["status"] == "error"
    assert result["reason"] == "switch_not_applicable"


def test_transport_to_wifi_no_wifi_address(adb_script):
    adb_script({
        "devices": "List of devices attached\nf982678d\tdevice usb:1-1\n",
        "ip -f inet addr": "1: lo: <LOOPBACK,UP>\n    inet 127.0.0.1/8 lo\n",
        "tcpip 5555": "restarting in TCP mode port: 5555\n",
    })
    result = device_mod.DeviceHandler().adb_transport({"action": "to_wifi"})
    assert result["status"] == "error"
    assert result["reason"] == "no_wifi_address"


def test_transport_to_wifi_tcpip_failure(adb_script):
    adb_script({
        "devices": "List of devices attached\nf982678d\tdevice usb:1-1\n",
        "ip -f inet addr": (
            "2: wlan0: <UP>\n    inet 10.0.0.147/24 wlan0\n"
        ),
        "tcpip 5555": "error: device offline\n",
    }, rc={"tcpip 5555": 1})
    result = device_mod.DeviceHandler().adb_transport({"action": "to_wifi"})
    assert result["status"] == "error"
    assert result["reason"] == "adb_tcpip_failed"


def test_transport_to_usb_switches_back(adb_script):
    log = adb_script({
        "devices": "List of devices attached\n10.0.0.147:5555\tdevice\n",
        "devices_after": "List of devices attached\nf982678d\tdevice usb:1-1\n",
        "getprop ro.serialno": "f982678d\n",
        "usb": "restarting in USB mode\n",
        "disconnect 10.0.0.147:5555": "disconnected 10.0.0.147:5555\n",
    }, state_keys={"devices": "devices_after"}, touch_state={"usb"})
    result = device_mod.DeviceHandler().adb_transport({"action": "to_usb"})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["serial"] == "f982678d"
    assert out["previous_serial"] == "10.0.0.147:5555"
    assert ["-s", "10.0.0.147:5555", "usb"] in _calls(log)
    assert ["-s", "10.0.0.147:5555", "shell", "getprop", "ro.serialno"] in _calls(log)
    # The stale host:port entry is disconnected best-effort.
    assert ["disconnect", "10.0.0.147:5555"] in _calls(log)


def test_transport_to_usb_poll_timeout(adb_script):
    log = adb_script({
        "devices": "List of devices attached\n10.0.0.147:5555\tdevice\n",
        "getprop ro.serialno": "f982678d\n",
        "usb": "restarting in USB mode\n",
    })
    result = device_mod.DeviceHandler().adb_transport({"action": "to_usb"})
    assert result["status"] == "error", result  # the poll never sees f982678d
    assert result["reason"] == "adb_switch_timeout"
    assert ["-s", "10.0.0.147:5555", "usb"] in _calls(log)


def test_transport_to_usb_refuses_mdns_peer(adb_script):
    adb_script({
        "devices": "List of devices attached\nadb-abc._adb-tls-connect._tcp\tdevice\n",
    })
    result = device_mod.DeviceHandler().adb_transport({"action": "to_usb"})
    assert result["status"] == "error"
    assert result["reason"] == "switch_not_applicable"
    assert "Wireless debugging" in result["error"]


def test_transport_to_usb_already_usb(adb_script):
    adb_script({"devices": "List of devices attached\nf982678d\tdevice usb:1-1\n"})
    result = device_mod.DeviceHandler().adb_transport({"action": "to_usb"})
    assert result["status"] == "error"
    assert result["reason"] == "switch_not_applicable"
    assert "already a USB connection" in result["error"]


# ── WP5.7: adb discovery ────────────────────────────────────────────────

def test_find_adb_override_wins(monkeypatch, tmp_path):
    fake = tmp_path / "adb"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("ANDROID_RE_MCP_ADB_PATH", str(fake))
    path, source = adb_resolution()
    assert path == str(fake) and source == "override"


def test_find_adb_bad_override_fails_visibly(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_ADB_PATH", str(tmp_path / "missing-adb"))
    with pytest.raises(AdbResolutionError) as excinfo:
        adb_resolution()
    assert "missing-adb" in str(excinfo.value)


def test_missing_adb_names_the_bad_override(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_ADB_PATH", str(tmp_path / "typo-adb"))
    monkeypatch.setenv("PATH", str(tmp_path))  # no adb anywhere else
    result = device_mod.DeviceHandler().adb_devices({})
    assert result["status"] == "missing_tool"
    assert "typo-adb" in result["error"]


def test_find_adb_sdk_fallback(monkeypatch, tmp_path):
    monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))  # nothing on PATH
    monkeypatch.setattr("android_re_mcp.clitools.find_cli", lambda name: None)
    sdk = tmp_path / "sdk" / "platform-tools"
    sdk.mkdir(parents=True)
    binary = sdk / "adb"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "sdk"))
    path, source = adb_resolution()
    assert source == "sdk" and path == str(binary)
    # find_cli is unchanged for other tools.
    assert find_cli("definitely-not-a-tool-xyz") is None


def test_find_adb_missing_returns_none(monkeypatch, tmp_path):
    monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
    monkeypatch.delenv("ANDROID_HOME", raising=False)
    monkeypatch.delenv("ANDROID_SDK_ROOT", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr("android_re_mcp.clitools.find_cli", lambda name: None)
    monkeypatch.setattr(
        device_mod, "find_adb",
        lambda: __import__("android_re_mcp.clitools", fromlist=["x"]).adb_resolution()[0],
    )
    path, source = adb_resolution()
    assert path is None and source == "missing"


def test_transport_connect_failure_shows_what_adb_printed_on_stderr(monkeypatch, tmp_path):
    """A server adb cannot reach is reported on stderr only, exit 1 (this host's adb 37.0.3, server on tcp:1)."""
    bin_dir = tmp_path / "bin-stderr"
    bin_dir.mkdir()
    adb = bin_dir / "adb"
    adb.write_text("#!/bin/sh\necho '* cannot start server on remote host' >&2\n"
                   "echo \"error: cannot connect to daemon at tcp:127.0.0.1:1: failed to connect to '127.0.0.1:1': "
                   "Connection refused\" >&2\nexit 1\n")
    adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    result = device_mod.DeviceHandler().adb_transport({"action": "connect", "address": "10.0.0.9:5555"})
    assert result["status"] == "error" and result["reason"] == "adb_connect_failed"
    assert "cannot connect to daemon" in result["error"] and "(no output)" not in result["error"]
