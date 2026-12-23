"""A new device tool reached no device: say so, instead of reading adb's error as data.

The messages are what adb 1.0.41 (platform-tools 37.0.3) printed on 2026-12-22 with
f982678d and emulator-5554 attached: `adb shell id` (rc 1), `adb logcat -b crash -d`
(rc 1), `adb exec-out true` (rc 255) and `adb -s nosuch123 shell id` (rc 1). Before the
fix adb_app_pull said package_not_found, adb_app_data no_access, content_query
adb_failed, adb_crash_log returned ok with no crashes, and adb_app_foreground blamed the
keyguard or an overlay.
"""

from __future__ import annotations

import os
import stat
import subprocess

import pytest

from android_re_mcp.handlers import appdata, content, crashlog, device

SEVERAL = "adb: more than one device/emulator\n"
SEVERAL_LOGCAT = "- waiting for device -\nerror: more than one device/emulator\n"
SEVERAL_EXEC_OUT = "error: more than one device/emulator\n"
UNKNOWN_SERIAL = "adb: device 'nosuch123' not found\n"
TOOLS = ["adb_app_pull", "adb_app_data", "adb_crash_log", "content_query", "adb_app_foreground"]


@pytest.fixture()
def failing_adb(monkeypatch, tmp_path):
    """An adb that prints `stderr` and exits `rc` for every command."""
    def install(stderr: str, rc: int = 1):
        (tmp_path / "stderr.txt").write_text(stderr)
        adb = tmp_path / "bin" / "adb"
        adb.parent.mkdir(exist_ok=True)
        adb.write_text(f"#!/bin/sh\ncat '{tmp_path / 'stderr.txt'}' >&2\nexit {rc}\n")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{adb.parent}:{os.environ['PATH']}")
        monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
    return install


def _tools(tmp_path, serial=None):
    extra = {"serial": serial} if serial else {}
    return {
        "adb_app_pull": lambda: device.DeviceHandler().adb_app_pull(
            {"package": "com.android.settings", "output_dir": str(tmp_path / "pull"), **extra}),
        "adb_app_data": lambda: appdata.AppDataHandler().adb_app_data(
            {"package": "com.android.settings", "output_dir": str(tmp_path / "data"), **extra}),
        "adb_crash_log": lambda: crashlog.CrashLogHandler().adb_crash_log({"limit": 1, **extra}),
        "content_query": lambda: content.ContentHandler().content_query(
            {"uri": "content://settings/global", **extra}),
        "adb_app_foreground": lambda: device.DeviceHandler().adb_app_foreground(extra),
    }


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("stderr,rc", [(SEVERAL, 1), (SEVERAL_LOGCAT, 1), (SEVERAL_EXEC_OUT, 255)])
def test_several_devices_without_serial_is_ambiguous_device(failing_adb, tmp_path, tool, stderr, rc):
    failing_adb(stderr, rc)
    result = _tools(tmp_path)[tool]()
    assert result["status"] == "error", result
    assert result["reason"] == "ambiguous_device"
    assert "more than one device" in result["error"] and "serial" in result["error"]


@pytest.mark.parametrize("tool", TOOLS)
def test_an_unknown_serial_is_device_unavailable(failing_adb, tmp_path, tool):
    failing_adb(UNKNOWN_SERIAL)
    result = _tools(tmp_path, serial="nosuch123")[tool]()
    assert result["status"] == "error", result
    assert result["reason"] == "device_unavailable"
    assert "nosuch123" in result["error"]
    assert not (tmp_path / "pull").exists() and not (tmp_path / "data").exists()


def test_a_command_error_that_is_not_about_the_device_is_left_to_the_tool():
    proc = subprocess.CompletedProcess([], 1, "", "Error: unknown command 'nosuch'\n")
    assert device._adb_device_failure("adb_shell", proc, None) is None
    ok = subprocess.CompletedProcess([], 0, "package:/x.apk\n", "")
    assert device._adb_device_failure("adb_app_pull", ok, None) is None
