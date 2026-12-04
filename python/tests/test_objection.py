"""objection_run must use the configured Frida endpoint.

The frida_* tools honor ANDROID_RE_MCP_FRIDA_ENDPOINT (a stealth server on a
non-default port). objection_run used `--gadget <pkg>` unconditionally, so it
talked to USB discovery instead and failed on a device whose default server
is not attachable.
"""

from __future__ import annotations

from android_re_mcp.handlers import dynamic
from pathlib import Path


class _Proc:
    returncode = 0
    stdout = "ok"
    stderr = ""


def _fake_run(monkeypatch, captured: dict):
    def run(cmd, **kwargs):
        captured["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr(dynamic.subprocess, "run", run)
    monkeypatch.setattr(dynamic, "_check_tool", lambda name: True)


def test_endpoint_becomes_network_flags(monkeypatch):
    captured: dict = {}
    monkeypatch.setenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", "127.0.0.1:27043")
    _fake_run(monkeypatch, captured)
    result = dynamic.DynamicHandler().objection_run(
        {"package": "com.example.notes", "command": "env"}
    )
    assert result["status"] == "ok"
    cmd = captured["cmd"]
    assert Path(cmd[0]).name == "objection"  # resolved through find_cli (F-06)
    assert cmd[cmd.index("-N") + 1 : cmd.index("-N") + 3] == ["-h", "127.0.0.1"]
    assert cmd[cmd.index("-P") + 1] == "27043"
    assert cmd[cmd.index("-n") + 1] == "com.example.notes"
    assert cmd[-2:] == ["run", "env"]
    assert "--gadget" not in cmd


def test_jailed_objection_failure_names_the_remedy(monkeypatch):
    class P:
        returncode = 1
        stdout = ""
        stderr = "frida.NotSupportedError: need Gadget to attach on jailed Android"

    monkeypatch.setattr(dynamic.subprocess, "run", lambda cmd, **kwargs: P())
    monkeypatch.setattr(dynamic, "_check_tool", lambda name: True)
    result = dynamic.DynamicHandler().objection_run(
        {"package": "com.example.notes", "command": "env"}
    )
    assert result["status"] == "error"
    assert "ANDROID_RE_MCP_FRIDA_ENDPOINT" in (result.get("hint") or "")


def test_no_endpoint_keeps_the_usb_target(monkeypatch):
    captured: dict = {}
    monkeypatch.delenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", raising=False)
    _fake_run(monkeypatch, captured)
    dynamic.DynamicHandler().objection_run(
        {"package": "com.example.notes", "command": "env"}
    )
    cmd = captured["cmd"]
    assert "-N" not in cmd
    assert cmd[cmd.index("-n") + 1] == "com.example.notes"
