"""Opt-in tool groups: hidden and refused unless their group is enabled."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import pytest
from mcp.types import ListToolsRequest

from android_re_mcp import guard
from android_re_mcp import server as server_mod

# Tools listed on a default install before groups existed (every schema but
# install_tool). Adding a default tool means bumping this on purpose.
DEFAULT_TOOL_COUNT = 115

FAKE_GROUPS = {
    "proxypin": ("proxypin_connect", "proxypin_status", "proxypin_tools", "proxypin_call"),
    "elfpatch": ("native_patch_instructions", "native_patch_string"),
}


def _listed() -> set[str]:
    srv = server_mod.create_server()
    handler = srv.request_handlers[ListToolsRequest]
    result = asyncio.run(handler(ListToolsRequest(method="tools/list")))
    return {tool.name for tool in result.root.tools}


def _all_schema_names() -> set[str]:
    return {s["name"] for s in server_mod.TOOL_SCHEMAS}


@pytest.fixture
def fake_groups(monkeypatch):
    monkeypatch.setattr(guard, "TOOL_GROUPS", dict(FAKE_GROUPS))
    return FAKE_GROUPS


def test_every_grouped_tool_exists_and_sits_in_one_group():
    names = _all_schema_names()
    seen: set[str] = set()
    for group, tools in guard.TOOL_GROUPS.items():
        assert group == group.lower() and group not in ("all", "none"), group
        assert tools, group
        for tool in tools:
            assert tool in names, f"{group}: {tool} has no schema"
            assert tool not in seen, f"{tool} is in two groups"
            assert tool != "install_tool"
            seen.add(tool)


def test_defaults_are_unchanged():
    grouped = {t for tools in guard.TOOL_GROUPS.values() for t in tools}
    listed = _listed()
    assert listed == _all_schema_names() - {"install_tool"} - grouped
    assert len(listed) == DEFAULT_TOOL_COUNT
    assert server_mod._server_instructions().startswith(server_mod._SERVER_INSTRUCTIONS)


def test_each_real_group_shows_up_only_when_enabled(monkeypatch):
    for group, tools in guard.TOOL_GROUPS.items():
        monkeypatch.delenv("ANDROID_RE_MCP_TOOL_GROUPS", raising=False)
        assert not set(tools) & _listed(), group
        monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", group)
        listed = _listed()
        assert set(tools) <= listed, group
        brought = {group, *guard.GROUP_REQUIRES.get(group, ())}
        others = {t for g, ts in guard.TOOL_GROUPS.items() if g not in brought for t in ts}
        assert not others & listed, group


def test_each_group_shows_up_only_when_enabled(fake_groups, monkeypatch):
    base = _listed()
    for tools in fake_groups.values():
        assert not set(tools) & base
    for group, tools in fake_groups.items():
        monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", group)
        listed = _listed()
        assert listed == base | set(tools), group
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "all")
    assert _listed() == base | {t for ts in fake_groups.values() for t in ts}
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", " ProxyPin , none ")
    assert _listed() == base


def test_config_enables_a_group_and_env_overrides_it(fake_groups, monkeypatch, tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('[tools]\ngroups = ["elfpatch"]\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(cfg))
    listed = _listed()
    assert set(fake_groups["elfpatch"]) <= listed
    assert not set(fake_groups["proxypin"]) & listed
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "proxypin")
    listed = _listed()
    assert set(fake_groups["proxypin"]) <= listed
    assert not set(fake_groups["elfpatch"]) & listed
    cfg.write_text('[tools]\ngroups = "proxypin, elfpatch"\n')
    monkeypatch.delenv("ANDROID_RE_MCP_TOOL_GROUPS")
    assert {t for ts in fake_groups.values() for t in ts} <= _listed()


def test_a_tool_in_an_off_group_is_refused_with_how_to_enable(fake_groups, monkeypatch):
    with pytest.raises(guard.GuardError, match=r"'proxypin' tool group.*ANDROID_RE_MCP_TOOL_GROUPS=proxypin"):
        guard.validate("proxypin_status", {})
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "proxypin")
    assert guard.validate("proxypin_status", {}) == {}


def test_disable_tools_still_wins_over_an_enabled_group(fake_groups, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "proxypin")
    monkeypatch.setenv("ANDROID_RE_MCP_DISABLE_TOOLS", "proxypin_call")
    listed = _listed()
    assert "proxypin_call" not in listed and "proxypin_status" in listed
    with pytest.raises(guard.GuardError, match="ANDROID_RE_MCP_DISABLE_TOOLS"):
        guard.validate("proxypin_call", {})


def test_unknown_group_is_ignored_with_one_warning(fake_groups, monkeypatch, caplog):
    monkeypatch.setattr(guard, "_WARNED_GROUPS", set())
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "nosuch,proxypin")
    with caplog.at_level(logging.WARNING, logger="android_re_mcp.guard"):
        assert guard.enabled_groups() == {"proxypin"}
        guard.enabled_groups()
    assert sum("nosuch" in r.getMessage() for r in caplog.records) == 1


def test_instructions_name_the_groups_that_are_off(fake_groups, monkeypatch):
    text = server_mod._server_instructions()
    assert "elfpatch (2 tools)" in text and "proxypin (4 tools)" in text
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "proxypin")
    text = server_mod._server_instructions()
    assert "elfpatch (2 tools)" in text and "proxypin" not in text
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "all")
    assert server_mod._server_instructions() == server_mod._SERVER_INSTRUCTIONS


def test_unreadable_config_keeps_groups_off_without_crashing(fake_groups, monkeypatch):
    """Path.home() failing must not turn every tool call into a crash."""
    import pathlib

    def broken_home():
        raise RuntimeError("no HOME")

    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: broken_home()))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    assert guard.enabled_groups() == set()
    with pytest.raises(guard.GuardError, match="'proxypin' tool group"):
        guard.validate("proxypin_status", {})


def test_vuln_group_holds_the_sweep_tools_and_is_off_by_default():
    assert set(guard.TOOL_GROUPS["vuln"]) == {
        "vuln_sweep", "framework_strings", "findings_add", "findings_list",
        "findings_update", "findings_report", "runtime_monitor", "supply_chain_audit",
        "content_query",
    }
    assert not set(guard.TOOL_GROUPS["vuln"]) & _listed()
    with pytest.raises(guard.GuardError, match="'vuln' tool group"):
        guard.validate("findings_list", {"package": "com.example.app"})


# ── tool_groups: switching groups for the session on request ─────────────

def _call(name: str, arguments: dict):
    import json

    from mcp.types import CallToolRequest, CallToolRequestParams

    srv = server_mod.create_server()
    handler = srv.request_handlers[CallToolRequest]
    result = asyncio.run(handler(CallToolRequest(
        method="tools/call", params=CallToolRequestParams(name=name, arguments=arguments)))).root
    return result, json.loads(result.content[0].text)


def test_tool_groups_is_always_listed_and_lists_every_group():
    assert "tool_groups" in _listed()
    _result, body = _call("tool_groups", {})
    assert body["status"] == "ok" and body["output"]["source"] == "env/config"
    assert {g["group"]: g["on"] for g in body["output"]["groups"]} == {g: False for g in guard.TOOL_GROUPS}
    assert all(g["about"] for g in body["output"]["groups"])


def test_tool_groups_enables_and_disables_for_the_session(monkeypatch):
    _result, body = _call("tool_groups", {"action": "enable", "groups": ["vuln"]})
    assert body["status"] == "ok" and body["output"]["changed"] == ["vuln"]
    assert "config.toml" in body["output"]["persist"]
    assert set(guard.TOOL_GROUPS["vuln"]) <= _listed()
    _result, body = _call("tool_groups", {"action": "enable", "groups": ["device-extra"]})
    assert body["output"]["changed"] == ["device-extra", "ui"]
    assert set(guard.TOOL_GROUPS["ui"]) <= _listed()
    # Turning ui off takes device-extra, which needs it, along.
    _result, body = _call("tool_groups", {"action": "disable", "groups": ["ui"]})
    assert body["output"]["changed"] == ["device-extra", "ui"] and "device-extra needs ui" in body["output"]["note"]
    assert guard.enabled_groups() == {"vuln"}
    _result, body = _call("tool_groups", {"action": "set", "groups": ["all"]})
    assert guard.enabled_groups() == set(guard.TOOL_GROUPS)
    # The session choice wins over the env until reset.
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")
    assert guard.enabled_groups() == set(guard.TOOL_GROUPS)
    _result, body = _call("tool_groups", {"action": "reset"})
    assert body["output"]["source"] == "env/config" and guard.enabled_groups() == {"ui"}


def test_tool_groups_refusals():
    result, body = _call("tool_groups", {"action": "enable", "groups": ["nope"]})
    assert result.isError and body["reason"] == "invalid_argument" and "known:" in body["error"]
    for bad in ({"action": "toggle"}, {"action": "enable"}, {"action": "enable", "groups": "vuln"},
                {"action": "list", "groups": ["vuln"]}, {"action": "enable", "groups": ["UI!"]}):
        with pytest.raises(guard.GuardError):
            guard.validate("tool_groups", bad)


def test_an_off_group_refusal_points_at_tool_groups():
    with pytest.raises(guard.GuardError, match=r"tool_groups \(action enable, groups \['ui'\]\)"):
        guard.validate("ui_tap_selector", {"text": "OK"})
    # The core UI loop needs no group.
    guard.validate("ui_tap", {"x": 1, "y": 2})


def test_the_server_advertises_tool_list_changes():
    srv = server_mod.create_server()
    from mcp.server import NotificationOptions

    caps = srv.get_capabilities(NotificationOptions(tools_changed=True), {})
    assert caps.tools.listChanged is True
    source = Path(server_mod.__file__).read_text()
    assert source.count("create_initialization_options(NotificationOptions(tools_changed=True))") == 2
