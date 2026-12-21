"""Opt-in tool groups: hidden and refused unless their group is enabled."""

from __future__ import annotations

import asyncio
import logging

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
        others = {t for g, ts in guard.TOOL_GROUPS.items() if g != group for t in ts}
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
    }
    assert not set(guard.TOOL_GROUPS["vuln"]) & _listed()
    with pytest.raises(guard.GuardError, match="'vuln' tool group"):
        guard.validate("findings_list", {"package": "com.example.app"})
