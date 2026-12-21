"""Tests for scripts/count_tool_tokens.py (the tool-definition token counter)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "count_tool_tokens.py"


def _load():
    spec = importlib.util.spec_from_file_location("count_tool_tokens", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE = '''
TOOL_SCHEMAS = [
    {"name": "a", "description": "aaaa", "inputSchema": {"type": "object"},
     "annotations": {"readOnlyHint": True}},
    {"name": "install_tool", "description": "x", "inputSchema": {"type": "object"}},
]
_SERVER_INSTRUCTIONS = ("hello " "world")
'''


def test_parse_server_reads_schemas_and_instructions():
    m = _load()
    schemas, instr = m.parse_server(SOURCE)
    assert [s["name"] for s in schemas] == ["a", "install_tool"]
    assert instr == "hello world"


def test_wire_tool_drops_annotations_and_adds_prefix():
    m = _load()
    schemas, _ = m.parse_server(SOURCE)
    assert m.wire_tool(schemas[0], "mcp__x__") == {
        "name": "mcp__x__a", "description": "aaaa", "input_schema": {"type": "object"},
    }


def test_measure_hides_install_tool_by_default():
    m = _load()
    schemas, _ = m.parse_server(SOURCE)

    def count(tools):
        return sum(len(t["description"]) for t in tools)

    assert m.measure(schemas, count, "", include_install=False) == {"a": 4}
    assert m.measure(schemas, count, "", include_install=True) == {"a": 4, "install_tool": 1}


def test_real_server_parses_and_every_tool_counts():
    m = _load()
    schemas, instr = m.parse_server(m.load_source(REPO, None))
    out = m.measure(schemas, lambda tools: 1, "", include_install=True)
    assert len(out) == len(schemas) and "install_tool" in out
    assert isinstance(instr, str)


GUARD_SOURCE = '''
TOOL_GROUPS: dict[str, tuple[str, ...]] = {
    "extra": ("a",),
}
'''


def test_tools_in_off_groups_are_not_counted_unless_enabled():
    m = _load()
    schemas, _ = m.parse_server(SOURCE)
    groups = m.parse_groups(GUARD_SOURCE)
    assert groups == {"extra": ("a",)}

    def count(tools):
        return sum(len(t["description"]) for t in tools)

    hidden = m.hidden_by_groups(groups, set())
    assert m.measure(schemas, count, "", include_install=True, hidden=hidden) == {"install_tool": 1}
    for enabled in ({"extra"}, {"all"}):
        hidden = m.hidden_by_groups(groups, enabled)
        assert m.measure(schemas, count, "", include_install=True, hidden=hidden) == {"a": 4, "install_tool": 1}
    assert m.parse_groups("X = 1\n") == {}


def test_real_guard_groups_match_what_the_server_hides():
    from android_re_mcp import guard

    m = _load()
    assert m.load_groups(REPO, None) == guard.TOOL_GROUPS


def test_a_group_brings_its_required_groups_along():
    counter = _load()
    groups = {"ui": ("ui_tap",), "device-extra": ("ui_scroll",), "vuln": ("vuln_sweep",)}
    requires = {"device-extra": ("ui",)}
    assert counter.hidden_by_groups(groups, {"device-extra"}, requires) == {"vuln_sweep"}
    assert counter.hidden_by_groups(groups, {"device-extra"}) == {"ui_tap", "vuln_sweep"}
    source = 'GROUP_REQUIRES: dict[str, tuple[str, ...]] = {"device-extra": ("ui",)}\n'
    assert counter.parse_requires(source) == requires
