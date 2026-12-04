"""Regression tests for the F-06 review finding (2026-12-03).

`check_tools` resolves through `clitools.find_cli` (PATH, then the
interpreter's script dir / venv bin) while the handlers used bare
`shutil.which` — with the server started as an MCP client (absolute venv
python, restricted PATH), the inventory reported mitmdump/objection/frida
available and `mitm_start`/`objection_run` answered `missing_tool`.

Every handler-side resolution now goes through the same resolver. The
tests enforce the parity three ways:

1. No handler module may call `shutil.which` directly (AST rule — the
   same style the package already uses for subprocess/zip-read guards).
2. Every gate helper in the handler modules is the shared resolver
   (behavioral, live).
3. Under a restricted PATH (the MCP-client launch shape), the objection
   gate and check_tools agree instead of contradicting each other.
"""

import ast
from pathlib import Path

import pytest

import android_re_mcp
from android_re_mcp import clitools
from android_re_mcp.handlers import dynamic as dynamic_mod
from android_re_mcp.handlers import network as network_mod
from android_re_mcp.handlers import static as static_mod
from android_re_mcp.handlers import patcher as patcher_mod
from android_re_mcp.handlers import native as native_mod
from android_re_mcp.handlers import flutter as flutter_mod

_SRC = Path(android_re_mcp.__file__).parent
_HANDLERS = _SRC / "handlers"


def test_no_handler_resolves_bare_shutil_which():
    """Every resolution in handlers/ goes through clitools.find_cli."""
    offenders = []
    for py in sorted(_HANDLERS.glob("*.py")):
        tree = ast.parse(py.read_text())
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "which"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "shutil"):
                offenders.append(f"{py.name}:{node.lineno}")
    assert offenders == [], (
        "bare shutil.which in handlers (drifts from check_tools' find_cli): "
        + ", ".join(offenders))


def test_check_tool_helpers_use_find_cli():
    assert network_mod._check_tool("definitely-not-a-real-tool") is False
    assert dynamic_mod._check_tool("definitely-not-a-real-tool") is False
    assert static_mod._check_tool("definitely-not-a-real-tool") is False
    assert patcher_mod._check("definitely-not-a-real-tool") is False
    assert native_mod._check("definitely-not-a-real-tool") is False
    assert flutter_mod._check("definitely-not-a-real-tool") is False
    # and for a tool that exists, the helper agrees with the shared resolver
    real = clitools.find_cli("rg")
    if real is None:
        pytest.skip("rg not resolvable in this interpreter")
    assert static_mod._check_tool("rg") == (clitools.find_cli("rg") is not None)


def test_objection_gate_agrees_with_check_tools_under_restricted_path(
        tmp_path, monkeypatch):
    """The MCP-client launch shape: restricted PATH, console scripts only
    next to the interpreter. The gate and the inventory must agree."""
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))

    from android_re_mcp.setup import check_tools as ct
    resolved = clitools.find_cli("objection")
    if resolved is None:  # pragma: no cover - objection installed on dev hosts
        pytest.skip("objection not resolvable from this interpreter")
    assert dynamic_mod._check_tool("objection") is True
    tools = ct.check_all_tools()["tools"]
    assert tools["objection"]["path"] == resolved

    # the handler must get past the missing-tool gate now (whatever it
    # answers afterwards, it is not the old contradicting missing_tool)
    result = dynamic_mod.DynamicHandler().objection_run(
        {"package": "com.example.app", "command": "help"})
    assert not (result.get("status") == "missing_tool"
                and "objection" in str(result.get("error", ""))
                and "pip install objection" in str(result.get("hint", ""))), result
