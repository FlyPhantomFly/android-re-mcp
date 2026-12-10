"""dex_patch on a milestone dex (dex009/dex013) writes DEX035 with the edit applied.

dexfile-cli 0.6.0 converts milestone code to the modern instruction set before patching and then tried to
write it back as the milestone version, which the writer refuses for any method that calls another
(invalid_dex, "cannot write opcode INVOKE_STATIC"). dexfile-cli 0.6.1 writes such input as DEX035. The
fixtures and how they were built are described in fixtures/milestone/PROVENANCE.md.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from jar_gate import jar_gated

from android_re_mcp.handlers.dex import DexHandler
from test_dex_tools import JAR_AVAILABLE, REAL_TOOLS_DIR

REAL_JAR = jar_gated(JAR_AVAILABLE, "dexfile-cli.jar / java not available")
FIXTURES = Path(__file__).parent / "fixtures" / "milestone"


@REAL_JAR
@pytest.mark.parametrize("name, version", [("dex009_legacy_invoke.dex", "DEX009"),
                                           ("dex013_legacy_invoke.dex", "DEX013")])
def test_patching_a_milestone_dex_writes_dex035(tmp_path, monkeypatch, name, version):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)
    src = tmp_path / name
    shutil.copy(FIXTURES / name, src)
    out = tmp_path / "patched.dex"
    h = DexHandler()
    r = h.dex_patch({"dex_path": str(src), "output_path": str(out),
                     "ops": [{"op": "replace-const-string", "old": "hello", "new": "world"}]})
    assert r["status"] == "ok", r
    assert r["result"]["version_from"] == version and r["result"]["version_to"] == "DEX035"
    info = h.dex_info({"dex_path": str(out)})
    assert info["status"] == "ok" and info["result"]["version"] == "DEX035"
    data = out.read_bytes()
    assert b"world" in data and b"hello" not in data
