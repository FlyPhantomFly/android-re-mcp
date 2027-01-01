"""GAP-1: vuln_sweep's code-level checks and the code_checks stage they read.

The fixtures are real builds (tests/fixtures/code_checks/build_code_check_fixtures.sh; provenance in
code_checks/PROVENANCE.md). The checks need a dexfile-cli jar with ``hierarchy`` and ``xrefs --args``,
which no release has yet: those tests run against ANDROID_RE_MCP_TEST_DEXFILE_JAR, or the tools dir's
jar when it has both, and skip otherwise. They are not jar_gated: CI's jar job pins a release without
them, and a jar_gated skip fails that job.
"""
from __future__ import annotations

import os
import shutil
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import codechecks
from android_re_mcp.handlers.dex import DexHandler, jar_capabilities
from android_re_mcp.handlers.sweep import SweepHandler
from android_re_mcp.paths import tools_dir as _tools_dir_fn

FIXTURES = Path(__file__).parent / "fixtures" / "code_checks"
_REAL_JAR = Path(os.environ.get("ANDROID_RE_MCP_TEST_DEXFILE_JAR") or _tools_dir_fn() / "dexfile-cli.jar")
CAPABLE = {"hierarchy", "args"} <= jar_capabilities(_REAL_JAR) and shutil.which("java") is not None
needs_capable_jar = pytest.mark.skipif(
    not CAPABLE, reason="needs a dexfile-cli jar with hierarchy and xrefs --args (ANDROID_RE_MCP_TEST_DEXFILE_JAR)")


@pytest.fixture
def capable_jar(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    shutil.copy(_REAL_JAR, tools / "dexfile-cli.jar")
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tools))
    return tools / "dexfile-cli.jar"


def _fake_jar(path: Path, classes: list[str]) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("io/github/flyphantomfly/dexfilecli/build.properties", "version=0.10.1\n")
        for name in classes:
            z.writestr(name, b"")
    return path


# ── infrastructure ─────────────────────────────────────────────────────────

def test_jar_capabilities_come_from_the_jar_class_list(tmp_path):
    base = "io/github/flyphantomfly/dexfilecli/"
    assert jar_capabilities(_fake_jar(tmp_path / "old.jar", [base + "Main.class"])) == set()
    assert jar_capabilities(_fake_jar(tmp_path / "new.jar", [base + "HierarchyCommand.class",
                                                              base + "ArgsScan.class"])) == {"hierarchy", "args"}
    assert jar_capabilities(tmp_path / "absent.jar") == set()


def test_dex_xrefs_args_needs_class_and_method_and_refuses_field_or_string():
    dex = DexHandler()
    apk = str(FIXTURES / "infra.apk")
    assert "class_name and method" in dex.dex_xrefs({"apk_path": apk, "args": True, "class_name": "a.B"})["error"]
    assert "field or string" in dex.dex_xrefs({"apk_path": apk, "args": True, "class_name": "a.B", "method": "m",
                                               "field": "f"})["error"]


def test_dex_xrefs_args_on_a_jar_without_it_is_missing_tool(tmp_path, monkeypatch):
    if shutil.which("java") is None:
        pytest.skip("needs java on PATH")
    tools = tmp_path / "tools"
    tools.mkdir()
    _fake_jar(tools / "dexfile-cli.jar", ["io/github/flyphantomfly/dexfilecli/Main.class"])
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tools))
    result = DexHandler().dex_xrefs({"apk_path": str(FIXTURES / "infra.apk"), "args": True,
                                     "class_name": "android.webkit.WebSettings", "method": "setJavaScriptEnabled"})
    assert result["status"] == "missing_tool"
    assert "xrefs --args" in result["error"]


@needs_capable_jar
def test_dex_xrefs_args_reports_the_constant_and_the_parameter(capable_jar):
    result = DexHandler().dex_xrefs({"apk_path": str(FIXTURES / "infra.apk"), "args": True,
                                     "class_name": "android.webkit.WebSettings", "method": "setJavaScriptEnabled"})
    assert result["status"] == "ok", result
    calls = {c["class"]: c for c in result["result"]["calls"]}
    assert calls["t.infra.Web"]["args"][1]["values"] == [{"kind": "int", "value": 1, "hex": "0x1"}]
    assert calls["t.infra.Other"]["args"][1]["values"] == [{"kind": "unresolved", "reason": "parameter"}]


@needs_capable_jar
def test_collect_runs_xrefs_once_and_args_only_for_methods_it_found(capable_jar, monkeypatch):
    monkeypatch.setattr(codechecks, "NEEDS", {})
    codechecks.need("probe", classes=("android.webkit.WebSettings",),
                    args=(("android.webkit.WebSettings", "setJavaScriptEnabled"),
                          ("android.webkit.WebSettings", "setAllowFileAccess")))
    result = codechecks.collect(str(FIXTURES / "infra.apk"))
    assert result["status"] == "ok", result
    out = result["output"]
    assert [r["run"] for r in out["runs"]] == ["xrefs classes", "args android.webkit.WebSettings.setJavaScriptEnabled"]
    assert {s["class"] for s in codechecks.sites(out, "android.webkit.WebSettings", "setJavaScriptEnabled")} == \
        {"t.infra.Web", "t.infra.Other"}
    assert len(out["args"]["android.webkit.WebSettings.setJavaScriptEnabled"]) == 2
    assert out["capabilities"] == {"hierarchy": True, "args": True}


def _ctx(tier: str, stage: dict | None, output: dict | None) -> dict:
    return {"tier": tier, "stages": {"code_checks": stage} if stage else {},
            "outputs": {"code_checks": output} if output is not None else {}}


def test_a_deep_check_without_the_stage_or_the_capability_is_not_assessed():
    sweep = SweepHandler(static=object(), apkops=object(), rasp=object(), googleservices=object())
    _, fast = sweep._code_output(_ctx("fast", None, None))
    assert fast["state"] == "not_assessed" and "tier=fast" in fast["reason"]
    _, missing = sweep._code_output(_ctx("deep", {"status": "missing_tool", "error": "no jar"}, None))
    assert missing["state"] == "not_assessed" and "code_checks=missing_tool" in missing["reason"]
    old = {"capabilities": {"hierarchy": False, "args": False}}
    _, no_args = sweep._code_output(_ctx("deep", {"status": "ok"}, old), needs=("args",))
    assert no_args["state"] == "not_assessed" and "xrefs --args" in no_args["reason"]
    new = {"capabilities": {"hierarchy": True, "args": True}}
    output, none = sweep._code_output(_ctx("deep", {"status": "ok"}, new), needs=("args", "hierarchy"))
    assert output is new and none is None
