"""M4 (round 9): the wrapper↔jar flag contract, dynamically.

A3 makes an unknown flag a usage error, so every flag DexHandler emits
must be accepted by whatever jar is pinned. This test calls every
tool path that goes through ``_run`` with its optional arguments set
and asserts no call comes back as a ``kind: "usage"`` (exit-2) error.
It is jar-gated and passes against both the pinned v0.2.2 asset and the
HEAD build (run it with ANDROID_RE_MCP_TOOLS_DIR pointing at either).

The emitted-flag inventory is hard-coded on both sides: the dexfile-cli
JUnit test CliFlagsInventoryTest asserts Main declares the same list.
"""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers.dex import DexHandler
from android_re_mcp.paths import tools_dir as _tools_dir_fn
from jar_gate import jar_gated

_REAL_TOOLS_DIR = _tools_dir_fn()  # captured before the isolated HOME fixture
_JAR_OK = (_REAL_TOOLS_DIR / "dexfile-cli.jar").is_file()
_JAVA_OK = shutil.which("java") is not None
ROUNDTRIP = jar_gated(_JAR_OK and _JAVA_OK, "needs the 0.3 CLI build")

SMALI = """.class public Lcom/t/A;
.super Ljava/lang/Object;

.method public static hi()Ljava/lang/String;
    .locals 1
    const-string v0, "hi"
    return-object v0
.end method
"""
SMALI_B = """.class public Lcom/t/B;
.super Ljava/lang/Object;

.method public static hi()Ljava/lang/String;
    .locals 1
    const-string v0, "hi-b"
    return-object v0
.end method
"""

# The flags the handler emits (string literals in handlers/dex.py);
# --single-class/--no-res are jadx flags, not CLI flags.
WRAPPER_FLAGS = {
    "allow-ambiguous-odex", "allow-cdex", "api", "args-file", "class", "classes",
    "era", "limit", "max-issues", "ops", "out", "scan", "to",
    # 0.8.0 and newer; an older jar is refused before it runs
    "calls", "class-filter", "descriptor", "dry-run", "field", "flag", "method", "method-filter",
    "regex", "string", "usage",
    # 0.9.0 and newer
    "reflections",
    # xrefs --args: dexfile-cli master after 0.10.1, found from the jar's classes (jar_capabilities)
    "args",
}


@pytest.fixture
def real_tools(monkeypatch):
    """Jar-gated runs use the real tools dir (the autouse fixture repoints HOME)."""
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(_REAL_TOOLS_DIR))
    return _REAL_TOOLS_DIR


def _is_usage(result: dict) -> bool:
    return result.get("kind") == "usage" or (
        isinstance(result.get("result"), dict) and result["result"].get("kind") == "usage")


def _make_inputs(tmp: Path) -> dict:
    h = DexHandler()
    a = tmp / "a.dex"
    b = tmp / "b.dex"
    r = h.dex_assemble({"smali_text": SMALI, "api": 21, "era": "art", "output_path": str(a)})
    assert r.get("status") == "ok", r
    r = h.dex_assemble({"smali_text": SMALI_B, "api": 21, "era": "art", "output_path": str(b)})
    assert r.get("status") == "ok", r
    apk = tmp / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", a.read_bytes())
    return {"a": a, "b": b, "apk": apk}


@ROUNDTRIP
def test_static_inventory_matches_the_handler(real_tools):
    import inspect

    source = inspect.getsource(dex_mod)
    emitted = {
        m.group(1) for m in __import__("re").finditer(r'"(--[a-z-]+)"', source)
    }
    cli_emitted = {f[2:] for f in emitted} - {"no-res", "single-class"}
    assert cli_emitted == WRAPPER_FLAGS, (
        f"handler emits {sorted(cli_emitted)}; the contract lists {sorted(WRAPPER_FLAGS)}")


@ROUNDTRIP
def test_every_tool_path_accepts_its_optional_flags(real_tools, tmp_path):
    inputs = _make_inputs(tmp_path)
    h = DexHandler()
    a, b, apk = inputs["a"], inputs["b"], inputs["apk"]

    calls = [
        ("dex_info", {"dex_path": str(a), "api": 21, "era": "art", "scan": True,
                      "classes": True, "limit": 5}),
        ("dex_extract", {"apk_path": str(apk), "output_dir": str(tmp_path / "out"),
                         "api": 21, "era": "art"}),
        # legal api/target pairs: 035 at api 21, 037 at api 28
        ("dex_convert", {"in_path": str(a), "target_version": "035", "api": 21,
                         "era": "art", "output_path": str(tmp_path / "c.dex")}),
        ("dex_convert", {"in_path": str(a), "target_version": "037", "api": 28,
                         "era": "art", "output_path": str(tmp_path / "c37.dex")}),
        ("dex_patch", {"dex_path": str(a), "api": 21, "era": "art",
                       "allow_ambiguous": True, "output_path": str(tmp_path / "p.dex"),
                       "ops": [{"op": "flip-flags", "class": "com.t.A",
                                "method": "hi", "set": ["FINAL"]}]}),
        ("dex_assemble", {"smali_text": SMALI, "api": 21, "era": "art",
                          "output_path": str(tmp_path / "d.dex")}),
        ("dex_split", {"dex_path": str(a), "api": 21, "era": "art",
                       "allow_ambiguous": True, "output_dir": str(tmp_path / "split")}),
        ("dex_read_class_outline", {"dex_path": str(a), "class_name": "com.t.A",
                                    "api": 21, "era": "art"}),
        ("dex_validate", {"dex_path": str(a), "api": 21, "era": "art", "max_issues": 5}),
        ("dex_merge", {"dex_paths": [str(a), str(b)], "api": 21, "era": "art",
                       "allow_ambiguous": True, "output_path": str(tmp_path / "m.dex")}),
        ("dex_patch", {"dex_path": str(a), "dry_run": True,
                       "ops": [{"op": "delete-class", "class": "com.t.A"}]}),
        ("dex_disassemble", {"dex_path": str(a), "class_name": "com.t.A", "method": "hi",
                             "descriptor": "()Ljava/lang/String;", "api": 21, "era": "art"}),
        ("dex_xrefs", {"dex_path": str(a), "class_name": "com.t.A", "method": "hi",
                       "descriptor": "()Ljava/lang/String;", "limit": 5, "api": 21, "era": "art"}),
        ("dex_xrefs", {"dex_path": str(a), "class_name": "com.t.A", "field": "f"}),
        ("dex_xrefs", {"dex_path": str(a), "string": "hi"}),
        ("dex_strings", {"dex_path": str(a), "pattern": "h", "usage": True, "limit": 5}),
        ("dex_xrefs", {"dex_path": str(a), "reflections": True, "limit": 5, "api": 21, "era": "art"}),
        ("dex_coverage", {"dex_path": str(a), "limit": 5, "api": 21, "era": "art"}),
        ("dex_repair", {"dex_path": str(a), "output_path": str(tmp_path / "r.dex")}),
        ("dex_recover", {"dex_path": str(a), "restored_path": str(b), "limit": 5, "api": 21,
                         "output_path": str(tmp_path / "rc.dex")}),
        # allow_cdex is exercised at its own legal api range (28..35); the
        # flag itself must be accepted, which is what this contract checks
        ("dex_merge", {"dex_paths": [str(a), str(b)], "api": 28, "era": "art",
                       "allow_cdex": True, "output_path": str(tmp_path / "mc.dex")}),
    ]
    for tool, args in calls:
        result = getattr(h, tool)(args)
        assert not _is_usage(result), (tool, json.dumps(result)[:400])
        # a usage error here means the jar rejected a flag the wrapper emits
        assert result.get("status") in ("ok", "error", "missing_tool"), (tool, result)
        if result.get("status") == "error":
            # non-usage errors are allowed (e.g. an op that matched nothing),
            # but the message must not name an unknown flag
            assert "unknown flag" not in str(result.get("error", "")).lower(), (tool, result)
