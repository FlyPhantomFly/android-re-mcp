"""Open items after 1.18.0 (reports/open-items-2026-12-21.md): one test per fixed item."""

from __future__ import annotations

from android_re_mcp.handlers import dynamic as dynamic_mod
from android_re_mcp.setup import check_tools


# ── 1: check_tools finds the frida-server file frida_server_push pushes ──────

def test_check_tools_frida_server_row_takes_the_release_file_name(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path))
    monkeypatch.setattr(dynamic_mod, "_tools_dir", lambda: tmp_path)
    row = check_tools.check_all_tools(read_only=True)["tools"]["frida-server (host binary)"]
    assert row["available"] is False
    # the name the Frida release uses, and the only one frida_server_push accepts
    (tmp_path / "frida-server-17.32.1-android-arm64.xz").write_bytes(b"x")
    row = check_tools.check_all_tools(read_only=True)["tools"]["frida-server (host binary)"]
    assert row["available"] is True and row["path"].endswith("frida-server-17.32.1-android-arm64.xz")
    assert dynamic_mod.find_frida_server("17.32.1", "android-arm64") is not None


def test_find_frida_server_keeps_the_version_and_abi_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(dynamic_mod, "_tools_dir", lambda: tmp_path)
    (tmp_path / "frida-server").write_bytes(b"x")  # no version or ABI: never pushed
    (tmp_path / "frida-server-16.1.11-android-arm64").write_bytes(b"x")
    assert dynamic_mod.find_frida_server("16.1.1", "android-arm64") is None
    assert dynamic_mod.find_frida_server("16.1.11", "android-arm") is None
    assert dynamic_mod.find_frida_server("16.1.11", "android-arm64").name == "frida-server-16.1.11-android-arm64"
    assert dynamic_mod.find_frida_server("16.1.11", "android-arm64", hluda=True) is None


# ── 2: a missing optional row does not degrade check_tools ──────────────────

def test_a_missing_optional_row_does_not_degrade_check_tools():
    rows = [check_tools.ToolStatus(name="adb", kind="binary", available=True, used_by=["adb_shell"]),
            check_tools._optional(check_tools.ToolStatus(name="medusa", kind="binary", available=False))]
    out = check_tools._rollup(rows)
    assert out["status"] == "ok"
    assert out["summary"] == {"total": 2, "available": 1, "missing": 1, "missing_optional": 1}
    assert out["tools"]["medusa"]["optional"] is True
    rows.append(check_tools.ToolStatus(name="jadx", kind="binary", available=False, used_by=["apk_decompile_java"]))
    assert check_tools._rollup(rows)["status"] == "degraded"


def test_medusa_is_the_optional_row():
    rows = check_tools.check_all_tools(read_only=True)["tools"]
    assert [name for name, row in rows.items() if row["optional"]] == ["medusa"]
