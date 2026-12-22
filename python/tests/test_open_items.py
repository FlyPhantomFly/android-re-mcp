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


# ── 5: ui_key refuses a numeric code no KeyEvent constant has ────────────────

def test_ui_key_refuses_a_numeric_code_android_does_not_have():
    from android_re_mcp.handlers.device import DeviceHandler, _normalize_keycode

    assert _normalize_keycode("66") == ("66", None)
    assert _normalize_keycode("341") == ("341", None)  # KEYCODE_CONTEXTUAL_QUERY, the last in android-37.2
    for bad in ("0", "342", "99999"):
        key, error = _normalize_keycode(bad)
        assert key is None and "1-341" in error, bad
    out = DeviceHandler().ui_key({"key": "342"})
    assert out["status"] == "error" and out["reason"] == "invalid_argument"


# ── 6: pruning finished shell jobs while another reader prunes ───────────────

def test_shell_prune_survives_a_job_pruned_by_another_reader():
    from android_re_mcp.handlers.device import DeviceHandler

    class Racing(dict):
        """items() hands out a snapshot, then another reader thread pops a job."""

        def items(self):
            snapshot = list(super().items())
            self.pop(snapshot[0][0], None)
            return snapshot

    handler = DeviceHandler()
    jobs = Racing()
    for jid in range(1, DeviceHandler._SHELL_MAX_FINISHED + 3):
        jobs[jid] = {"state": "exited", "started": float(jid)}
    handler._shell_jobs = jobs
    handler._shell_prune_finished()  # raised KeyError
    assert len(jobs) <= DeviceHandler._SHELL_MAX_FINISHED
