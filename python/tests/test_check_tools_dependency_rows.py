"""check_tools names every program and library a tool depends on (pass-6 F-92).

check_tools is documented as the full inventory, and AGENTS.md asks for a used_by entry for every
binary, jar and Python dependency. keystone-engine, aapt2, apksigner, openssl, the Hermes decoders and
Blutter had no row at all, so "Run check_tools" could report a healthy host while native_patch_instructions,
resource_table_list or hermes_decode could not run; several existing rows also left tools out.
"""

from __future__ import annotations

import pytest

from android_re_mcp.handlers import apkops
from android_re_mcp.setup import check_tools as ct

# row name -> tools that must be listed in its used_by (each pair was checked against the handler code)
EXPECTED = {
    "keystone-engine": {"native_patch_instructions"},
    "aapt2": {"resource_table_list", "apk_build_check", "apk_merge_splits"},
    "apksigner": {"apk_read_signature"},
    "zipalign": {"apk_sign", "inject_gadget", "apk_rebuild_sign"},
    "openssl": {"apk_read_signature", "mitm_install_ca", "traffic_diagnose"},
    "hermes decoder": {"hermes_decode"},
    "blutter": {"blutter_extract"},
    "androguard": {"apk_diff", "resource_xref", "jni_bindings"},
    "frida (python module)": {"frida_run_script", "frida_spawn_hluda"},
    "adb": {"mitm_install_ca", "traffic_diagnose", "proxypin_connect", "proxypin_status", "proxypin_tools", "proxypin_call",
            "ui_tap", "ui_swipe", "ui_text", "ui_key", "ui_tap_text", "ui_tap_id", "ui_wait_for"},
}


@pytest.fixture()
def rows():
    return ct.check_all_tools(read_only=True)["tools"]


@pytest.mark.parametrize("row", sorted(EXPECTED))
def test_each_dependency_has_a_row_naming_its_tools(rows, row):
    assert row in rows, f"no check_tools row for {row}"
    missing = EXPECTED[row] - set(rows[row]["used_by"])
    assert not missing, f"{row} does not list {sorted(missing)}"


def test_every_used_by_entry_is_a_real_tool(rows):
    from android_re_mcp.server import TOOL_SCHEMAS

    names = {s["name"] for s in TOOL_SCHEMAS}
    for row, info in rows.items():
        unknown = {t for t in info["used_by"] if not t.endswith("*")} - names
        assert not unknown, f"{row} names tools that do not exist: {sorted(unknown)}"


def test_aapt2_is_found_where_the_handlers_find_it(rows, tmp_path, monkeypatch):
    sdk = tmp_path / "sdk"
    tool = sdk / "build-tools" / "35.0.0" / "aapt2"
    tool.parent.mkdir(parents=True)
    tool.write_text("")
    monkeypatch.setattr(apkops, "find_cli", lambda name: None)
    monkeypatch.setenv("ANDROID_HOME", str(sdk))
    row = ct.check_all_tools(read_only=True)["tools"]["aapt2"]
    assert row["available"] and row["path"] == str(tool)


def test_the_hermes_row_prefers_hermes_decomp_then_falls_back(monkeypatch):
    monkeypatch.setattr(ct, "find_cli", lambda name: {
        "hermes-decomp": "/opt/x/hermes-decomp",
        "hbc-decompiler": "/opt/x/hbc-decompiler",
        "hbctool": "/opt/x/hbctool",
    }.get(name))
    row = ct._check_hermes_decoder().to_dict()
    assert row["available"] and row["path"] == "/opt/x/hermes-decomp" and row["kind"] == "binary"
    monkeypatch.setattr(ct, "find_cli", lambda name: "/opt/x/hbc-decompiler" if name == "hbc-decompiler" else None)
    row = ct._check_hermes_decoder().to_dict()
    assert row["available"] and row["path"] == "/opt/x/hbc-decompiler" and row["kind"] == "python"
    monkeypatch.setattr(ct, "find_cli", lambda name: "/opt/x/hbctool" if name == "hbctool" else None)
    row = ct._check_hermes_decoder().to_dict()
    assert row["available"] and row["path"] == "/opt/x/hbctool"
    monkeypatch.setattr(ct, "find_cli", lambda name: None)
    row = ct._check_hermes_decoder().to_dict()
    assert not row["available"] and "hermes-decomp" in row["install_hint"] and "hermes-dec" in row["install_hint"]


def test_the_blutter_row_searches_the_handlers_list(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path))
    script = tmp_path / "blutter" / "blutter.py"
    script.parent.mkdir()
    script.write_text("")
    row = ct.check_all_tools(read_only=True)["tools"]["blutter"]
    assert row["available"] and row["path"] == str(script)


def test_no_hint_points_at_a_setup_script_that_does_not_exist():
    import inspect

    assert "setup.sh" not in inspect.getsource(ct)


def test_every_extra_library_row_has_an_install_recipe(monkeypatch):
    """A row whose hint names an android-re-mcp extra can be installed by install_tool.

    Pillow (the [ui] extra) had a check_tools row but no install_tool recipe, so an agent
    with install_tool on got "no automated recipe" for a library check_tools told it to install.
    """
    import importlib.util

    from android_re_mcp.setup import install_tool as it

    # Every library reads as missing, so each row carries the hint it shows a user.
    monkeypatch.setattr(importlib.util, "find_spec", lambda *_a, **_k: None)
    rows = ct.check_all_tools(read_only=True)["tools"]
    extra_rows = [name for name, info in rows.items() if "android-re-mcp[" in (info.get("install_hint") or "")]
    assert "Pillow" in extra_rows, extra_rows
    missing = [name for name in extra_rows if name not in it._PIP_TOOLS]
    assert missing == [], missing
