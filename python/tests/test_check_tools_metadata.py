"""pass-2 F-39: what the tool check says about each tool is true.

The java row reported the JVM's "Picked up JAVA_TOOL_OPTIONS" banner (proxy settings included) as its
version, apkid and apkleaks reported an argparse usage line and an ANSI banner, several used_by lists
named tools that never run the dependency or missed ones that do, node and npm made a host without
Node read as degraded although nothing needs them, and a check that raised left plan mode switched
on for the next caller.
"""

from __future__ import annotations

import stat
from importlib import metadata

import pytest

from android_re_mcp import clitools
from android_re_mcp.setup import check_tools as ct
from android_re_mcp.setup import install_tool

BANNER = "Picked up JAVA_TOOL_OPTIONS: -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=38063"


def _script(tmp_path, name, body):
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


@pytest.fixture()
def only(monkeypatch):
    """Resolve exactly the names given; everything else is not installed."""
    def install(mapping):
        monkeypatch.setattr(clitools, "find_cli", lambda name: mapping.get(name))
    return install


# ── version text ────────────────────────────────────────────────────────────

def test_the_jvm_banner_is_not_a_version(tmp_path, only):
    java = _script(tmp_path, "java", f'echo "{BANNER}" >&2\necho \'openjdk version "17.0.5" 2024-01-16\' >&2\n')
    only({"java": java})
    row = ct._check_binary("java", "-version", used_by=["x"])
    assert row.available and row.version == 'openjdk version "17.0.5" 2024-01-16'
    assert "Picked up" not in row.version and "proxy" not in row.version.lower()


def test_banner_on_stdout_is_skipped_too_and_only_banners_mean_unknown(tmp_path, only):
    only({"jadx": _script(tmp_path, "jadx", f'echo "{BANNER}"\necho "1.5.6"\n'),
          "apktool": _script(tmp_path, "apktool", f'echo "{BANNER.lower()}" >&2\n')})
    assert ct._check_binary("jadx").version == "1.5.6"
    assert ct._check_binary("apktool").version == "unknown"


def test_an_ordinary_first_line_is_still_the_version(tmp_path, only):
    only({"adb": _script(tmp_path, "adb", 'echo "Android Debug Bridge version 1.0.41"\necho "Version 36.0.0"\n')})
    assert ct._check_binary("adb", "version").version == "Android Debug Bridge version 1.0.41"


def test_a_console_script_without_a_version_flag_reports_its_distribution_version(tmp_path, only):
    marker = tmp_path / "ran"
    fake = _script(tmp_path, "apkid", f'touch "{marker}"\necho "usage: apkid [-h] [-v] [-t TIMEOUT]"\n')
    only({"apkid": fake})
    row = ct._check_binary("apkid", "--version", kind="python", dist="pytest")
    assert row.version == metadata.version("pytest")
    assert not marker.exists(), "the tool must not be run when its version comes from metadata"


def test_a_distribution_installed_elsewhere_is_unknown_not_a_usage_line(tmp_path, only):
    only({"apkleaks": _script(tmp_path, "apkleaks", "echo banner\n")})
    row = ct._check_binary("apkleaks", "--version", kind="python", dist="no-such-distribution-xyz")
    assert row.available and row.version == "unknown (installed outside this interpreter)"


def test_the_real_rows_for_apkid_and_apkleaks_never_show_their_banners(tmp_path, only):
    banners = {name: _script(tmp_path, name, "printf '\\033[95m  ASCII ART\\033[0m\\nusage: tool [-h]\\n'\n")
               for name in ("apkid", "apkleaks")}
    only(banners)
    tools = ct.check_all_tools(read_only=False)["tools"]
    for name in ("apkid", "apkleaks"):
        version = tools[name]["version"]
        assert "usage:" not in version and "\x1b" not in version and "ASCII" not in version, version
        try:
            assert version == metadata.version(name)
        except metadata.PackageNotFoundError:
            assert version.startswith("unknown")


# ── used_by ─────────────────────────────────────────────────────────────────

@pytest.fixture()
def rows(only):
    only({})
    return ct.check_all_tools(read_only=True)["tools"]


def test_the_java_row_covers_every_tool_that_runs_a_jar(rows):
    java = set(rows["java"]["used_by"])
    for jar in ("uber-apk-signer", "dexfile-cli", "apkeditor", "apktool"):
        jar_row = next(v for k, v in rows.items() if k.startswith(jar))
        assert set(jar_row["used_by"]) <= java, (jar, set(jar_row["used_by"]) - java)
    assert {"dex_info", "dex_merge", "apk_merge_splits", "apk_decompile", "apk_sign"} <= java


def test_the_java_row_does_not_name_tools_that_never_start_a_jvm(rows):
    assert not {"blutter_extract", "il2cpp_dump"} & set(rows["java"]["used_by"])


def test_apkid_is_used_by_identification_only(rows):
    assert "rasp_bypass" not in rows["apkid"]["used_by"]
    assert {"apk_identify", "rasp_identify"} <= set(rows["apkid"]["used_by"])


def test_jadx_covers_the_pseudocode_and_secrets_tools(rows):
    assert {"apk_decompile_java", "dex_read_pseudocode", "apk_scan_secrets"} <= set(rows["jadx"]["used_by"])


def test_the_java_hint_asks_for_what_is_needed_not_for_21(rows):
    hint = rows["java"]["install_hint"]
    assert "JDK 17 or newer" in hint and "21" not in hint


def test_every_jar_row_java_hint_asks_for_a_java_the_jars_can_run(monkeypatch):
    # pass-2 F-53 coverage: the F-39 fix corrected the JDK hint to "17 or newer"
    # in both places that name it (the java row and the per-jar java_hint); a
    # mutant that re-aged one of them survived because only the java row was
    # pinned. The hints only surface when the jar/java is missing, so take the
    # missing-java path (the same mechanism test_java_jar_java_hint_is_per_tool
    # uses).
    monkeypatch.setattr(ct, "find_cli", lambda name: None)
    rows = ct.check_all_tools(read_only=True)["tools"]
    for key, row in rows.items():
        if row.get("kind") != "java_jar":
            continue
        hint = row.get("install_hint") or ""
        assert "JDK 21" not in hint and "21+" not in hint, (key, hint)
        if "JDK" in hint:  # rows that name a JDK must name one the jar runs on (8/11/17)
            assert "JDK 8" in hint or "JDK 11" in hint or "JDK 17" in hint, (key, hint)
        # the F-39 fix re-aged the JDK-21 wording wherever it appeared; none may come back


# ── node and npm ────────────────────────────────────────────────────────────

def test_node_and_npm_rows_exist_exactly_when_an_npm_tool_does(rows):
    assert ("node" in rows) == bool(install_tool._NPM_TOOLS)
    assert ("npm" in rows) == bool(install_tool._NPM_TOOLS)


def test_a_host_without_node_is_not_degraded_by_node(only):
    only({})  # nothing installed at all
    report = ct.check_all_tools(read_only=True)
    assert "node" not in report["tools"] and "npm" not in report["tools"]
    assert {"node", "npm"}.isdisjoint(name for name, row in report["tools"].items() if not row["available"])


# ── plan mode does not leak ─────────────────────────────────────────────────

def test_a_check_that_raises_does_not_leave_plan_mode_on(monkeypatch):
    monkeypatch.setattr(ct, "_check_il2cpp_dumper", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    assert ct._PROBE.get() is True
    with pytest.raises(RuntimeError, match="boom"):
        ct.check_all_tools(read_only=True)
    assert ct._PROBE.get() is True, "the next direct checker call would silently skip probing"


def test_the_probe_flag_is_back_to_probing_after_a_normal_plan_run():
    ct.check_all_tools(read_only=True)
    assert ct._PROBE.get() is True
    ct.check_all_tools(read_only=False)
    assert ct._PROBE.get() is True
