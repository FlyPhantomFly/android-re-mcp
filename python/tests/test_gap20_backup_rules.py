"""GAP-20: vuln_sweep reads the backup rules and names what still backs up.

Fixtures are real aapt2 builds (tests/fixtures/backup_rules/build_backup_rules.sh, PROVENANCE.md there).
The semantics follow developer.android.com's Auto Backup page and the Android 12 behaviour changes:
no <include> backs up everything, with <include> only what is named, <exclude> wins; at targetSdk 31+
dataExtractionRules replaces fullBackupContent on Android 12+, a missing section is fully on, and
without it fullBackupContent still shapes cloud backup but not device-to-device transfer.
"""
from __future__ import annotations

from pathlib import Path

from android_re_mcp.handlers.static import StaticHandler
from android_re_mcp.handlers.sweep import SweepHandler, _backup_summary, _manifest_extras

FIXTURES = Path(__file__).parent / "fixtures" / "backup_rules"
ALL = ["root", "file", "database", "sharedpref", "external",
       "device_root", "device_file", "device_database", "device_sharedpref"]


def _rules(case: str) -> dict:
    extras = _manifest_extras(str(FIXTURES / f"{case}.apk"))
    assert extras["status"] == "ok", extras
    return extras["output"]["backup_rules"]


def _domains(rules: dict, mode: str) -> list[str]:
    return [d["domain"] for d in rules["modes"][mode]]


def _backup_check(case: str) -> dict:
    path = str(FIXTURES / f"{case}.apk")
    manifest = StaticHandler().manifest_parse({"apk_path": path})
    extras = _manifest_extras(path)
    ctx = {"tier": "fast", "stages": {"manifest": {"status": "ok"}, "manifest_extras": {"status": "ok"}},
           "outputs": {"manifest": manifest["output"], "manifest_extras": extras["output"]},
           "package": "t", "apk_path": path, "sha256": "0" * 64}
    sweep = SweepHandler(static=object(), apkops=object(), rasp=object(), googleservices=object())
    return sweep._eval_backup_allowed(ctx)


def test_include_all_backs_everything_up_in_every_mode():
    rules = _rules("include_all")
    for mode in ("android_12_cloud_backup", "android_12_device_transfer", "android_11_and_lower"):
        assert _domains(rules, mode) == ALL, mode
    result = _backup_check("include_all")
    assert result["findings"][0]["severity"] == "medium"
    assert "cloud backup on Android 12+: root, file, database, sharedpref" in result["findings"][0]["description"]


def test_exclude_all_leaves_nothing_and_lowers_the_finding():
    rules = _rules("exclude_all")
    assert all(rules["modes"][m] == [] for m in rules["modes"])
    finding = _backup_check("exclude_all")["findings"][0]
    assert finding["severity"] == "low"
    assert "leave no sharedpref, database, file, root or external data" in finding["description"]


def test_mixed_rules_name_what_still_backs_up_per_mode():
    rules = _rules("mixed")
    assert rules["android_12_rules_from"] == "dataExtractionRules"
    cloud = {d["domain"]: d for d in rules["modes"]["android_12_cloud_backup"]}
    assert "database" not in cloud and cloud["sharedpref"]["except"] == ["secrets.xml"]
    assert _domains(rules, "android_12_device_transfer") == ALL, "no <device-transfer> section: fully on"
    assert rules["modes"]["android_11_and_lower"] == [
        {"domain": "file", "scope": "paths", "paths": ["docs/"], "except": ["docs/private/"]},
        {"domain": "sharedpref", "scope": "paths", "paths": ["settings.xml"]}]
    assert rules["data_extraction_rules"]["cloud_backup"]["disable_if_no_encryption"] is True
    assert rules["full_backup_content"]["rules"]["include"][1]["require_flags"] == "clientSideEncryption"
    what, sensitive = _backup_summary(rules["modes"])
    assert sensitive and "backup on Android 11 and lower: file (docs/) except docs/private/, sharedpref (settings.xml)." in what


def test_data_extraction_rules_are_ignored_below_target_31():
    rules = _rules("legacy")
    assert rules["android_12_rules_from"] == "fullBackupContent"
    assert rules["notes"] == ["dataExtractionRules is ignored at targetSdk 30 (it applies from 31)"]
    for mode in rules["modes"]:
        assert "database" not in _domains(rules, mode) and "sharedpref" in _domains(rules, mode), mode


def test_target_31_without_extraction_rules_keeps_old_rules_for_cloud_only():
    rules = _rules("cloud_only")
    assert rules["android_12_rules_from"] == "fullBackupContent (cloud only)"
    assert "database" not in _domains(rules, "android_12_cloud_backup")
    assert _domains(rules, "android_12_device_transfer") == ALL
    assert rules["notes"] == ["targetSdk 31+ without dataExtractionRules: fullBackupContent's rules do not apply to "
                              "device-to-device transfer on Android 12+"]


def test_allow_backup_false_at_target_31_notes_device_transfer():
    result = _backup_check("backup_off")
    assert result["findings"] == []
    assert "device-to-device transfer" in result["details"]["note"]
