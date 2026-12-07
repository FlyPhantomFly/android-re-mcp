"""Regression tests for the F-07 review findings (2026-12-03).

Three behaviors are locked in:

1. ``apk_identify`` and ``apk_scan_secrets`` refuse a missing/garbage input
   with an honest ``error`` instead of ``ok`` with empty output.
2. A scan whose backing tool failed (e.g. apkleaks without jadx on PATH)
   returns ``error`` with diagnostics instead of ``ok`` carrying the tool's
   failure text as findings.
3. The apkleaks report is written into the private scratch directory —
   never beside the APK, where apkleaks truncates a pre-existing
   ``<name>_apkleaks.json`` and ``os.remove``s it when nothing was scanned
   (the old behavior destroyed user files).

The real CLIs are used when installed (apkid/apkleaks from ``~/frida/bin``
on this host); tests that need them skip otherwise.
"""

import shutil
from pathlib import Path

import pytest

from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers import static as static_mod

FIXTURE_APK = Path(__file__).parent / "fixtures" / "notesdemo.apk"

HAS_APKID = find_cli("apkid") is not None
HAS_APKLEAKS = find_cli("apkleaks") is not None
HAS_JADX = find_cli("jadx") is not None

require_apkid = pytest.mark.skipif(not HAS_APKID, reason="apkid not installed")
require_apkleaks = pytest.mark.skipif(not HAS_APKLEAKS, reason="apkleaks not installed")
# apkleaks decompiles with jadx, so a real scan needs both (pass-2 F-44: a host with apkleaks and no
# jadx failed the success test with "no jadx on PATH" instead of skipping it).
require_apkleaks_and_jadx = pytest.mark.skipif(
    not (HAS_APKLEAKS and HAS_JADX), reason="a real apkleaks scan needs apkleaks and jadx on PATH")


# ── apk_identify honesty ──────────────────────────────────────────────────

def _pretend_installed(monkeypatch, *names):
    """Answer the handler's CLI lookup for *names* without needing the real tool.

    The missing-file checks below must work on a CI host that installs only the
    dev extras (no apkid/apkleaks): otherwise the handler answers ``missing_tool``
    before it looks at the path and the test fails for the wrong reason. The
    other names still resolve normally.
    """
    real = static_mod._find_cli
    monkeypatch.setattr(static_mod, "_find_cli",
                        lambda name: f"/fake/bin/{name}" if name in names else real(name))


def test_apk_identify_missing_file_is_error(monkeypatch):
    _pretend_installed(monkeypatch, "apkid")
    out = static_mod.StaticHandler().apk_identify({"apk_path": "/nonexistent/missing.apk"})
    assert out["status"] == "error"
    assert "missing.apk" in out["error"]


@require_apkid
def test_apk_identify_garbage_is_error(tmp_path):
    garbage = tmp_path / "garbage.apk"
    garbage.write_bytes(b"this is not an apk at all" * 4)
    out = static_mod.StaticHandler().apk_identify({"apk_path": str(garbage)})
    assert out["status"] == "error", f"garbage read as {out.get('status')}: {out}"
    assert "apkid" in out["error"].lower() or out.get("detail")


@require_apkid
def test_apk_identify_real_apk_still_ok():
    out = static_mod.StaticHandler().apk_identify({"apk_path": str(FIXTURE_APK)})
    assert out["status"] == "ok"
    files = out["output"].get("files")
    assert isinstance(files, list) and files, out["output"]


# ── apk_scan_secrets honesty ──────────────────────────────────────────────

def test_apk_scan_secrets_missing_file_is_error(monkeypatch):
    _pretend_installed(monkeypatch, "apkleaks")
    out = static_mod.StaticHandler().apk_scan_secrets({"apk_path": "/nonexistent/missing.apk"})
    assert out["status"] == "error"
    assert "missing.apk" in out["error"]


def _sandbox_path_without_jadx(monkeypatch, tmp_path):
    """PATH containing the real apkleaks console script but no jadx."""
    bin_dir = tmp_path / "sandbox-bin"
    bin_dir.mkdir()
    apkleaks = find_cli("apkleaks")
    assert apkleaks, "apkleaks must be installed for this test"
    (bin_dir / "apkleaks").symlink_to(apkleaks)
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


@require_apkleaks
def test_apk_scan_secrets_without_jadx_is_error(tmp_path, monkeypatch):
    _sandbox_path_without_jadx(monkeypatch, tmp_path)
    out = static_mod.StaticHandler().apk_scan_secrets({"apk_path": str(FIXTURE_APK)})
    assert out["status"] == "error", f"failed scan read as {out.get('status')}"
    assert "jadx" in out["error"].lower()


@require_apkleaks
def test_apk_scan_secrets_failure_does_not_touch_sibling_file(tmp_path, monkeypatch):
    """A pre-existing ``<name>_apkleaks.json`` beside the APK survives a
    failing scan (the old code let apkleaks os.remove it)."""
    work = tmp_path / "work"
    work.mkdir()
    apk = work / "app.apk"
    shutil.copyfile(FIXTURE_APK, apk)
    sibling = work / "app_apkleaks.json"
    sentinel = '{"user-data": "do-not-delete"}'
    sibling.write_text(sentinel)

    _sandbox_path_without_jadx(monkeypatch, tmp_path)
    out = static_mod.StaticHandler().apk_scan_secrets({"apk_path": str(apk)})
    assert out["status"] == "error"
    assert sibling.exists(), "the failing scan deleted a pre-existing sibling file"
    assert sibling.read_text() == sentinel


@require_apkleaks_and_jadx
def test_apk_scan_secrets_success_writes_private_report(tmp_path):
    """A successful scan writes the report into the private scratch dir, not
    beside the APK, and a pre-existing sibling file is left untouched."""
    work = tmp_path / "work"
    work.mkdir()
    apk = work / "app.apk"
    shutil.copyfile(FIXTURE_APK, apk)
    sibling = work / "app_apkleaks.json"
    sentinel = '{"user-data": "do-not-delete"}'
    sibling.write_text(sentinel)

    out = static_mod.StaticHandler().apk_scan_secrets({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    report = Path(out["output"]["report_path"])
    assert report.is_file()
    assert report.parent != work, "report must not be written beside the APK"
    assert report.name != "app_apkleaks.json"
    findings = out["output"]["findings"]
    assert isinstance(findings, dict) and "package" in findings
    assert sibling.exists() and sibling.read_text() == sentinel


# ── apk_analyze_full aggregation over a failed stage ──────────────────────

def test_analyze_full_failed_scan_stage_is_not_ok(tmp_path, monkeypatch):
    """A secrets stage that errored degrades the whole run instead of
    reading as success (and the other stages still count)."""

    bin_dir = tmp_path / "sandbox-bin"
    bin_dir.mkdir()
    if HAS_APKLEAKS:
        (bin_dir / "apkleaks").symlink_to(find_cli("apkleaks"))
    else:  # pragma: no cover - apkleaks present on dev hosts
        pytest.skip("apkleaks not installed")
    monkeypatch.setenv("PATH", str(bin_dir))

    handler = static_mod.StaticHandler()
    result = handler.apk_analyze_full({"apk_path": str(FIXTURE_APK)})
    statuses = result["output"]["tool_statuses"]
    assert statuses["apkleaks"] == "error"
    assert result["status"] != "ok"
    assert "apkleaks" in result["output"].get("errors", {})


def test_analyze_full_all_stages_failed_is_error(tmp_path, monkeypatch):
    def fail_everything(self, args):
        return {"status": "error", "tool": "x", "error": "boom"}

    for name in ("apk_identify", "apk_scan_secrets", "manifest_parse"):
        monkeypatch.setattr(static_mod.StaticHandler, name, fail_everything)
    # quark keeps its real missing_tool path; make it fail too so every
    # ran stage is a failure
    monkeypatch.setattr(static_mod.StaticHandler, "quark_scan", fail_everything)
    result = static_mod.StaticHandler().apk_analyze_full({"apk_path": str(FIXTURE_APK)})
    assert result["status"] == "error"
