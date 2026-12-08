"""apk_read_signature and apk_build_check refuse inputs they cannot check (pass-6 F-93, F-94).

A file that is not a zip got a signature report with "ok": true, and apk_build_check answered
ok: true with no blockers for an apk_path that did not exist or was a directory, because every check
it runs was skipped.
"""

from __future__ import annotations

import zipfile

from android_re_mcp.handlers import apkops
from android_re_mcp.handlers.apkops import ApkOpsHandler


def _not_a_zip(tmp_path):
    path = tmp_path / "not-a-zip.apk"
    path.write_bytes(b"this is not an apk" * 8)
    return path


def test_read_signature_refuses_a_file_that_is_not_a_zip(tmp_path, monkeypatch):
    monkeypatch.setattr(apkops, "find_cli", lambda name: None)
    out = ApkOpsHandler().apk_read_signature({"apk_path": str(_not_a_zip(tmp_path))})
    assert out["status"] == "error"
    assert "not a zip" in out["error"]


def test_read_signature_keeps_apksigners_reason_when_it_also_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(apkops, "find_cli", lambda name: "/fake/apksigner" if name == "apksigner" else None)

    class Proc:
        returncode = 1
        stdout = ""
        stderr = "ERROR: Malformed APK: not an APK file: ZIP End of Central Directory record not found"

    monkeypatch.setattr(apkops.subprocess, "run", lambda *a, **k: Proc())
    out = ApkOpsHandler().apk_read_signature({"apk_path": str(_not_a_zip(tmp_path))})
    assert out["status"] == "error"
    assert "End of Central Directory" in out["verify_error"]


def test_read_signature_still_reports_an_unsigned_zip(tmp_path, monkeypatch):
    monkeypatch.setattr(apkops, "find_cli", lambda name: None)
    apk = tmp_path / "unsigned.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
    out = ApkOpsHandler().apk_read_signature({"apk_path": str(apk)})
    assert out["status"] == "ok" and out["output"]["verifies"] is False


def test_build_check_refuses_a_missing_apk(tmp_path):
    out = ApkOpsHandler().apk_build_check({"apk_path": str(tmp_path / "missing.apk")})
    assert out["status"] == "error" and "missing.apk" in out["error"]


def test_build_check_refuses_a_directory_as_apk_path(tmp_path):
    out = ApkOpsHandler().apk_build_check({"apk_path": str(tmp_path)})
    assert out["status"] == "error"


def test_build_check_refuses_a_smali_dir_that_is_not_a_directory(tmp_path):
    out = ApkOpsHandler().apk_build_check({"smali_dir": str(_not_a_zip(tmp_path))})
    assert out["status"] == "error" and "not a directory" in out["error"]


def test_build_check_blocks_an_apk_without_a_manifest(tmp_path):
    apk = tmp_path / "no-manifest.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 104)
    out = ApkOpsHandler().apk_build_check({"apk_path": str(apk)})
    assert out["status"] == "ok"
    assert out["output"]["ok"] is False
    assert "MANIFEST_MISSING" in {b["code"] for b in out["output"]["blockers"]}
