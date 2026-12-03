"""A tampered 'version needed to extract' must be an honest error, not a
raw stdlib NotImplementedError.

Android's own zip parser ignores the field; hostile APKs set it on purpose
(CPython's zipfile refuses extract_version > 6.3 while reading the central
directory). The handler contract says no exception may escape a tool, so
every zip-reading entry point has to answer, not crash.
"""

from __future__ import annotations

import shutil
import struct
import zipfile
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def tampered_apk(tmp_path):
    """notesdemo.apk with the central-directory extract_version set to 0xFFFF."""
    apk = tmp_path / "tampered.apk"
    shutil.copy(FIXTURES / "notesdemo.apk", apk)
    data = bytearray(apk.read_bytes())
    off = data.find(b"PK\x01\x02")
    assert off > 0, "no central directory header in the fixture"
    struct.pack_into("<H", data, off + 6, 0xFFFF)
    apk.write_bytes(bytes(data))
    # the stdlib really does refuse it
    with pytest.raises(NotImplementedError):
        with zipfile.ZipFile(apk) as z:
            z.namelist()
    return apk


def _call(tool, args):
    from android_re_mcp.handlers.apkops import ApkOpsHandler
    from android_re_mcp.handlers.dex import DexHandler
    from android_re_mcp.handlers.googleservices import GoogleServicesHandler
    from android_re_mcp.handlers.jni import JniHandler

    if tool == "zip_test":
        return ApkOpsHandler().zip_test(args)
    if tool == "apk_build_check":
        return ApkOpsHandler().apk_build_check(args)
    if tool == "apk_read_signature":
        return ApkOpsHandler().apk_read_signature(args)
    if tool == "dex_extract":
        return DexHandler().dex_extract(args)
    if tool == "android_google_services":
        return GoogleServicesHandler().android_google_services(args)
    if tool == "jni_bindings":
        return JniHandler().jni_bindings(args)
    raise AssertionError(tool)


@pytest.mark.parametrize("tool,args", [
    ("zip_test", {"zip_path": "{apk}"}),
    ("dex_extract", {"apk_path": "{apk}", "output_dir": "{tmp}/dx"}),
    ("android_google_services", {"apk_path": "{apk}"}),
    ("jni_bindings", {"apk_path": "{apk}"}),
])
def test_tampered_extract_version_is_an_error_not_a_crash(tampered_apk, tmp_path, tool, args):
    resolved = {k: v.format(apk=str(tampered_apk), tmp=str(tmp_path))
                for k, v in args.items()}
    out = _call(tool, resolved)
    assert out["status"] in ("error", "missing_tool"), (tool, out)
    assert out.get("error"), (tool, out)


def test_apk_read_signature_reports_the_tamper_without_crashing(tampered_apk):
    """apksigner ignores the field and may still verify — the tool answers
    with a warning, never the raw NotImplementedError."""
    out = _call("apk_read_signature", {"apk_path": str(tampered_apk)})
    assert out["status"] in ("ok", "error"), out
    text = str(out.get("output", {})) + str(out.get("error", ""))
    assert "version" in text.lower() or "stdlib zipfile" in text, out


def test_apk_read_signature_keeps_the_tamper_warning_without_apksigner(tampered_apk, monkeypatch):
    """The no-apksigner path used to ASSIGN over `out['warnings']`, silently
    dropping the tamper note — CI's runners (no apksigner on PATH) exposed
    it while a host with apksigner passed the same suite."""
    import shutil as _shutil

    import android_re_mcp.handlers.apkops as apkops_mod

    real_which = _shutil.which
    monkeypatch.setattr(
        apkops_mod.shutil, "which",
        lambda name, *a, **k: None if name == "apksigner" else real_which(name, *a, **k))
    out = _call("apk_read_signature", {"apk_path": str(tampered_apk)})
    assert out["status"] == "ok", out
    text = str(out.get("output", {}))
    assert "stdlib zipfile cannot read" in text, out
    assert "apksigner not on PATH" in text, out  # the stage's own warning survives too


def test_apk_build_check_reports_the_tampered_apk(tampered_apk):
    out = _call("apk_build_check", {"apk_path": str(tampered_apk)})
    assert out["status"] in ("error", "ok"), out
    # either an honest error, or ok with the problem surfaced as a blocker
    if out["status"] == "ok":
        assert any("version" in str(b).lower() or "unsupported" in str(b).lower()
                   for b in out["output"].get("blockers", [])), out["output"]
