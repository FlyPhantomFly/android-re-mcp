"""apk_identify does not pass off entries APKiD could not read as "nothing detected" (pass-4 F-73).

APKiD exits 0, leaves an entry it cannot open out of its JSON and logs it on stderr. With the zip encryption flag set
on every entry (an anti-analysis trick Android ignores), it printed `files: []`, the same as a clean APK, and
apk_identify answered ok.
"""

import json
import shutil
import stat
import struct
from pathlib import Path

import pytest

from android_re_mcp.handlers import static as static_mod

FIXTURE = Path(__file__).parent / "fixtures" / "notesdemo.apk"

ERR = ("Exception scanning {entry} in /x/app.apk, depth=0: Traceback (most recent call last):\n"
       "  File \"/venv/apkid/apkid.py\", line 180, in _scan_zip_entry\n"
       "    with zf.open(info) as entry:\n"
       "RuntimeError: File <ZipInfo filename='{entry}'> is encrypted, password required for extraction\n\n")
MATCH = {"filename": "/x/app.apk!classes.dex", "matches": {"packer": ["Jiagu"]}}


def _fake_apkid(tmp_path, monkeypatch, files, stderr):
    script = tmp_path / "apkid"
    payload = json.dumps({"apkid_version": "3.2.0", "files": files, "rules_sha256": "0"})
    script.write_text(f"#!/bin/sh\ncat <<'J'\n{payload}\nJ\ncat >&2 <<'E'\n{stderr}E\nexit 0\n")
    script.chmod(stat.S_IRWXU)
    monkeypatch.setattr(static_mod, "_find_cli", lambda name: str(script) if name == "apkid" else None)
    apk = tmp_path / "app.apk"
    apk.write_bytes(FIXTURE.read_bytes())
    return static_mod.StaticHandler().apk_identify({"apk_path": str(apk)})


def test_nothing_read_and_nothing_matched_is_an_error_not_a_clean_bill(tmp_path, monkeypatch):
    out = _fake_apkid(tmp_path, monkeypatch, [], ERR.format(entry="classes.dex") + ERR.format(entry="AndroidManifest.xml"))
    assert out["status"] == "error", out
    assert "could not read 2 entries" in out["error"] and "classes.dex" in out["error"]
    assert "encryption flag" in out["hint"] and "zip_test" in out["hint"]
    assert [e["entry"] for e in out["scan_errors"]] == ["classes.dex", "AndroidManifest.xml"]
    assert out["scan_errors"][0]["reason"].startswith("RuntimeError: File <ZipInfo filename='classes.dex'> is encrypted")


def test_a_partial_scan_keeps_its_matches_and_says_what_it_missed(tmp_path, monkeypatch):
    out = _fake_apkid(tmp_path, monkeypatch, [MATCH], ERR.format(entry="assets/x.dex"))
    assert out["status"] == "ok"
    assert out["output"]["files"] == [MATCH]
    assert out["output"]["scan_errors"][0]["entry"] == "assets/x.dex"
    assert "could not read 1 entries" in out["output"]["notes"][0]


def test_a_clean_scan_is_unchanged(tmp_path, monkeypatch):
    out = _fake_apkid(tmp_path, monkeypatch, [MATCH], "")
    assert out["status"] == "ok" and "scan_errors" not in out["output"] and "notes" not in out["output"]


@pytest.mark.skipif(shutil.which("apkid") is None and not Path(static_mod._find_cli("apkid") or "").is_file(),
                    reason="needs APKiD")
def test_real_apkid_on_a_fake_encrypted_apk(tmp_path):
    data = bytearray(FIXTURE.read_bytes())
    for sig, flag_at in ((b"PK\x01\x02", 8), (b"PK\x03\x04", 6)):
        i = data.find(sig)
        while i >= 0:
            struct.pack_into("<H", data, i + flag_at, struct.unpack_from("<H", data, i + flag_at)[0] | 1)
            i = data.find(sig, i + 4)
    apk = tmp_path / "fakeenc.apk"
    apk.write_bytes(bytes(data))
    out = static_mod.StaticHandler().apk_identify({"apk_path": str(apk)})
    assert out["status"] == "error", out
    assert "is encrypted" in out["scan_errors"][0]["reason"]
