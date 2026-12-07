"""rasp_identify says when APKiD could not read part of the APK (pass-5 F-87).

F-73 made apk_identify report the entries APKiD logs as unreadable; rasp_identify runs APKiD too and kept ignoring
them, so on a copy of Aegis 3.4.1 with the encryption flag on every entry it answered protection tier "none" while APKiD
had read none of its 1,055 entries.
"""

import stat
from pathlib import Path

from android_re_mcp.handlers import rasp as rasp_mod
from android_re_mcp.handlers.rasp import RaspHandler

FIXTURE = Path(__file__).parent / "fixtures" / "notesdemo.apk"
ERR = ("Exception scanning classes.dex in /x/a.apk, depth=0: Traceback (most recent call last):\n"
       "  File \"apkid.py\", line 180, in _scan_zip_entry\n"
       "RuntimeError: File <ZipInfo filename='classes.dex'> is encrypted, password required for extraction\n")


def _fake_apkid(tmp_path, monkeypatch, stderr):
    script = tmp_path / "apkid"
    script.write_text(f"#!/bin/sh\necho '[+] APKiD 3.2.0'\ncat >&2 <<'E'\n{stderr}E\nexit 0\n")
    script.chmod(stat.S_IRWXU)
    monkeypatch.setattr(rasp_mod, "find_cli", lambda name: str(script) if name == "apkid" else None)


def test_unread_entries_are_named_next_to_the_tier(tmp_path, monkeypatch):
    _fake_apkid(tmp_path, monkeypatch, ERR)
    out = RaspHandler().rasp_identify({"apk_path": str(FIXTURE)})["output"]
    assert out["protection_tier"] == "none"
    assert [e["entry"] for e in out["apkid_scan_errors"]] == ["classes.dex"]
    assert "APKiD could not read 1 entries" in out["note"] and "zip_test" in out["note"]


def test_a_clean_apkid_run_adds_nothing(tmp_path, monkeypatch):
    _fake_apkid(tmp_path, monkeypatch, "")
    out = RaspHandler().rasp_identify({"apk_path": str(FIXTURE)})["output"]
    assert "apkid_scan_errors" not in out and "note" not in out
