"""GAP-17: asset_scan inventories assets/, res/raw/ and odd top-level files by magic, entropy and embedded formats.

fixtures/asset_scan/asset_scan.apk is built by build_asset_scan.py from real files; the types are what file(1) says
and the entropies what an independent Counter computation gives (PROVENANCE.md).
"""
from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

from android_re_mcp.handlers import assetscan
from android_re_mcp.handlers.static import StaticHandler

APK = Path(__file__).parent / "fixtures" / "asset_scan" / "asset_scan.apk"


def _scan(**extra) -> dict:
    res = StaticHandler().asset_scan({"apk_path": str(APK), **extra})
    assert res["status"] == "ok", res
    return res["output"]


def _rows(out: dict) -> dict:
    return {r["entry"]: r for r in out["entries"]}


def test_types_match_file():
    rows = _rows(_scan())
    # file(1): Dalvik dex 035, ELF aarch64, SQLite 3.x, gzip, "Zip archive, with extra data prepended", data, ASCII text
    assert {n: rows[n]["type"] for n in rows} == {
        "assets/payload.dex": "dex", "assets/fonts/brand.ttf": "dex", "assets/lib/libhidden.so": "elf",
        "assets/blob.bin": None, "assets/wrapped.bin": None, "assets/data.db": "sqlite",
        "assets/archive.gz": "gzip", "res/raw/readme.txt": None, "extra.dat": "dex",
    }


def test_standard_entries_are_not_scanned():
    rows = _rows(_scan())
    assert "classes.dex" not in rows and "AndroidManifest.xml" not in rows and "resources.arsc" not in rows


def test_entropy_matches_an_independent_count():
    rows = _rows(_scan())
    expected = {"assets/payload.dex": 4.484, "assets/lib/libhidden.so": 2.915, "assets/blob.bin": 7.999,
                "assets/wrapped.bin": 1.380, "assets/data.db": 0.183, "assets/archive.gz": 7.999,
                "res/raw/readme.txt": 4.368}
    assert {n: rows[n]["entropy"] for n in expected} == expected


def test_compression_and_sizes():
    rows = _rows(_scan())
    assert rows["assets/blob.bin"]["compression"] == "stored" and rows["assets/blob.bin"]["size"] == 262144
    assert rows["assets/payload.dex"]["compression"] == "deflated" and rows["assets/payload.dex"]["size"] == 1108


def test_embedded_zip_and_dex_are_found():
    wrapped = _rows(_scan())["assets/wrapped.bin"]
    assert wrapped["embedded"] == [{"offset": 4096, "type": "zip"}, {"offset": 4137, "type": "dex"}]


def test_a_files_own_magic_is_not_embedded():
    rows = _rows(_scan())
    assert "embedded" not in rows["assets/payload.dex"] and "embedded" not in rows["assets/lib/libhidden.so"]


def test_summary_lists():
    out = _scan()
    # archive.gz is the gzip of blob.bin: as random (7.999) and as large, but it has a magic
    assert out["likely_encrypted_payload"] == ["assets/blob.bin"]
    assert out["code_payloads"] == ["assets/payload.dex", "assets/fonts/brand.ttf", "assets/lib/libhidden.so",
                                    "assets/wrapped.bin", "extra.dat"]
    assert out["disguised"] == [{"entry": "assets/fonts/brand.ttf", "type": "dex"}, {"entry": "extra.dat", "type": "dex"}]
    assert any("compressed media" in n for n in out["notes"])


def test_prefix_narrows():
    out = _scan(prefix="res/raw/")
    assert [r["entry"] for r in out["entries"]] == ["res/raw/readme.txt"]


def test_reads_are_capped(monkeypatch):
    monkeypatch.setattr(assetscan, "SCAN_BYTES", 4096)
    blob = _rows(_scan())["assets/blob.bin"]
    assert blob["bytes_read"] == 4096 and blob["size"] == 262144


def test_entry_count_is_capped(monkeypatch):
    monkeypatch.setattr(assetscan, "MAX_ENTRIES", 2)
    out = _scan()
    assert out["scanned"] == 2 and out["truncated"] is True


def test_a_corrupt_entry_is_skipped_with_a_reason(tmp_path):
    bad = tmp_path / "bad.apk"
    shutil.copy(APK, bad)
    with zipfile.ZipFile(bad) as zf:
        info = zf.getinfo("assets/blob.bin")
    data = bytearray(bad.read_bytes())
    name_len, extra_len = int.from_bytes(data[info.header_offset + 26:info.header_offset + 28], "little"), \
        int.from_bytes(data[info.header_offset + 28:info.header_offset + 30], "little")
    start = info.header_offset + 30 + name_len + extra_len
    data[start:start + 16] = b"\xff" * 16  # stored bytes no longer match the CRC
    bad.write_bytes(bytes(data))
    out = StaticHandler().asset_scan({"apk_path": str(bad), "prefix": "assets/blob"})["output"]
    assert out["skipped"] == [{"entry": "assets/blob.bin", "reason": "corrupt"}]


def test_not_a_zip_is_an_error(tmp_path):
    junk = tmp_path / "junk.apk"
    junk.write_bytes(b"not a zip")
    res = StaticHandler().asset_scan({"apk_path": str(junk)})
    assert res["status"] == "error"


def test_missing_apk_is_an_error(tmp_path):
    assert StaticHandler().asset_scan({"apk_path": str(tmp_path / "none.apk")})["status"] == "error"
