"""pass-2 F-34: an unreadable zip entry is reported for what it is.

``apkscan._read_entry`` returned None for an entry above the size cap AND for a
corrupt one, and callers printed "above the per-entry cap" for both; apk_diff
treated two unreadable libraries as identical. ``read_entry_ex`` now returns the
reason and the callers that print one use it.
"""

import json
import zipfile
from pathlib import Path

from android_re_mcp.handlers import apkscan
from android_re_mcp.handlers.apkdiff import ApkDiffHandler
from android_re_mcp.handlers.flutter import FlutterHandler
from android_re_mcp.handlers.googleservices import GoogleServicesHandler
from android_re_mcp.handlers.native import apk_native_inventory

PAYLOAD = b"\x7fELF" + bytes(range(64)) * 4


def _zip(path: Path, entries: dict[str, bytes], corrupt: tuple[str, ...] = ()) -> Path:
    """A stored-entry zip; every entry named in *corrupt* gets one payload byte flipped (bad CRC)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    raw = bytearray(path.read_bytes())
    for name in corrupt:
        at = raw.find(entries[name])
        assert at > 0, name
        raw[at + 5] ^= 0xFF
    path.write_bytes(bytes(raw))
    return path


# ── the reader ─────────────────────────────────────────────────────────────

def test_read_entry_ex_reasons(tmp_path):
    apk = _zip(tmp_path / "a.apk", {"ok.bin": PAYLOAD, "bad.bin": PAYLOAD + b"1", "big.bin": b"x" * (2 * 1024 * 1024)},
               corrupt=("bad.bin",))
    with zipfile.ZipFile(apk) as z:
        assert apkscan.read_entry_ex(z, z.getinfo("ok.bin"), 1) == (PAYLOAD, None)
        assert apkscan.read_entry_ex(z, z.getinfo("bad.bin"), 1) == (None, "corrupt")
        assert apkscan.read_entry_ex(z, z.getinfo("big.bin"), 1) == (None, "over_cap")
        assert apkscan.read_entry_ex(z, z.getinfo("big.bin"), 0)[1] is None  # cap disabled

        odd = z.getinfo("ok.bin")
        odd.flag_bits |= 0x1  # encrypted
        assert apkscan.read_entry_ex(z, odd, 1) == (None, "encrypted")

    # An unknown method (AES and the like) in both headers, as a hostile APK carries it: CPython cannot decode it.
    # Changing only the in-memory ZipInfo no longer works: CPython 3.14.11 compares the local header with the
    # central directory and reports a mismatch (BadZipFile), which is "corrupt", not "unsupported".
    raw = bytearray(_zip(tmp_path / "m.apk", {"ok.bin": PAYLOAD}).read_bytes())
    local, central = raw.find(b"PK\x03\x04"), raw.find(b"PK\x01\x02")
    raw[local + 8:local + 10] = (99).to_bytes(2, "little")
    raw[central + 10:central + 12] = (99).to_bytes(2, "little")
    (tmp_path / "m.apk").write_bytes(bytes(raw))
    with zipfile.ZipFile(tmp_path / "m.apk") as z:
        assert apkscan.read_entry_ex(z, z.getinfo("ok.bin"), 1) == (None, "unsupported")


def test_skip_reason_text_never_blames_the_cap_for_a_corrupt_entry():
    assert apkscan.skip_reason_text("over_cap") == "above the per-entry cap"
    assert apkscan.skip_reason_text("over_cap", 256) == "above the 256 MB per-entry cap"
    for reason in ("corrupt", "encrypted", "unsupported", None):
        text = apkscan.skip_reason_text(reason, 256)
        assert "cap" not in text and "unreadable" in text


def test_read_entry_keeps_returning_none_for_any_skip(tmp_path):
    apk = _zip(tmp_path / "a.apk", {"bad.bin": PAYLOAD}, corrupt=("bad.bin",))
    with zipfile.ZipFile(apk) as z:
        assert apkscan._read_entry(z, z.getinfo("bad.bin"), 1) is None


# ── the tools that print a reason ──────────────────────────────────────────

def test_native_inventory_names_a_corrupt_library(tmp_path):
    apk = _zip(tmp_path / "a.apk", {"lib/arm64-v8a/libgood.so": PAYLOAD, "lib/arm64-v8a/libbad.so": PAYLOAD + b"1"},
               corrupt=("lib/arm64-v8a/libbad.so",))
    out = apk_native_inventory(str(apk))
    libs = {lib["basename"]: lib for entries in out["by_abi"].values() for lib in entries}
    assert "cap" not in libs["libbad.so"]["note"] and "corrupt" in libs["libbad.so"]["note"]
    assert libs["libgood.so"]["elf"] is not None
    assert any("libbad.so" in n and "corrupt" in n for n in out["notes"])
    assert not any("cap" in n for n in out["notes"])


def test_apk_diff_does_not_call_unreadable_libraries_identical(tmp_path):
    entries = {"lib/arm64-v8a/libx.so": PAYLOAD + b"1"}
    old = _zip(tmp_path / "old.apk", entries, corrupt=("lib/arm64-v8a/libx.so",))
    new = _zip(tmp_path / "new.apk", entries, corrupt=("lib/arm64-v8a/libx.so",))
    out = ApkDiffHandler().apk_diff({"old_path": str(old), "new_path": str(new), "skip_secrets": True})["output"]
    libs = out["native_libraries"]
    assert libs["unverified"] == ["arm64-v8a/libx.so"]
    assert libs["all_identical"] is False
    assert any("libx.so" in n and "corrupt" in n for n in out["archive"]["notes"])


def test_apk_diff_still_reports_identical_readable_libraries(tmp_path):
    entries = {"lib/arm64-v8a/libx.so": PAYLOAD}
    old = _zip(tmp_path / "old.apk", entries)
    new = _zip(tmp_path / "new.apk", entries)
    libs = ApkDiffHandler().apk_diff({"old_path": str(old), "new_path": str(new), "skip_secrets": True})["output"]["native_libraries"]
    assert libs["unverified"] == [] and libs["all_identical"] is True


def test_apk_diff_one_side_unreadable_is_unverified_not_changed(tmp_path):
    entries = {"lib/arm64-v8a/libx.so": PAYLOAD + b"1"}
    old = _zip(tmp_path / "old.apk", entries, corrupt=("lib/arm64-v8a/libx.so",))
    new = _zip(tmp_path / "new.apk", entries)
    libs = ApkDiffHandler().apk_diff({"old_path": str(old), "new_path": str(new), "skip_secrets": True})["output"]["native_libraries"]
    assert libs["unverified"] == ["arm64-v8a/libx.so"] and libs["changed"] == []


def test_google_services_json_reports_corruption_not_the_cap(tmp_path):
    blob = json.dumps({"project_info": {"project_id": "p"}}).encode()
    apk = _zip(tmp_path / "a.apk", {"assets/google-services.json": blob}, corrupt=("assets/google-services.json",))
    out = GoogleServicesHandler().android_google_services({"apk_path": str(apk)})["output"]
    parse_error = json.dumps(out)
    assert "corrupt" in parse_error and "per-entry cap" not in parse_error


def test_dart_snapshot_info_reports_a_corrupt_libapp(tmp_path):
    apk = _zip(tmp_path / "a.apk", {"lib/arm64-v8a/libapp.so": PAYLOAD}, corrupt=("lib/arm64-v8a/libapp.so",))
    out = FlutterHandler().dart_snapshot_info({"apk_path": str(apk)})
    assert out["status"] == "error"
    assert "corrupt" in out["error"] and "cap" not in out["error"]


def test_dart_snapshot_info_still_names_the_cap_for_a_big_libapp(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_ENTRY_MB", "1")
    apk = _zip(tmp_path / "a.apk", {"lib/arm64-v8a/libapp.so": b"\x7fELF" + b"x" * (2 * 1024 * 1024)})
    out = FlutterHandler().dart_snapshot_info({"apk_path": str(apk)})
    assert out["status"] == "error" and "entry cap" in out["error"]
