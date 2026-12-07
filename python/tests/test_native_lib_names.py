"""Libraries taken from an APK keep their names, and the single-library tools say when the largest was not read (pass-5 F-84).

The scratch copies were named `<entry index>-<name>`, and the tools report the copy's name: native_strings and
native_exports keyed their results `004-libapp.so`, elf_checksec answered `"lib": "010-libimagedecoder.so"` (seen on
LocalSend and Mihon). And elf_checksec, native_crypto_constants, so_xrefs, rop_gadgets and the patch tools analyse
"the largest lib" of an APK: when that one was over the per-entry cap they analysed the next one down without a word.
"""

import struct
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.native import NativeHandler, _extract_native_libs
from android_re_mcp.handlers.sosec import SoSecHandler

LIB = (Path(__file__).parent / "fixtures" / "libjni_fixture.so").read_bytes()


def _apk(path: Path, entries: dict, stored: bool = True) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def test_extracted_copies_keep_the_library_name(tmp_path):
    apk = _apk(tmp_path / "a.apk", {"lib/arm64-v8a/libone.so": LIB, "lib/arm64-v8a/libtwo.so": LIB})
    files = _extract_native_libs(str(apk), "arm64-v8a")
    assert sorted(f.name for f in files) == ["libone.so", "libtwo.so"]
    assert len({f.parent for f in files}) == 2  # still one directory per entry


@pytest.mark.parametrize("tool, key", [("native_strings", "results"), ("native_exports", "exports")])
def test_the_multi_library_tools_key_results_by_library_name(tmp_path, tool, key):
    apk = _apk(tmp_path / "a.apk", {"lib/arm64-v8a/libone.so": LIB, "lib/arm64-v8a/libtwo.so": LIB})
    out = getattr(NativeHandler(), tool)({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    assert sorted(out["output"][key]) == ["libone.so", "libtwo.so"]


def test_elf_checksec_names_the_library_it_read(tmp_path):
    apk = _apk(tmp_path / "a.apk", {"lib/arm64-v8a/libsmall.so": LIB[:4096] + b"\0" * 16, "lib/arm64-v8a/libcore.so": LIB})
    out = SoSecHandler().elf_checksec({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    assert out["output"]["lib"] == "libcore.so"


@pytest.mark.parametrize("tool", ["elf_checksec", "native_crypto_constants", "rop_gadgets"])
def test_an_unread_largest_library_is_an_error_not_the_next_one_down(tmp_path, monkeypatch, tool):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_ENTRY_MB", "1")
    apk = _apk(tmp_path / "a.apk", {"lib/arm64-v8a/libcore.so": LIB, "lib/arm64-v8a/libhuge.so": b"\x7fELF" + b"\0" * (2 << 20)})
    out = getattr(SoSecHandler(), tool)({"apk_path": str(apk)})
    assert out["status"] == "error", out
    assert "lib/arm64-v8a/libhuge.so" in out["error"] and "1 MB per-entry cap" in out["error"]
    assert "ANDROID_RE_MCP_MAX_ENTRY_MB" in out["hint"]


def test_a_smaller_unreadable_library_does_not_stop_the_largest(tmp_path):
    apk = _apk(tmp_path / "a.apk", {"lib/arm64-v8a/libcore.so": LIB, "lib/arm64-v8a/libtiny.so": b"\x7fELF" + b"\0" * 60})
    data = bytearray(apk.read_bytes())
    with zipfile.ZipFile(apk) as zf:
        info = zf.getinfo("lib/arm64-v8a/libtiny.so")
    name_len, extra_len = struct.unpack_from("<HH", data, info.header_offset + 26)
    data[info.header_offset + 30 + name_len + extra_len + 10] ^= 0xFF  # break the CRC of the small entry
    apk.write_bytes(bytes(data))
    out = SoSecHandler().elf_checksec({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    assert out["output"]["lib"] == "libcore.so"
