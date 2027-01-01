"""GAP-6: native_initializers reads what a library runs at load and unload, the way the loader does.

Fixtures in fixtures/native_init/ are NDK 29 builds of initializers.c (build_initializers.sh, PROVENANCE.md): one
library per relocation form the tool decodes. Every expected address below is what llvm-readelf -d/-r and llvm-nm
printed for that file (recorded in PROVENANCE.md).
"""
from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.elfinit import ElfError, _sleb128, native_initializers_data
from android_re_mcp.handlers.sosec import SoSecHandler

FIX = Path(__file__).parent / "fixtures" / "native_init"

# library -> (relocation format, DT_INIT, DT_FINI, init_array [early_init, legacy_init, late_init],
#             fini_array [__on_dlclose_late, __on_dlclose, fini_hook], JNI_OnLoad)
# (ARM32 is built Thumb: readelf's DT_INIT 0x50d and DT_FINI 0x525 carry the Thumb bit, the code is at 0x50c/0x524)
EXPECTED = {
    "libinit_arm64.so": ("RELA", 0x7FC, 0x810, [0x7C0, 0x7FC, 0x7D4], [0x778, 0x760, 0x7E8], 0x824),
    "libinit_arm64_aps2.so": ("ANDROID_RELA (APS2)", 0x7F4, 0x808, [0x7B8, 0x7F4, 0x7CC], [0x770, 0x758, 0x7E0], 0x81C),
    "libinit_arm64_relr.so": ("ANDROID_RELR", 0x47BC, 0x47D0, [0x4780, 0x47BC, 0x4794], [0x4738, 0x4720, 0x47A8], 0x47E4),
    "libinit_armv7.so": ("REL", 0x50C, 0x524, [0x4C4, 0x50C, 0x4DC], [0x454, 0x42C, 0x4F4], 0x53C),
}
MANY = {"libinit_arm64_aps2.so", "libinit_arm64_relr.so"}  # built with -DMANY_ENTRIES: 100 more late_init slots
INIT_NAMES = ["early_init", "legacy_init", "late_init"]
FINI_NAMES = ["__on_dlclose_late", "__on_dlclose", "fini_hook"]


def _read(name: str) -> dict:
    return native_initializers_data(name, (FIX / name).read_bytes())


@pytest.mark.parametrize("lib", sorted(EXPECTED))
def test_each_relocation_form_resolves_the_arrays(lib):
    fmt, init, fini, init_targets, fini_targets, onload = EXPECTED[lib]
    out = _read(lib)
    assert any(f.startswith(fmt + " (") for f in out["relocations"]), out["relocations"]
    resolved = out["init_array"][:3]
    assert [int(e["target"], 16) for e in resolved] == init_targets
    assert [e["symbol"] for e in resolved] == INIT_NAMES
    assert [e["via"] for e in resolved] == ["relative", "absolute", "relative"]
    assert resolved[1]["relocation_symbol"] == "legacy_init"
    assert [int(e["target"], 16) for e in out["fini_array"]] == fini_targets
    assert [e["symbol"] for e in out["fini_array"]] == FINI_NAMES
    assert all(e["executable"] for e in resolved + out["fini_array"])
    assert int(out["init"]["target"], 16) == init and out["init"]["symbol"] == "legacy_init"
    assert int(out["fini"]["target"], 16) == fini and out["fini"]["symbol"] == "legacy_fini"
    assert int(out["jni"]["JNI_OnLoad"]["target"], 16) == onload
    assert out["notes"] == []


@pytest.mark.parametrize("lib", sorted(EXPECTED))
def test_minus_one_sentinel_is_skipped(lib):
    last = _read(lib)["init_array"][-1]
    assert last["target"] is None and last["sentinel"] is True
    assert "skips" in last["note"]


@pytest.mark.parametrize("lib", sorted(MANY))
def test_many_slots_span_relr_bitmaps_and_aps2_groups(lib):
    """100 more slots: RELR needs several bitmap words (llvm-readelf: ANDROID_RELRSZ 0x18), APS2 groups them."""
    out = _read(lib)
    late = EXPECTED[lib][3][2]
    entries = out["init_array"]
    assert len(entries) == 104  # INIT_ARRAYSZ 832 bytes
    assert [int(e["target"], 16) for e in entries[3:103]] == [late] * 100
    assert all(e["via"] == "relative" and e["symbol"] == "late_init" for e in entries[3:103])


def test_thumb_targets_are_named_and_flagged():
    out = _read("libinit_armv7.so")
    assert [e.get("thumb") for e in out["init_array"][:3]] == [True, True, True]
    assert out["init"]["thumb"] is True and out["jni"]["JNI_OnLoad"]["thumb"] is True
    # crtbegin's __on_dlclose helpers are ARM code: no Thumb bit
    assert [e.get("thumb") for e in out["fini_array"]] == [None, None, True]


def test_arrays_are_zero_on_disk_so_relocations_are_needed():
    """Why the relocation walk is needed: lld leaves every slot but the -1 zero on disk (llvm-readelf -x)."""
    data = (FIX / "libinit_arm64_aps2.so").read_bytes()
    start, size = _section(data, ".init_array")
    assert size == 832
    assert data[start:start + size - 8] == b"\0" * (size - 8) and data[start + size - 8:start + size] == b"\xff" * 8


def test_jni_entry_points():
    out = _read("libinit_arm64.so")
    onload, onunload = out["jni"]["JNI_OnLoad"], out["jni"]["JNI_OnUnload"]
    assert onload["present"] and onload["target"] == "0x824" and onload["file_offset"] == "0x824"
    assert onunload["present"] and onunload["symbol"] == "JNI_OnUnload"


def test_stripped_library_keeps_targets_and_names_only_code_symbols():
    out = _read("libinit_arm64_stripped.so")
    assert out["symbols"] == "dynsym"
    assert [int(e["target"], 16) for e in out["init_array"][:3]] == [0x7C0, 0x7FC, 0x7D4]
    # the only exported symbol below the static constructors is fixture_tag, a constant in .rodata (0x5b0): not a
    # name for code, so they stay unnamed; the exported legacy_init keeps its name
    assert [e["symbol"] for e in out["init_array"][:3]] == [None, "legacy_init", None]


def _dyn_entries(data: bytes) -> list[tuple[int, int, int]]:
    """(file position, tag, value) of each dynamic entry, found through PT_DYNAMIC (64-bit)."""
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(phnum):
        p_type, _f, p_offset, _v, _p, p_filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * phentsize)
        if p_type == 2:
            return [(p_offset + j, *struct.unpack_from("<qQ", data, p_offset + j)) for j in range(0, p_filesz, 16)]
    raise AssertionError("no PT_DYNAMIC")


def _section(data: bytes, name: str) -> tuple[int, int]:
    """(file offset, size) of a section by name, from the section headers (64-bit)."""
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    names_off = struct.unpack_from("<Q", data, shoff + shstrndx * shentsize + 0x18)[0]
    for i in range(shnum):
        sh_name, = struct.unpack_from("<I", data, shoff + i * shentsize)
        if data[names_off + sh_name:].split(b"\0", 1)[0] == name.encode():
            return struct.unpack_from("<QQ", data, shoff + i * shentsize + 0x18)
    raise AssertionError(name)


def test_a_target_written_in_the_file_is_read_from_the_file():
    """Derived from libinit_arm64.so: RELA switched off (DT_RELASZ 0) and early_init's address written into the
    first .init_array slot, as a non-PIC or hand-patched library has it."""
    data = bytearray((FIX / "libinit_arm64.so").read_bytes())
    for pos, tag, _val in _dyn_entries(bytes(data)):
        if tag == 8:  # DT_RELASZ
            struct.pack_into("<Q", data, pos + 8, 0)
    start, _size = _section(bytes(data), ".init_array")
    struct.pack_into("<Q", data, start, 0x7C0)
    out = native_initializers_data("patched.so", bytes(data))
    first, second = out["init_array"][0], out["init_array"][1]
    assert first["via"] == "file" and first["target"] == "0x7c0" and first["symbol"] == "early_init"
    assert second["target"] is None and "0 on disk" in second["note"]


def test_sleb128_matches_bionic():
    assert _sleb128(bytes([0x02]), 0) == (2, 1)
    assert _sleb128(bytes([0x7E]), 0) == (-2, 1)
    assert _sleb128(bytes([0x80, 0x7F]), 0) == (-128, 2)
    with pytest.raises(ElfError):
        _sleb128(bytes([0x80]), 0)


def test_a_truncated_aps2_table_is_a_note_not_a_crash():
    data = bytearray((FIX / "libinit_arm64_aps2.so").read_bytes())
    for pos, tag, _val in _dyn_entries(bytes(data)):
        if tag == 0x60000012:  # DT_ANDROID_RELASZ: cut the packed stream short
            struct.pack_into("<Q", data, pos + 8, 7)
    out = native_initializers_data("cut.so", bytes(data))
    assert any("APS2" in n for n in out["notes"]), out["notes"]


def test_not_an_elf_is_refused():
    with pytest.raises(ElfError):
        native_initializers_data("x", b"not an elf at all" * 4)


def test_tool_reads_a_library_inside_an_apk(tmp_path):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libinit.so", (FIX / "libinit_arm64.so").read_bytes())
    res = SoSecHandler().native_initializers({"apk_path": str(apk), "abi": "arm64-v8a"})
    assert res["status"] == "ok", res
    assert [e["symbol"] for e in res["output"]["init_array"][:3]] == INIT_NAMES


def test_tool_refuses_a_non_elf(tmp_path):
    bad = tmp_path / "bad.so"
    bad.write_bytes(b"\0" * 128)
    res = SoSecHandler().native_initializers({"so_path": str(bad)})
    assert res["status"] == "error" and "not a readable ELF" in res["error"]
