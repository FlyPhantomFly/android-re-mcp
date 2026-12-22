"""pass-2 F-52: the section reader behind so_xrefs, rop_gadgets and the VA mapping reads ELF32.

``_elf_sections`` took ``sh_flags`` of a 32-bit section header from offset 24 (that is ``sh_link``), so
no section of an armeabi-v7a or x86 library ever looked executable or allocated: ``so_xrefs`` and
``rop_gadgets`` returned an honest-looking zero, and the crypto-constant and string-patch tools lost
their virtual addresses. Every existing sosec fixture was ELF64, which is why nothing noticed.
"""

from __future__ import annotations

import struct

import pytest

from android_re_mcp.handlers import sosec
from android_re_mcp.handlers.sosec import SoSecHandler

try:
    import capstone
except ImportError:  # the tests that decode skip one by one
    capstone = None
needs_capstone = pytest.mark.skipif(capstone is None, reason="capstone is not installed")

SHF_ALLOC, SHF_EXEC = 0x2, 0x4


def build_elf32(sections, machine=40):
    """ELF32 little-endian with (name, content, vaddr, flags) sections, section headers at the end.

    Layout: ehdr (52) | contents | .shstrtab | section headers (null first).
    """
    names = b"\0"
    name_at = {}
    for name, *_ in sections:
        name_at[name] = len(names)
        names += name.encode() + b"\0"
    name_at[".shstrtab"] = len(names)
    names += b".shstrtab\0"

    body, placed, pos = b"", [], 52
    for name, content, vaddr, flags in sections:
        pad = (-pos) % 4
        body += b"\0" * pad + content
        pos += pad
        placed.append((name, pos, len(content), vaddr, flags))
        pos += len(content)
    off_names = pos
    body += names
    pos += len(names)
    off_sh = (pos + 3) & ~3
    body += b"\0" * (off_sh - pos)

    sh = struct.pack("<10I", *([0] * 10))
    for name, off, size, vaddr, flags in placed:
        sh += struct.pack("<10I", name_at[name], 1, flags, vaddr, off, size, 0, 0, 4, 0)
    sh += struct.pack("<10I", name_at[".shstrtab"], 3, 0, 0, off_names, len(names), 0, 0, 1, 0)
    ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8)
    hdr = ident + struct.pack("<HHIIIIIHHHHHH", 3, machine, 1, 0, 0, off_sh, 0, 52, 0, 0, 40,
                              len(sections) + 2, len(sections) + 1)
    return hdr + body + sh


ARM_MOV_R0_R1 = bytes.fromhex("0100a0e1")
ARM_BX_LR = bytes.fromhex("1eff2fe1")
ARM_POP_R4_PC = bytes.fromhex("1080bde8")


def _so(tmp_path, blob, name="lib32.so"):
    path = tmp_path / name
    path.write_bytes(blob)
    return str(path)


def test_elf32_section_flags_come_from_sh_flags():
    blob = build_elf32([(".text", ARM_MOV_R0_R1 + ARM_BX_LR, 0x1000, SHF_ALLOC | SHF_EXEC),
                        (".rodata", b"hello\0", 0x2000, SHF_ALLOC)])
    by_name = {s["name"]: s for s in sosec._elf_sections(blob)}
    assert by_name[".text"]["flags"] == SHF_ALLOC | SHF_EXEC
    assert by_name[".rodata"]["flags"] == SHF_ALLOC
    assert by_name[".text"]["vaddr"] == 0x1000 and by_name[".rodata"]["vaddr"] == 0x2000
    assert [s["name"] for s in sosec._exec_sections(blob)] == [".text"]


@needs_capstone
def test_so_xrefs_finds_a_branch_in_an_elf32_arm_library(tmp_path):
    bl = struct.pack("<I", 0xEB00000D)  # at 0x1004 -> 0x1004 + 8 + 13 * 4 = 0x1040
    so = _so(tmp_path, build_elf32([(".text", ARM_MOV_R0_R1 + bl, 0x1000, SHF_ALLOC | SHF_EXEC)]))
    out = SoSecHandler().so_xrefs({"so_path": so, "address": "0x1040"})["output"]
    assert out["total"] == 1 and out["refs"][0]["kind"] == "branch" and out["refs"][0]["address"] == 0x1004
    assert out["arch"] == "arm"


@needs_capstone
def test_so_xrefs_finds_a_call_in_an_elf32_x86_library(tmp_path):
    call = bytes.fromhex("e83b000000")  # call 0x1040 from 0x1000
    so = _so(tmp_path, build_elf32([(".text", call + b"\xc3", 0x1000, SHF_ALLOC | SHF_EXEC)], machine=3))
    out = SoSecHandler().so_xrefs({"so_path": so, "address": "0x1040"})["output"]
    assert out["total"] == 1 and out["refs"][0]["insn"].startswith("call") and out["arch"] == "x86"


@needs_capstone
def test_rop_gadgets_finds_a_gadget_in_an_elf32_arm_library(tmp_path):
    so = _so(tmp_path, build_elf32([(".text", ARM_MOV_R0_R1 + ARM_BX_LR, 0x1000, SHF_ALLOC | SHF_EXEC)]))
    out = SoSecHandler().rop_gadgets({"so_path": so})["output"]
    assert [g["gadget"] for g in out["gadgets"]] == ["mov r0, r1; bx lr"]


@needs_capstone
def test_data_only_sections_are_still_not_scanned_as_code(tmp_path):
    so = _so(tmp_path, build_elf32([(".rodata", ARM_MOV_R0_R1 + ARM_BX_LR, 0x1000, SHF_ALLOC)]))
    assert SoSecHandler().rop_gadgets({"so_path": so})["output"]["total"] == 0


def test_crypto_constants_get_a_virtual_address_in_an_elf32_library(tmp_path):
    sbox = bytes.fromhex("637C777BF26B6FC53001672BFED7AB76")
    so = _so(tmp_path, build_elf32([(".rodata", b"pad!" + sbox, 0x3000, SHF_ALLOC)]))
    hits = SoSecHandler().native_crypto_constants({"so_path": so})["output"]["constants"]
    sbox_hit = next(h for h in hits if h["name"] == "AES s-box")
    assert sbox_hit["va"] == 0x3004


def test_native_patch_string_reports_the_virtual_address_in_an_elf32_library(tmp_path):
    so = _so(tmp_path, build_elf32([(".rodata", b"xx" + b"secret-host\0", 0x4000, SHF_ALLOC)]))
    out = SoSecHandler().native_patch_string({
        "so_path": so, "expected_text": "secret-host", "replacement_text": "other-host"})
    assert out["status"] == "ok", out
    assert out["output"]["sites"][0]["address"] == "0x4002"
