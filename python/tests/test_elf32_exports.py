"""pass-2 F-35: the pure-Python export parser reads ELF32 (armeabi-v7a, x86) correctly.

It is the fallback after readelf and nm, so a host without binutils (Windows, a slim
container) used to see every 32-bit library as exporting nothing: the section-table fields
were read from the ELF64 neighbourhood and Elf32_Sym was unpacked in the Elf64_Sym order.
The expected values below come from an independent reader (pyelftools) and from readelf
where it is installed, not from the parser under test.
"""

from __future__ import annotations

import shutil
import struct
import subprocess

import pytest

from android_re_mcp.handlers.native import NativeHandler

STB_GLOBAL, STB_WEAK, STB_LOCAL = 1, 2, 0
STT_OBJECT, STT_FUNC, STT_NOTYPE = 1, 2, 0


def build_elf32(path, endian="<", machine=40, symbols=None, shnum_gap=0):
    """A minimal ELF32 shared object: null, .dynsym, .dynstr, .shstrtab sections.

    symbols: [(name, value, size, bind, type, shndx)]; shndx 0 is an import.
    """
    symbols = symbols if symbols is not None else [
        ("foo", 0x1000, 8, STB_GLOBAL, STT_FUNC, 1),
        ("bar", 0x2000, 4, STB_GLOBAL, STT_OBJECT, 1),
    ]
    dynstr = b"\0"
    name_off = {}
    for name, *_ in symbols:
        name_off[name] = len(dynstr)
        dynstr += name.encode() + b"\0"
    dynsym = struct.pack(endian + "IIIBBH", 0, 0, 0, 0, 0, 0)
    for name, value, size, bind, typ, shndx in symbols:
        dynsym += struct.pack(endian + "IIIBBH", name_off[name], value, size, (bind << 4) | typ, 0, shndx)
    shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0"
    ehsize = 52
    off_dynsym = ehsize
    off_dynstr = off_dynsym + len(dynsym)
    off_shstr = off_dynstr + len(dynstr)
    off_sh = (off_shstr + len(shstr) + 3) & ~3

    def shdr(name, typ, flags, off, size, link, info, align, entsize):
        return struct.pack(endian + "IIIIIIIIII", name, typ, flags, 0, off, size, link, info, align, entsize)

    sh = shdr(0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh += shdr(1, 11, 2, off_dynsym, len(dynsym), 2, 1, 4, 16)   # .dynsym -> section 2
    sh += shdr(9, 3, 2, off_dynstr, len(dynstr), 0, 0, 1, 0)     # .dynstr
    sh += shdr(17, 3, 0, off_shstr, len(shstr), 0, 0, 1, 0)      # .shstrtab
    ident = b"\x7fELF" + bytes([1, 1 if endian == "<" else 2, 1, 0]) + bytes(8)
    # e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize,
    # e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx  (the last three sit at 46/48/50)
    hdr = ident + struct.pack(endian + "HHIIIIIHHHHHH", 3, machine, 1, 0, 0, off_sh, 0, ehsize, 0, 0, 40, 4, 3)
    assert len(hdr) == ehsize
    body = hdr + dynsym + dynstr + shstr
    body += b"\0" * (off_sh - len(body)) + sh
    path.write_bytes(body)
    return path


def rows(exports):
    return [(e["name"], e["type"], e["bind"], e["size"], e["address"]) for e in exports]


EXPECTED = [("foo", "FUNC", "GLOBAL", "8", 0x1000), ("bar", "OBJECT", "GLOBAL", "4", 0x2000)]


def test_elf32_little_endian_arm_exports_are_read(tmp_path):
    so = build_elf32(tmp_path / "libarm.so")
    assert rows(NativeHandler()._parse_elf_exports(so)) == EXPECTED


def test_elf32_x86_exports_are_read(tmp_path):
    so = build_elf32(tmp_path / "libx86.so", machine=3)
    assert rows(NativeHandler()._parse_elf_exports(so)) == EXPECTED


def test_elf32_big_endian_exports_are_read(tmp_path):
    so = build_elf32(tmp_path / "libbe.so", endian=">", machine=8)
    assert rows(NativeHandler()._parse_elf_exports(so)) == EXPECTED


def test_elf32_imports_locals_and_untyped_symbols_are_not_exports(tmp_path):
    so = build_elf32(tmp_path / "libmixed.so", symbols=[
        ("imported", 0, 0, STB_GLOBAL, STT_FUNC, 0),
        ("untyped", 0x10, 0, STB_GLOBAL, STT_NOTYPE, 1),
        ("weak_fn", 0x1100, 12, STB_WEAK, STT_FUNC, 1),
        ("local_obj", 0x3000, 16, STB_LOCAL, STT_OBJECT, 2),
    ])
    assert rows(NativeHandler()._parse_elf_exports(so)) == [
        ("weak_fn", "FUNC", "WEAK", "12", 0x1100),
        ("local_obj", "OBJECT", "LOCAL", "16", 0x3000),
    ]


def test_elf32_result_matches_an_independent_reader(tmp_path):
    from elftools.elf.elffile import ELFFile

    so = build_elf32(tmp_path / "libcheck.so", symbols=[
        ("alpha", 0x1000, 8, STB_GLOBAL, STT_FUNC, 1),
        ("beta", 0x2004, 4, STB_GLOBAL, STT_OBJECT, 1),
        ("gamma", 0x3008, 24, STB_WEAK, STT_FUNC, 1),
    ])
    with open(so, "rb") as fh:
        dynsym = ELFFile(fh).get_section_by_name(".dynsym")
        oracle = [(s.name, s["st_value"], s["st_size"]) for s in dynsym.iter_symbols()
                  if s["st_shndx"] != "SHN_UNDEF" and s.name]
    ours = [(e["name"], e["address"], int(e["size"])) for e in NativeHandler()._parse_elf_exports(so)]
    assert ours == oracle and len(ours) == 3


@pytest.mark.skipif(shutil.which("readelf") is None, reason="readelf not installed")
def test_elf32_result_matches_readelf(tmp_path):
    so = build_elf32(tmp_path / "libreadelf.so")
    handler = NativeHandler()
    via_readelf = handler._parse_readelf(subprocess.run(
        ["readelf", "--dyn-syms", "--wide", str(so)], capture_output=True, text=True).stdout)
    pure = handler._parse_elf_exports(so)
    assert [(e["name"], e["type"], e["size"], e["bind"]) for e in via_readelf] == \
           [(e["name"], e["type"], e["size"], e["bind"]) for e in pure]
    assert len(pure) == 2


def test_the_32_bit_section_table_fields_are_read_from_their_own_offsets(tmp_path):
    """e_shentsize, e_shnum and e_shstrndx sit at 46/48/50 in an ELF32 header (48/50/52 in the old code)."""
    so = build_elf32(tmp_path / "libhdr.so")
    data = bytearray(so.read_bytes())
    assert struct.unpack_from("<HHH", data, 46) == (40, 4, 3)
    assert rows(NativeHandler()._parse_elf_exports(so)) == EXPECTED


def test_the_parser_needs_no_section_name_table(tmp_path):
    """A garbage e_shstrndx changes nothing: sections are found by type, as the ELF64 tests already require."""
    so = build_elf32(tmp_path / "libnames.so")
    data = bytearray(so.read_bytes())
    data[50:52] = struct.pack("<H", 0x7777)
    so.write_bytes(bytes(data))
    assert rows(NativeHandler()._parse_elf_exports(so)) == EXPECTED
