"""Hermetic tests for the E-PY-16 native-ELF cherry-pick (handlers/sosec.py).

The fixtures are synthetic: a minimal ELF64/AArch64 image builder with
hand-encoded AArch64 instructions (BL, ADRP, ADD, MOV, RET, NOP), a
program-header builder for elf_checksec, and byte blobs for the crypto
constant scan. capstone-backed tests are guarded with importorskip; the
pure-Python tools (checksec, crypto constants, syscalls) always run.
"""

import struct
import sys

import pytest

from android_re_mcp.handlers.sosec import SoSecHandler

NOP = bytes.fromhex("1F2003D5")       # nop
RET = bytes.fromhex("C0035FD6")       # ret
MOVR = {  # mov x0, xN
    1: bytes.fromhex("E00301AA"),
    2: bytes.fromhex("E00302AA"),
    3: bytes.fromhex("E00303AA"),
}


def _bl(from_addr: int, to_addr: int) -> bytes:
    """AArch64 BL with the computed imm26 (target = bl_addr + imm*4)."""
    delta = (to_addr - from_addr) >> 2
    return struct.pack("<I", 0x94000000 | (delta & 0x3FFFFFF))


def _adrp(pc: int, page: int, reg: int = 0) -> bytes:
    """AArch64 ADRP Xreg, <page>."""
    imm21 = (page >> 12) - (pc >> 12)
    return struct.pack("<I", 0x90000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | reg)


def _add_imm(rd: int, rn: int, imm: int) -> bytes:
    """AArch64 ADD Xrd, Xrn, #imm (64-bit, no shift)."""
    return struct.pack("<I", 0x91000000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd)


def _elf64(sections: list[tuple[str, bytes, int, int]], machine: int = 183, e_type: int = 3) -> bytes:
    """Minimal ELF64-LE image: (name, content, vaddr, flags) sections.

    Layout: ehdr | contents (8-byte aligned from 0x40) | shstrtab | shdrs.
    """
    ehsize = 0x40
    contents = b""
    layout: list[tuple[str, int, int, int]] = []  # name, offset, size, vaddr
    pos = ehsize
    for name, content, vaddr, _flags in sections:
        pos = (pos + 7) & ~7
        layout.append((name, pos, len(content), vaddr))
        contents += b"\x00" * (pos - ehsize - len(contents)) + content
        pos += len(content)
    strtab = b"\x00" + b"".join(n.encode() + b"\x00" for n, _, _, _ in sections) + b".shstrtab\x00"
    strtab_off = (pos + 7) & ~7
    shoff = (strtab_off + len(strtab) + 7) & ~7

    shstr = {b"\x00": 0}
    for name, _, _, _ in sections:
        shstr[name.encode()] = strtab.index(name.encode())
    shstr[b".shstrtab"] = strtab.index(b".shstrtab")

    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<HHI", ehdr, 0x10, e_type, machine, 1)
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<IHHHHHH", ehdr, 0x30, 0, 0x40, 0, 0, 0x40, 2 + len(sections), len(sections) + 1)

    shdrs = bytearray(struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))  # SHT_NULL
    for name, off, size, vaddr in layout:
        shdrs += struct.pack("<IIQQQQIIQQ", shstr[name.encode()], 1, 0x2 | 0x4, vaddr, off, size, 0, 0, 4, 0)
    shdrs += struct.pack("<IIQQQQIIQQ", shstr[b".shstrtab"], 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0)

    return (bytes(ehdr) + contents
            + b"\x00" * (strtab_off - ehsize - len(contents)) + strtab
            + b"\x00" * (shoff - strtab_off - len(strtab)) + bytes(shdrs))


def _elf64_phdr(entries: list[tuple[int, int, bytes]], machine: int = 183) -> bytes:
    """Minimal ELF64 with program headers: (p_type, p_flags, content).

    Content blobs land right after the ehdr; the phdr table follows.
    """
    ehsize = 0x40
    contents = b""
    placed: list[tuple[int, int, int, int]] = []  # type, flags, offset, size
    pos = ehsize
    for p_type, p_flags, content in entries:
        pos = (pos + 7) & ~7
        placed.append((p_type, p_flags, pos, len(content)))
        contents += b"\x00" * (pos - ehsize - len(contents)) + content
        pos += len(content)
    phoff = pos
    phnum = len(entries)

    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into("<HHI", ehdr, 0x10, 3, machine, 1)
    struct.pack_into("<Q", ehdr, 0x20, phoff)
    struct.pack_into("<IHHHHHH", ehdr, 0x30, 0, 0x40, 0x38, phnum, 0x40, 0, 0)

    phdrs = b""
    for p_type, p_flags, off, size in placed:
        phdrs += struct.pack("<IIQQQQQQ", p_type, p_flags, off, 0x100000 + off, 0x100000 + off, size, size, 8)
    return bytes(ehdr) + contents + phdrs


def _elf64_with_dynsym(sym_names: list[str], extra_blob: bytes = b"", extra_dynamic: bytes = b"") -> bytes:
    """Sectionless ELF64 with PT_LOAD, PT_DYNAMIC, DT_STRTAB/DT_SYMTAB/DT_HASH.

    `sym_names` become real dynamic symbol entries; `extra_blob` is placed in the
    segment outside the symbol/string tables (to test that .rodata strings do not
    count as symbols).
    """
    strtab = b"\x00" + b"".join(n.encode() + b"\x00" for n in sym_names)
    st_name_off = {n: strtab.index(n.encode()) for n in sym_names}
    syms = bytearray(24)  # null symbol entry 0
    for n in sym_names:
        syms += struct.pack("<IBBHQQ", st_name_off[n], 0x12, 0, 0, 0, 0)
    nchain = 1 + len(sym_names)
    hashes = struct.pack("<III", 1, nchain, 0) + b"\x00" * (4 * nchain)

    def align8(b: bytes) -> bytes:
        return b + b"\x00" * ((-len(b)) % 8)

    str_blob = align8(strtab)
    sym_off = len(str_blob)
    hash_off = sym_off + len(syms)
    payload = str_blob + bytes(syms) + hashes + extra_blob
    dyn_placeholder = b"\x00" * 128
    blob = bytearray(_elf64_phdr([
        (1, 5, payload),
        (0x6474E551, 0x6, b""),
        (0x6474E552, 0x4, b""),
        (2, 0x6, dyn_placeholder),
    ]))
    phoff = struct.unpack_from("<Q", blob, 0x20)[0]
    load_va = dyn_file_off = 0
    for i in range(4):
        b = phoff + i * 0x38
        p_type = struct.unpack_from("<I", blob, b)[0]
        if p_type == 1:
            load_va = struct.unpack_from("<Q", blob, b + 16)[0]
        elif p_type == 2:
            dyn_file_off = struct.unpack_from("<Q", blob, b + 8)[0]
    tags = [
        (5, load_va + 0),                     # DT_STRTAB
        (10, len(strtab)),                    # DT_STRSZ
        (6, load_va + sym_off),               # DT_SYMTAB
        (4, load_va + hash_off),              # DT_HASH
        (24, 0),                              # DT_BIND_NOW
        (0x6FFFFFFB, 1),                      # DT_FLAGS_1 NOW
    ]
    packed = b"".join(struct.pack("<QQ", t, v) for t, v in tags) + struct.pack("<QQ", 0, 0)
    assert len(packed) <= 128
    blob[dyn_file_off:dyn_file_off + len(packed)] = packed
    return bytes(blob)


# ── so_xrefs ──────────────────────────────────────────────────────────────

try:
    import capstone  # noqa: F401
except ImportError:  # pragma: no cover - exercised only without the extra
    capstone = None

requires_capstone = pytest.mark.skipif(
    capstone is None, reason="capstone not installed"
)


def _xrefs(blob: bytes, address: str) -> dict:
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(blob)
        path = fh.name
    return SoSecHandler().so_xrefs({"so_path": path, "address": address})


@requires_capstone
def test_so_xrefs_finds_branch_and_adrp_add():
    blob = _elf64([(".text", NOP + _bl(0x1004, 0x1040) + _adrp(0x1008, 0x2000) + _add_imm(0, 0, 0x10), 0x1000, 0x6)])
    out = _xrefs(blob, "0x1040")["output"]
    assert out["total"] == 1
    assert out["refs"][0]["kind"] == "branch"
    assert out["refs"][0]["insn"].startswith("bl ")

    out2 = _xrefs(blob, "0x2010")["output"]  # adrp 0x2000 + add #0x10
    assert out2["total"] == 1
    assert out2["refs"][0]["kind"] == "adrp+add"
    assert out2["refs"][0]["insn"].startswith("add ")


@requires_capstone
def test_so_xrefs_empty_target_reports_zero_honestly():
    blob = _elf64([(".text", NOP * 2, 0x1000, 0x6)])
    out = _xrefs(blob, "0xdeadbeef")["output"]
    assert out["total"] == 0
    assert out["refs"] == []
    assert "literal pools" in out["note"]


# ── rop_gadgets ───────────────────────────────────────────────────────────

@requires_capstone
def test_rop_gadgets_finds_runs_and_breaks_at_branches():
    code = (
        MOVR[1] + RET                    # 0x1000: gadget "mov x0, x1; ret"
        + MOVR[2] + _bl(0x100C, 0x1000)  # 0x1008/0x100C: branch splits the run
        + MOVR[3] + RET                  # 0x1010: gadget "mov x0, x3; ret"
    )
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(_elf64([(".text", code, 0x1000, 0x6)]))
        path = fh.name
    out = SoSecHandler().rop_gadgets({"so_path": path})["output"]
    texts = [g["gadget"] for g in out["gadgets"]]
    assert "mov x0, x1; ret" in texts
    assert "mov x0, x3; ret" in texts
    assert not any("x2" in t for t in texts)  # the bl broke that run
    assert out["arch"] == "arm64"


@requires_capstone
def test_rop_gadgets_filter_narrows():
    code = MOVR[1] + RET + MOVR[3] + RET
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(_elf64([(".text", code, 0x1000, 0x6)]))
        path = fh.name
    out = SoSecHandler().rop_gadgets({"so_path": path, "filter": "x1"})["output"]
    assert out["total"] == 1
    assert out["gadgets"][0]["gadget"] == "mov x0, x1; ret"


@requires_capstone
def test_rop_gadgets_cap_keeps_total_and_hints(monkeypatch):
    code = b"".join(MOVR[1] + RET for _ in range(5))
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(_elf64([(".text", code, 0x1000, 0x6)]))
        path = fh.name
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "2")
    out = SoSecHandler().rop_gadgets({"so_path": path})["output"]
    assert out["total"] == 5
    assert len(out["gadgets"]) == 2
    assert out["truncated"] is True
    assert "filter" in out["hint"]


# ── elf_checksec ──────────────────────────────────────────────────────────

def test_elf_checksec_hardened_elf(tmp_path):
    blob = _elf64_with_dynsym(["__stack_chk_fail", "__memcpy_chk"])
    path = tmp_path / "hardened.so"
    path.write_bytes(blob)
    out = SoSecHandler().elf_checksec({"so_path": str(path)})["output"]
    f = out["features"]
    assert f["pie"]["value"] is True
    assert f["nx"]["value"] is True
    assert f["relro"]["value"] == "full"
    assert f["canary"]["value"] is True
    assert f["fortify"]["value"] is True
    assert "__memcpy_chk" in out["notes"][0]
    assert out["hardened"] == "5/5"


def test_elf_checksec_flags_rwx_stack_and_rpath():
    dynamic = struct.pack("<QQ", 29, 0)                 # DT_RUNPATH (val = strtab offset, presence only)
    blob = _elf64_phdr([
        (0x6474E551, 0x7, b""),                          # PT_GNU_STACK RWX
        (2, 0x6, dynamic),
    ])
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(blob)
        path = fh.name
    out = SoSecHandler().elf_checksec({"so_path": path})["output"]
    f = out["features"]
    assert f["nx"]["value"] is False
    assert "executable" in f["nx"]["detail"]
    assert f["relro"]["value"] is False
    assert f["runpath"]["value"] is True


def test_elf_checksec_rejects_non_elf(tmp_path):
    bad = tmp_path / "nope.so"
    bad.write_bytes(b"MZ\x00\x00" + b"\x00" * 100)
    result = SoSecHandler().elf_checksec({"so_path": str(bad)})
    assert result["status"] == "error"
    assert "not an ELF" in result["error"]


# ── native_crypto_constants ───────────────────────────────────────────────

def _sha_images() -> dict[str, bytes]:
    """The six SHA-family IV byte images, derived from their definitions (not copied
    from the handler): SHA-2's IVs are the first 32 or 64 fractional bits of the
    square roots of the first eight primes; SHA-1/MD5 use the fixed words of
    RFC 1321 section 3.3 and FIPS 180-4 section 5.3.1."""
    from math import isqrt

    primes = (2, 3, 5, 7, 11, 13, 17, 19)
    h256 = [isqrt(p << 64) & 0xFFFFFFFF for p in primes]
    h512 = [isqrt(p << 128) & 0xFFFFFFFFFFFFFFFF for p in primes]
    assert h256[0] == 0x6A09E667 and h512[0] == 0x6A09E667F3BCC908  # FIPS 180-4 5.3.3 / 5.3.5
    md5 = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    return {
        "SHA-256 IV (BE)": struct.pack(">4I", *h256[:4]),
        "SHA-256 IV (LE)": struct.pack("<4I", *h256[:4]),
        "SHA-512 IV (BE)": struct.pack(">2Q", *h512[:2]),
        "SHA-512 IV (LE)": struct.pack("<2Q", *h512[:2]),
        "SHA-1/MD5 IV (BE)": struct.pack(">4I", *md5),
        "SHA-1/MD5 IV (LE)": struct.pack("<4I", *md5),
    }


def test_crypto_constant_sha_rows_match_their_definitions():
    rows = {label: pattern for label, pattern, _ in SoSecHandler._CONSTANTS}
    images = _sha_images()
    for label, expected in images.items():
        assert rows.get(label) == expected, label
    # every row that claims to be a SHA IV must be one of the six real images
    for label, pattern, _ in SoSecHandler._CONSTANTS:
        if label.startswith("SHA"):
            assert pattern in images.values(), label


@pytest.mark.parametrize("label", sorted(_sha_images()))
def test_crypto_constants_finds_each_sha_image(label, tmp_path):
    blob = _elf64([(".rodata", b"\x00" * 8 + _sha_images()[label] + b"\x00" * 8, 0x4000, 0x2)])
    path = tmp_path / "libsha.so"
    path.write_bytes(blob)
    out = SoSecHandler().native_crypto_constants({"so_path": str(path)})["output"]
    assert label in {c["name"] for c in out["constants"]}


def test_crypto_constants_found_with_offsets_and_va():
    aes = bytes.fromhex("637C777BF26B6FC53001672BFED7AB76")
    sha256_le = _sha_images()["SHA-256 IV (LE)"]
    b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    blob = _elf64([(".rodata", b"\x00" * 16 + aes + b"\xAA" * 3 + sha256_le + b64, 0x4000, 0x2)])
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(blob)
        path = fh.name
    out = SoSecHandler().native_crypto_constants({"so_path": path})["output"]
    by_name = {c["name"]: c for c in out["constants"]}
    assert by_name["AES s-box"]["offset"] == 80  # file offset: section at 64 + 16 in-section
    assert by_name["AES s-box"]["va"] == 0x4010  # vaddr 0x4000 + (file offset 80 - section offset 64)
    assert by_name["SHA-256 IV (LE)"]["offset"] == 80 + 16 + 3
    assert by_name["Base64 (std)"]["name"]
    assert "AES inverse s-box" not in by_name  # not in the blob → absent


def test_crypto_constants_absent_reports_zero():
    blob = _elf64([(".rodata", b"\x00" * 64, 0x4000, 0x2)])
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(blob)
        path = fh.name
    out = SoSecHandler().native_crypto_constants({"so_path": path})["output"]
    assert out["total"] == 0


# ── syscall_lookup ────────────────────────────────────────────────────────

def test_syscall_lookup_number_exact():
    out = SoSecHandler().syscall_lookup({"arch": "arm64", "number": 56})["output"]
    assert out["total"] == 1
    assert out["matches"][0] == {"number": 56, "name": "openat"}
    assert out["source"].startswith("bundled from Linux kernel headers")


def test_syscall_lookup_name_search_and_unknown_number():
    out = SoSecHandler().syscall_lookup({"name": "clone3"})["output"]
    assert {"number": 435, "name": "clone3"} in out["matches"]
    out2 = SoSecHandler().syscall_lookup({"arch": "x86_64", "number": 999999})["output"]
    assert out2["matches"][0]["name"] is None
    assert "not in the table" in out2["matches"][0]["note"]


def test_syscall_lookup_rejects_other_arch():
    result = SoSecHandler().syscall_lookup({"arch": "mips"})
    assert result["status"] == "error"
    assert "not supported" in result["error"]


def test_syscall_lookup_requires_input():
    result = SoSecHandler().syscall_lookup({})
    assert result["status"] == "error"


# ── shared plumbing ───────────────────────────────────────────────────────

def test_capstone_tools_missing_tool_without_capstone(tmp_path, monkeypatch):
    so = tmp_path / "libx.so"
    so.write_bytes(_elf64([(".text", NOP * 2, 0x1000, 0x6)]))
    monkeypatch.setitem(sys.modules, "capstone", None)
    for tool in ("so_xrefs", "rop_gadgets"):
        args = {"so_path": str(so), "address": "0x1000"} if tool == "so_xrefs" else {"so_path": str(so)}
        result = getattr(SoSecHandler(), tool)(args)
        assert result["status"] == "missing_tool", tool
        assert "capstone" in result["error"]


def test_load_requires_input(tmp_path):
    result = SoSecHandler().so_xrefs({"address": "0x1000"})
    assert result["status"] == "error"
    assert "so_path or apk_path" in result["error"]


def test_load_missing_so_path(tmp_path):
    result = SoSecHandler().so_xrefs({"so_path": str(tmp_path / "no.so"), "address": "0x1000"})
    assert result["status"] == "error"
    assert "not found" in result["error"]


def test_unsupported_machine_degrades(tmp_path):
    # x86 (machine 3) is supported; MIPS (8) is not — honest error, not a crash
    blob = bytearray(_elf64([(".text", NOP * 2, 0x1000, 0x6)]))
    struct.pack_into("<H", blob, 0x12, 8)  # e_machine = MIPS
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as fh:
        fh.write(bytes(blob))
        path = fh.name
    result = SoSecHandler().so_xrefs({"so_path": path, "address": "0x1000"})
    assert result["status"] == "error"
    assert "not supported" in result["error"]


def test_unsupported_machine_degrades_even_without_capstone(tmp_path, monkeypatch):
    """Machine support is decided before the optional capstone import."""
    monkeypatch.setitem(sys.modules, "capstone", None)
    blob = bytearray(_elf64([(".text", NOP * 2, 0x1000, 0x6)]))
    struct.pack_into("<H", blob, 0x12, 8)  # e_machine = MIPS
    so = tmp_path / "mips.so"
    so.write_bytes(bytes(blob))
    result = SoSecHandler().so_xrefs({"so_path": str(so), "address": "0x1000"})
    assert result["status"] == "error"
    assert "not supported" in result["error"]


# ── native_patch_* write path ─────────────────────────────────────────────

def _elf64_phdr_bss(entries, bss_pad: int, machine: int = 183) -> bytes:
    """_elf64_phdr with the LAST segment's memsz extended past filesz (BSS)."""
    import struct as _struct

    blob = bytearray(_elf64_phdr(entries, machine=machine))
    # the last phdr is at the end of the file: p_memsz is the 7th Q of 8 fields
    phoff = _struct.unpack_from("<Q", blob, 0x20)[0]
    phnum = _struct.unpack_from("<H", blob, 0x38)[0]
    last = phoff + (phnum - 1) * 0x38
    filesz, memsz = _struct.unpack_from("<QQ", blob, last + 0x20)
    _struct.pack_into("<QQ", blob, last + 0x20, filesz, memsz + bss_pad)
    return bytes(blob)


def test_patch_string_in_place_writes_beside_the_source(tmp_path, monkeypatch):
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    so = src_dir / "libtarget.so"
    so.write_bytes(_elf64_phdr([(1, 5, b"hello\n\x00")]))
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    decoy = cwd / "libtarget.so"
    decoy.write_bytes(b"decoy")
    monkeypatch.chdir(cwd)

    out = SoSecHandler().native_patch_string({
        "so_path": str(so), "expected_text": "hello", "replacement_text": "bye"})
    assert out["status"] == "ok", out
    assert out["output"]["out"] == str(so), "the write must land beside the source"
    assert b"bye\x00\n" in so.read_bytes() or b"bye" in so.read_bytes()
    assert (src_dir / "libtarget.so.bak").is_file(), ".bak beside the source"
    assert decoy.read_bytes() == b"decoy", "a same-named CWD decoy was clobbered"


def test_patch_string_from_an_apk_requires_output_path(tmp_path, monkeypatch):
    import zipfile as _zf

    apk = tmp_path / "x.apk"
    with _zf.ZipFile(apk, "w") as z:
        z.writestr("lib/arm64-v8a/libdecoy.so",
                   _elf64_phdr([(1, 5, b"hello\n\x00")]))
    monkeypatch.chdir(tmp_path)
    out = SoSecHandler().native_patch_string({
        "apk_path": str(apk), "expected_text": "hello", "replacement_text": "bye"})
    assert out["status"] == "error", out
    assert "output_path" in out["error"], out
    # ...and the extracted scratch copy is what a provided output_path receives
    out2 = SoSecHandler().native_patch_string({
        "apk_path": str(apk), "expected_text": "hello", "replacement_text": "bye",
        "output_path": str(tmp_path / "patched.so")})
    assert out2["status"] == "ok", out2
    assert b"bye" in (tmp_path / "patched.so").read_bytes()


def test_patch_instructions_in_place_writes_beside_the_source(tmp_path, monkeypatch):
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    ks = pytest.importorskip("keystone", reason="keystone does not import here (0.9.2 needs distutils, gone in Python 3.12+ on macOS)")
    ks_ = ks.Ks(ks.KS_ARCH_ARM64, ks.KS_MODE_LITTLE_ENDIAN)
    assembled, _ = ks_.asm("mov x0, x1")
    expected = bytes(bytearray(assembled)) + NOP
    so = src_dir / "libinsn.so"
    so.write_bytes(_elf64_phdr([(1, 5, expected)]))
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    decoy = cwd / "libinsn.so"
    decoy.write_bytes(b"decoy")
    monkeypatch.chdir(cwd)

    out = SoSecHandler().native_patch_instructions({
        "so_path": str(so), "address": hex(0x100000 + 0x40),
        "expected_hex": expected.hex(), "replacement_assembly": "mov x0, x2"})
    assert out["status"] == "ok", out
    assert out["output"]["out"] == str(so)
    assert (src_dir / "libinsn.so.bak").is_file()
    assert decoy.read_bytes() == b"decoy"


def test_patch_instructions_rejects_the_zero_fill_region(tmp_path):
    """An address inside memsz but beyond filesz is BSS — nothing file-backed
    to patch there."""
    so = tmp_path / "libbss.so"
    so.write_bytes(_elf64_phdr_bss([(1, 5, RET + NOP)], bss_pad=0x100))
    ks = pytest.importorskip("keystone", reason="keystone does not import here (0.9.2 needs distutils, gone in Python 3.12+ on macOS)")
    ks_ = ks.Ks(ks.KS_ARCH_ARM64, ks.KS_MODE_LITTLE_ENDIAN)
    assembled, _ = ks_.asm("mov x0, x1")
    expected = bytes(bytearray(assembled)) + NOP
    # the segment body is [0x100040, 0x100048); the BSS pad follows
    out = SoSecHandler().native_patch_instructions({
        "so_path": str(so), "address": hex(0x100000 + 0x50),
        "expected_hex": expected.hex(), "replacement_assembly": "mov x0, x2"})
    assert out["status"] == "error", out
    assert "zero-fill" in out["error"] or "BSS" in out["error"], out


def test_arm_instructions_assemble_in_thumb_at_odd_addresses(tmp_path):
    """ARM (machine 40) was always assembled in ARM mode with 4-byte NOPs;
    Thumb code needs KS_MODE_THUMB and 2-byte NOPs (an odd address is the
    standard interworking marker)."""
    pytest.importorskip("keystone", reason="keystone does not import here (0.9.2 needs distutils, gone in Python 3.12+ on macOS)")
    so = tmp_path / "libthumb.so"
    thumb_nop = b"\x00\xbf"  # Thumb NOP
    thumb_mov = b"\x08\x46"  # Thumb: mov r0, r1
    so.write_bytes(_elf64_phdr([(1, 5, thumb_mov + thumb_nop)], machine=40))
    out = SoSecHandler().native_patch_instructions({
        "so_path": str(so),
        "address": hex(0x100000 + 0x40 + 1),  # odd → Thumb
        "expected_hex": (thumb_mov + thumb_nop).hex(),
        "replacement_assembly": "mov r0, r2"})
    assert out["status"] == "ok", out
    assert out["output"]["assembled_bytes"] == 2, out
    assert out["output"]["bytes_written"] == 4  # 2 assembled + one Thumb NOP
    assert so.read_bytes()[0x40:0x42] == b"\x10\x46", so.read_bytes().hex()


def test_map_address_reports_file_backed_not_mapped_in_exec(tmp_path):
    so = tmp_path / "libmap.so"
    so.write_bytes(_elf64_phdr([(1, 5, RET + NOP)]))
    out = SoSecHandler().native_map_address({"so_path": str(so),
                                             "address": hex(0x100000 + 0x40)})
    assert out["status"] == "ok", out
    assert "mapped_in_exec" not in out["output"]
    assert "file_backed" in out["output"]


# ── syscall table ─────────────────────────────────────────────────────────

def test_arm64_syscall_table_covers_the_memory_range():
    """asm-generic 224-239 (swapon … move_pages) were missing, so mprotect=226
    and madvise=233 — two of the most-hooked syscalls — looked up as unknown."""
    out = SoSecHandler().syscall_lookup({"arch": "arm64", "number": 226})["output"]
    assert out["total"] == 1
    assert out["matches"][0]["name"] == "mprotect"
    out = SoSecHandler().syscall_lookup({"arch": "arm64", "number": 233})["output"]
    assert out["matches"][0]["name"] == "madvise"
    out = SoSecHandler().syscall_lookup({"arch": "arm64", "name": "swapon"})["output"]
    assert {"number": 224, "name": "swapon"} in out["matches"]
    out = SoSecHandler().syscall_lookup({"arch": "arm64", "name": "move_pages"})["output"]
    assert {"number": 239, "name": "move_pages"} in out["matches"]


def test_syscall_tables_stay_aligned():
    from android_re_mcp.handlers.sosec import SoSecHandler as H
    for arch in ("arm64", "x86_64"):
        nums = (H._ARM64_SYSCALL_NUMS if arch == "arm64" else H._X86_64_SYSCALL_NUMS).split()
        names = (H._ARM64_SYSCALL_NAMES if arch == "arm64" else H._X86_64_SYSCALL_NAMES).split()
        assert len(nums) == len(names), arch
        ints = [int(n) for n in nums]
        assert ints == sorted(set(ints)), f"{arch}: nums not strictly increasing"
        table = dict(zip(ints, names, strict=True))
        if arch == "arm64":
            assert table.get(57) == "close"
            assert table.get(222) == "mmap"
        else:
            assert table.get(3) == "close"
            assert table.get(59) == "execve"
