"""so_xrefs on arm64: adrp pages followed through add, add lsl #12, loads and stores.

The decoder cases are ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii),
daemon/test/elf_xref.test.ts at a0a2077f; the ADRP word there is from a real library
(adrp x9, #0x155000 at pc 0x8949c). The tool cases run on synthetic ELFs through capstone.
"""

from __future__ import annotations

import struct

import pytest

from android_re_mcp.handlers.sosec import SoSecHandler, adrp_refs, decode_add_imm, decode_adrp, decode_ldst_imm

try:
    import capstone
except ImportError:
    capstone = None
needs_capstone = pytest.mark.skipif(capstone is None, reason="capstone is not installed")

from test_sosec import NOP, RET, _elf64  # noqa: E402


def adrp(pc: int, page: int, rd: int) -> int:
    imm = (page - (pc & ~0xFFF)) >> 12
    return 0x90000000 | ((imm & 0x3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd


def add(rd: int, rn: int, imm: int, lsl12: bool = False, is64: bool = True) -> int:
    return (0x91000000 if is64 else 0x11000000) | (int(lsl12) << 22) | ((imm & 0xFFF) << 10) | (rn << 5) | rd


def ldr64(rt: int, rn: int, offset: int) -> int:
    return 0xF9400000 | ((offset // 8) << 10) | (rn << 5) | rt


def ldr32(rt: int, rn: int, offset: int) -> int:
    return 0xB9400000 | ((offset // 4) << 10) | (rn << 5) | rt


def ldr128(rt: int, rn: int, offset: int) -> int:
    return 0x3DC00000 | ((offset // 16) << 10) | (rn << 5) | rt


def str64(rt: int, rn: int, offset: int) -> int:
    return 0xF9000000 | ((offset // 8) << 10) | (rn << 5) | rt


def ldrb(rt: int, rn: int, offset: int) -> int:
    return 0x39400000 | (offset << 10) | (rn << 5) | rt


MOV_X0_X1 = 0xAA0103E0
MOV_X3_X4 = 0xAA0403E3
B_FWD = 0x14000002  # b +8: its low bits are not the page register used below
NOP_W = 0xD503201F


def words(base: int, *ws: int) -> list[tuple[int, int]]:
    return [(base + 4 * i, w) for i, w in enumerate(ws)]


# ── ported ADH decoder cases ──────────────────────────────────────────────

def test_adrp_is_pc_relative_and_sign_extended():
    assert decode_adrp(0x90000669, 0x8949C) == (9, 0x155000)
    assert decode_adrp(0x90000000, 0x1000) == (0, 0x1000)
    assert decode_adrp(0x9110DAB5, 0x1000) is None
    back = adrp(0x5000, 0x2000, 1)  # a negative page offset
    assert decode_adrp(back, 0x5000) == (1, 0x2000)


def test_add_imm_honours_lsl12():
    plain = decode_add_imm(0x9110DAB5)  # add x21, x21, #0x436
    assert (plain["imm"], plain["shift"]) == (0x436, 0)
    shifted = decode_add_imm(add(9, 9, 0x2, lsl12=True))
    assert (shifted["imm"], shifted["shift"]) == (0x2000, 12)


def test_loads_scale_by_width():
    assert decode_ldst_imm(0xF9400000 | (0x10 << 10))["offset"] == 0x80
    assert decode_ldst_imm(0xB9400000 | (0x10 << 10))["offset"] == 0x40
    assert decode_ldst_imm(0x3DC00000 | (0x10 << 10))["offset"] == 0x100
    assert decode_ldst_imm(0x91000000) is None


def test_stores_bytes_and_halfwords():
    s = decode_ldst_imm(str64(1, 2, 0x18))
    assert (s["load"], s["offset"], s["bytes"]) == (False, 0x18, 8)
    b = decode_ldst_imm(ldrb(1, 2, 0x7))
    assert (b["load"], b["offset"], b["bytes"]) == (True, 0x7, 1)
    h = decode_ldst_imm(0x79400000 | (0x3 << 10))  # ldrh w0, [x0, #6]
    assert (h["offset"], h["bytes"]) == (6, 2)


def test_adrp_add_pair_and_a_different_offset():
    seq = words(0x1000, adrp(0x1000, 0x4000, 9), add(9, 9, 0x2A4))
    assert adrp_refs(seq, 0x42A4) == [{"address": 0x1004, "form": "add", "value": 0x42A4}]
    assert adrp_refs(seq, 0x42B0) == []  # the page is in use, for another address: no ref and no adrp-only


def test_128_bit_load_within_a_window():
    seq = words(0x2000, adrp(0x2000, 0x8000, 22), ldr128(0, 22, 0x110))
    assert adrp_refs(seq, 0x8100) == []  # exact by default
    assert adrp_refs(seq, 0x8100, window=0x200) == [
        {"address": 0x2004, "form": "ldr", "value": 0x8110, "width": 16, "near": True}]
    assert adrp_refs(seq, 0x8110) == [{"address": 0x2004, "form": "ldr", "value": 0x8110, "width": 16}]


def test_page_loaded_but_not_used_is_adrp_only():
    seq = words(0x3000, adrp(0x3000, 0xC000, 3), MOV_X0_X1)
    assert adrp_refs(seq, 0xC0A0) == [{"address": 0x3000, "form": "adrp-only", "value": 0xC000}]
    assert adrp_refs(seq, 0xD0A0) == []  # another page: nothing


# ── forms of our own ──────────────────────────────────────────────────────

def test_add_lsl12_reaches_a_table_a_page_away():
    seq = words(0x1000, adrp(0x1000, 0x4000, 9), add(9, 9, 0x2, lsl12=True))
    assert adrp_refs(seq, 0x6000) == [{"address": 0x1004, "form": "add-lsl12", "value": 0x6000}]


def test_interleaved_instructions_and_chained_adds():
    # adrp x8, page ; mov x0, x1 ; add x8, x8, #0xf00 ; nop ; ldr x2, [x8, #0x110]
    seq = words(0x1000, adrp(0x1000, 0x4000, 8), MOV_X0_X1, add(8, 8, 0xF00), NOP_W, ldr64(2, 8, 0x110))
    assert adrp_refs(seq, 0x4F00) == [{"address": 0x1008, "form": "add", "value": 0x4F00}]
    assert adrp_refs(seq, 0x5010) == [{"address": 0x1010, "form": "ldr", "value": 0x5010, "width": 8}]
    assert adrp_refs(seq, 0x4110) == []  # the load is from page+0xf00, not from the page


def test_got_style_load_and_store():
    seq = words(0x1000, adrp(0x1000, 0x20000, 16), ldr64(17, 16, 0x9C8))
    assert adrp_refs(seq, 0x209C8)[0]["form"] == "ldr"
    seq = words(0x1000, adrp(0x1000, 0x20000, 1), str64(0, 1, 0x30))
    assert adrp_refs(seq, 0x20030) == [{"address": 0x1004, "form": "str", "value": 0x20030, "width": 8}]
    seq = words(0x1000, adrp(0x1000, 0x20000, 1), ldr32(0, 1, 0x30))
    assert adrp_refs(seq, 0x20030)[0]["width"] == 4


def test_overwritten_page_register_ends_the_pairing():
    # adrp x1 ; ldr x1, [sp] overwrites x1 before the add: no ref, the page load is all there is
    ldr_x1_sp = 0xF94003E1
    seq = words(0x1000, adrp(0x1000, 0x4000, 1), ldr_x1_sp, add(2, 1, 0x10))
    assert adrp_refs(seq, 0x4010) == [{"address": 0x1000, "form": "adrp-only", "value": 0x4000}]
    # a load into the page register consumes it and then ends it
    seq = words(0x1000, adrp(0x1000, 0x4000, 1), ldr64(1, 1, 0x10), ldr64(2, 1, 0x20))
    assert [r["value"] for r in adrp_refs(seq, 0x4010)] == [0x4010]
    assert adrp_refs(seq, 0x4020) == []


def test_a_branch_ends_the_pairing():
    seq = words(0x1000, adrp(0x1000, 0x4000, 1), B_FWD, add(2, 1, 0x10))
    assert adrp_refs(seq, 0x4010) == [{"address": 0x1000, "form": "adrp-only", "value": 0x4000}]


def test_near_needs_a_window_and_is_never_before_the_target():
    seq = words(0x1000, adrp(0x1000, 0x4000, 1), ldr64(2, 1, 0x100))
    assert adrp_refs(seq, 0x40F8, window=0x10)[0]["near"] is True
    assert adrp_refs(seq, 0x4108, window=0x10) == []  # the load is before the target


def test_xzr_destination_is_ignored():
    assert adrp_refs(words(0x1000, adrp(0x1000, 0x4000, 31), NOP_W), 0x4000) == []


# ── the tool ──────────────────────────────────────────────────────────────

def _so(tmp_path, *ws: int, base: int = 0x1000):
    blob = _elf64([(".text", struct.pack(f"<{len(ws)}I", *ws) + RET, base, 0x6)])
    so = tmp_path / "libx.so"
    so.write_bytes(blob)
    return str(so)


@needs_capstone
def test_tool_reports_each_form(tmp_path):
    so = _so(tmp_path, adrp(0x1000, 0x4000, 8), MOV_X3_X4, add(9, 8, 0x2, lsl12=True), ldr64(2, 8, 0x40),
             add(10, 8, 0x50), adrp(0x1014, 0x4000, 8), str64(2, 8, 0x48))
    xrefs = SoSecHandler().so_xrefs
    kinds = {t: [r["kind"] for r in xrefs({"so_path": so, "address": hex(t)})["output"]["refs"]]
             for t in (0x6000, 0x4040, 0x4048, 0x4050)}
    assert kinds == {0x6000: ["adrp+add-lsl12"], 0x4040: ["adrp+ldr"], 0x4048: ["adrp+str"], 0x4050: ["adrp+add"]}
    out = xrefs({"so_path": so, "address": "0x4040"})["output"]
    ref = out["refs"][0]
    assert (ref["address"], ref["value"], ref["width"]) == (0x100C, "0x4040", 8)
    assert ref["insn"].startswith("ldr x2, [x8, #0x40]")
    # the old adjacency rule stopped at the mov, so the add two instructions later was missed
    assert xrefs({"so_path": so, "address": "0x4050"})["output"]["total"] == 1


@needs_capstone
def test_tool_window_and_page_loads(tmp_path):
    so = _so(tmp_path, adrp(0x1000, 0x4000, 8), ldr64(2, 8, 0x40), adrp(0x1008, 0x4000, 9), MOV_X0_X1, NOP_W, NOP_W, NOP_W,
             add(10, 9, 0x40))
    xrefs = SoSecHandler().so_xrefs
    exact = xrefs({"so_path": so, "address": "0x4038"})["output"]
    assert exact["total"] == 0
    assert [s["address"] for s in exact["page_loads"]["sites"]] == [0x1008]
    near = xrefs({"so_path": so, "address": "0x4038", "window": 16})["output"]
    assert [(r["kind"], r.get("near")) for r in near["refs"]] == [("adrp+ldr", True)]
    far = xrefs({"so_path": so, "address": "0x4040", "scan_ahead": 8})["output"]
    assert sorted(r["kind"] for r in far["refs"]) == ["adrp+add", "adrp+ldr"]
    assert "page_loads" not in far
    assert "not followed" in far["note"] and "page_loads" in far["note"]


@needs_capstone
def test_schema_bounds_scan_ahead_and_window():
    from android_re_mcp.server import _schema_problem
    assert _schema_problem("so_xrefs", {"so_path": "/x.so", "address": "0x1", "scan_ahead": 0}) is not None
    assert _schema_problem("so_xrefs", {"so_path": "/x.so", "address": "0x1", "scan_ahead": 17}) is not None
    assert _schema_problem("so_xrefs", {"so_path": "/x.so", "address": "0x1", "window": -1}) is not None
    assert _schema_problem("so_xrefs", {"so_path": "/x.so", "address": "0x1", "scan_ahead": 16, "window": 4096}) is None


def test_nop_constant_is_still_the_shared_one():
    assert NOP == struct.pack("<I", NOP_W)
