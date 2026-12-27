"""Gadgets and adrp pairs do not run through bytes that cannot be decoded (pass-3 F-68).

rop_gadgets and so_xrefs walk a list of decoded instructions. Bytes capstone cannot decode
(a constant, a jump table, Thumb code read as ARM) are skipped, so two instructions with
data between them sat next to each other in that list. rop_gadgets then reported
`mov x0, x1; ret` for `mov x0, x1`, a word that is no instruction, and a `ret`; running those
bytes faults at the data. so_xrefs paired an adrp with an add on the far side of such a gap.
"""

import pytest

try:
    import capstone
except ImportError:  # the tests that decode skip one by one
    capstone = None
needs_capstone = pytest.mark.skipif(capstone is None, reason="capstone is not installed")

from android_re_mcp.handlers.sosec import SoSecHandler  # noqa: E402
from test_sosec import MOVR, NOP, RET, _add_imm, _adrp, _elf64  # noqa: E402

BAD = bytes.fromhex("ffffffff")  # not an AArch64 instruction


def _gadgets(tmp_path, blob, **args):
    so = tmp_path / "lib.so"
    so.write_bytes(blob)
    return SoSecHandler().rop_gadgets({"so_path": str(so), **args})["output"]["gadgets"]


def _text(content, machine=183, base=0x1000):
    return _elf64([(".text", content, base, 0x6)], machine=machine)


@needs_capstone
def test_a_gadget_does_not_run_through_a_word_that_is_not_an_instruction(tmp_path):
    assert _gadgets(tmp_path, _text(NOP + MOVR[1] + BAD + RET)) == []


@needs_capstone
def test_the_gadget_after_the_gap_keeps_only_what_follows_it(tmp_path):
    got = _gadgets(tmp_path, _text(MOVR[1] + BAD + NOP + RET))
    assert [g["gadget"] for g in got] == ["nop; ret"]
    assert got[0]["address"] == 0x1000 + 8


@needs_capstone
def test_without_a_gap_the_whole_run_is_still_reported(tmp_path):
    got = _gadgets(tmp_path, _text(NOP + MOVR[1] + RET))
    assert [g["gadget"] for g in got] == ["nop; mov x0, x1; ret"]


@needs_capstone
def test_an_x86_gadget_does_not_run_through_an_invalid_byte(tmp_path):
    """0x06 (push es) is not valid in 64-bit mode: `pop rdi; <06>; ret` cannot execute."""
    assert _gadgets(tmp_path, _text(bytes.fromhex("5f06c3"), machine=62)) == []
    got = _gadgets(tmp_path, _text(bytes.fromhex("5fc3"), machine=62))
    assert [g["gadget"] for g in got] == ["pop rdi; ret"]


@pytest.mark.parametrize("gap, found", [(b"", True), (BAD, False)])
@needs_capstone
def test_adrp_does_not_pair_with_an_add_across_a_gap(tmp_path, gap, found):
    base, target = 0x1000, 0x5230
    blob = _text(_adrp(base, target & ~0xFFF, 0) + gap + _add_imm(0, 0, target & 0xFFF) + RET, base=base)
    so = tmp_path / "lib.so"
    so.write_bytes(blob)
    out = SoSecHandler().so_xrefs({"so_path": str(so), "address": hex(target)})["output"]
    assert (out["total"] == 1) is found, out
    # across the gap there is no pair, only the page load itself
    assert ("page_loads" in out) is not found, out
