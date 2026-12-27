"""pass-2 F-32: so_xrefs and rop_gadgets claim only what they do, and do what they claim.

so_xrefs advertised "movz/movk immediates" in six places and implements none of it; the adrp pairing
required the add to write the adrp register again; rop_gadgets' ARM32 terminator set was
{"ret", "bx"} and "ret" is not an ARM32 mnemonic, so every `pop {..., pc}` gadget (the classic ARM
one) was missed, and runs did not stop at conditional branches. ARM32 is decoded in ARM mode only,
which the tools now say.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

import pytest

from android_re_mcp.handlers.sosec import SoSecHandler

try:
    import capstone
except ImportError:  # the tests that decode skip one by one
    capstone = None
needs_capstone = pytest.mark.skipif(capstone is None, reason="capstone is not installed")

from test_sosec import RET, _add_imm, _adrp, _elf64  # noqa: E402

PYTHON_DIR = Path(__file__).resolve().parents[1]
REPO = PYTHON_DIR.parent


def _run(tool, blob, tmp_path, **args):
    so = tmp_path / "libx.so"
    so.write_bytes(blob)
    return getattr(SoSecHandler(), tool)({"so_path": str(so), **args})


def _xrefs(blob, tmp_path, address):
    return _run("so_xrefs", blob, tmp_path, address=address)["output"]


# ── the movz/movk claim is gone ─────────────────────────────────────────────

def _movz(rd, imm16, shift=0):
    return struct.pack("<I", 0xD2800000 | ((shift // 16) << 21) | (imm16 << 5) | rd)


def _movk(rd, imm16, shift):
    return struct.pack("<I", 0xF2800000 | ((shift // 16) << 21) | (imm16 << 5) | rd)


@needs_capstone
def test_movz_movk_built_constants_are_not_resolved_and_the_note_says_so(tmp_path):
    blob = _elf64([(".text", _movz(0, 0x2000) + _movk(0, 0x0, 16) + RET, 0x1000, 0x6)])
    out = _xrefs(blob, tmp_path, "0x2000")
    assert out["total"] == 0
    assert "movz/movk" in out["note"] and "not followed" in out["note"]
    assert "movz/movk immediates are" not in out["note"]


def _mentions_of_movz_movk():
    """(file, line number, that line and the next: docstrings wrap mid-sentence)."""
    files = [*PYTHON_DIR.joinpath("src/android_re_mcp").rglob("*.py"), REPO / "README.md", REPO / "TOOLS.md",
             *REPO.joinpath("docs").glob("*.md")]
    for path in files:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for number, line in enumerate(lines, 1):
            if "movz/movk" in line:
                yield path.name, number, " ".join(lines[number - 1:number + 1])


def test_no_shipped_text_claims_movz_movk_resolution():
    """Every mention in the schema text, README, TOOLS.md, source and docs is a statement that it is NOT followed."""
    hits = list(_mentions_of_movz_movk())
    assert hits, "the limit should still be written down"
    for name, number, window in hits:
        text = " ".join(window.lower().split())
        assert re.search(r"not (?:followed|resolved|implemented)|never implemented", text), \
            f"{name}:{number} still reads like a claim: {text[:200]}"
        assert "movz/movk immediates" not in text, f"{name}:{number}: the old claim wording is back: {text[:200]}"
        assert not re.search(r"adrp\+add pairs,? (?:and )?movz/movk", text), f"{name}:{number}: {text[:200]}"


# ── adrp pairing ────────────────────────────────────────────────────────────

@needs_capstone
def test_adrp_add_into_a_different_register_is_a_pair(tmp_path):
    code = _adrp(0x1000, 0x2000, reg=8) + _add_imm(0, 8, 0x20)  # adrp x8, 0x2000 ; add x0, x8, #0x20
    out = _xrefs(_elf64([(".text", code, 0x1000, 0x6)]), tmp_path, "0x2020")
    assert out["total"] == 1 and out["refs"][0]["kind"] == "adrp+add"
    assert out["refs"][0]["insn"] == "add x0, x8, #0x20" and out["refs"][0]["address"] == 0x1004


@needs_capstone
def test_two_adds_from_one_adrp_both_resolve(tmp_path):
    code = _adrp(0x1000, 0x2000, reg=8) + _add_imm(0, 8, 0x20) + _add_imm(1, 8, 0x30)
    blob = _elf64([(".text", code, 0x1000, 0x6)])
    assert _xrefs(blob, tmp_path, "0x2020")["total"] == 1
    assert _xrefs(blob, tmp_path, "0x2030")["total"] == 1


@needs_capstone
def test_an_add_that_overwrites_the_page_register_ends_the_pairing(tmp_path):
    code = _adrp(0x1000, 0x2000, reg=8) + _add_imm(8, 8, 0x20) + _add_imm(1, 8, 0x30)
    blob = _elf64([(".text", code, 0x1000, 0x6)])
    assert _xrefs(blob, tmp_path, "0x2020")["total"] == 1
    assert _xrefs(blob, tmp_path, "0x2030")["total"] == 0, "x8 held 0x2020 by then, not the page"


@needs_capstone
def test_an_add_from_another_register_is_not_a_pair(tmp_path):
    code = _adrp(0x1000, 0x2000, reg=8) + _add_imm(0, 9, 0x20)
    out = _xrefs(_elf64([(".text", code, 0x1000, 0x6)]), tmp_path, "0x2020")
    assert out["total"] == 0
    # the adrp of the target's page with nothing using x8 is listed apart from the refs
    assert [r["address"] for r in out["page_loads"]["sites"]] == [0x1000]


@needs_capstone
def test_the_same_register_pair_still_works(tmp_path):
    code = _adrp(0x1000, 0x2000, reg=0) + _add_imm(0, 0, 0x10)
    assert _xrefs(_elf64([(".text", code, 0x1000, 0x6)]), tmp_path, "0x2010")["total"] == 1


@needs_capstone
def test_a_shifted_immediate_is_not_misread_as_its_shift_amount(tmp_path):
    shifted = struct.pack("<I", 0x91400000 | (1 << 10) | (0 << 5) | 0)  # add x0, x0, #1, lsl #12
    code = _adrp(0x1000, 0x2000, reg=0) + shifted
    blob = _elf64([(".text", code, 0x1000, 0x6)])
    assert capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM).disasm(shifted, 0).__next__().op_str.endswith("lsl #12")
    assert _xrefs(blob, tmp_path, "0x2001")["total"] == 0  # the old parse took "12"... from "#12": 0x2000 + 1


# ── ARM32 returns ───────────────────────────────────────────────────────────

ARM = {  # little-endian ARM-mode encodings; the test below checks each against capstone's text
    "mov r0, r1": bytes.fromhex("0100a0e1"),
    "mov r0, r2": bytes.fromhex("0200a0e1"),
    "pop {r4, pc}": bytes.fromhex("1080bde8"),
    "popne {r4, pc}": bytes.fromhex("1080bd18"),
    "pop {r4, r5}": bytes.fromhex("3000bde8"),
    "bx lr": bytes.fromhex("1eff2fe1"),
    "mov pc, lr": bytes.fromhex("0ef0a0e1"),
    "bne #0x1010": None,  # placed by address below
    "pop {pc}": bytes.fromhex("04f09de4"),  # ldr pc, [sp], #4: capstone prints the pop alias
    "ldr pc, [r3, #4]": bytes.fromhex("04f093e5"),
}


def _arm_text(raw):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    return " ".join(f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(raw, 0x1000))


@pytest.mark.parametrize("text", [t for t, raw in ARM.items() if raw is not None])
@needs_capstone
def test_the_encodings_in_this_file_are_what_they_say(text):
    assert _arm_text(ARM[text]) == text


def _arm_so(*parts):
    return _elf64([(".text", b"".join(parts), 0x1000, 0x6)], machine=40)


def _gadgets(blob, tmp_path, **args):
    out = _run("rop_gadgets", blob, tmp_path, **args)["output"]
    return [g["gadget"] for g in out["gadgets"]], out


@pytest.mark.parametrize("terminator", ["pop {r4, pc}", "popne {r4, pc}", "pop {pc}", "bx lr", "mov pc, lr",
                                        "ldr pc, [r3, #4]"])
@needs_capstone
def test_arm32_return_idioms_end_a_gadget(tmp_path, terminator):
    texts, out = _gadgets(_arm_so(ARM["mov r0, r1"], ARM[terminator]), tmp_path)
    assert texts == [f"mov r0, r1; {terminator}"], texts
    assert out["arch"] == "arm"


@needs_capstone
def test_a_pop_that_does_not_load_pc_is_not_a_return(tmp_path):
    texts, _ = _gadgets(_arm_so(ARM["mov r0, r1"], ARM["pop {r4, r5}"], ARM["mov r0, r2"]), tmp_path)
    assert texts == []


@needs_capstone
def test_a_return_ends_the_run_of_the_next_gadget(tmp_path):
    blob = _arm_so(ARM["mov r0, r1"], ARM["pop {r4, pc}"], ARM["mov r0, r2"], ARM["pop {r4, pc}"])
    texts, _ = _gadgets(blob, tmp_path)
    assert texts == ["mov r0, r1; pop {r4, pc}", "mov r0, r2; pop {r4, pc}"]


@needs_capstone
def test_a_conditional_branch_ends_the_run(tmp_path):
    bne = struct.pack("<I", 0x1AFFFFFE)  # bne . (branch to itself at 0x1004)
    assert _arm_text(bne).startswith("bne")
    blob = _arm_so(ARM["mov r0, r1"], bne, ARM["mov r0, r2"], ARM["bx lr"])
    texts, _ = _gadgets(blob, tmp_path)
    assert texts == ["mov r0, r2; bx lr"], texts


@needs_capstone
def test_arm32_results_carry_the_arm_mode_note_and_arm64_results_do_not(tmp_path):
    arm = _run("rop_gadgets", _arm_so(ARM["mov r0, r1"], ARM["bx lr"]), tmp_path)["output"]
    assert "ARM mode only" in arm["note"] and "Thumb" in arm["note"]
    xr = _xrefs(_arm_so(ARM["mov r0, r1"], ARM["bx lr"]), tmp_path, "0x1000")
    assert "ARM mode only" in xr["note"]
    a64 = _run("rop_gadgets", _elf64([(".text", RET + RET, 0x1000, 0x6)]), tmp_path)["output"]
    assert "ARM mode" not in a64["note"]
    assert "ARM mode" not in _xrefs(_elf64([(".text", RET, 0x1000, 0x6)]), tmp_path, "0x1000")["note"]


@needs_capstone
def test_arm32_bl_xrefs_are_found(tmp_path):
    bl = struct.pack("<I", 0xEB00000D)  # at 0x1004 -> 0x1004 + 8 + 13 * 4 = 0x1040
    out = _xrefs(_arm_so(ARM["mov r0, r1"], bl), tmp_path, "0x1040")
    assert out["total"] == 1 and out["refs"][0]["kind"] == "branch"


# ── a real ELF32 file end to end ────────────────────────────────────────────

@needs_capstone
def test_a_real_elf32_armeabi_v7a_library_gets_the_pop_pc_gadget(tmp_path):
    from test_sosec_elf32 import build_elf32

    blob = build_elf32([(".text", ARM["mov r0, r1"] + ARM["pop {r4, pc}"], 0x1000, 0x6)])
    texts, out = _gadgets(blob, tmp_path)
    assert texts == ["mov r0, r1; pop {r4, pc}"] and out["arch"] == "arm"
