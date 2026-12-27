"""The instruction-stream reader behind so_xrefs and rop_gadgets (pass-3 F-63, F-64).

The old reader called capstone once per run of decodable bytes and copied the whole rest of
the section before each call, so a section full of data was quadratic (a 4 MB library of
random bytes took 142 s), and it kept every instruction of the section in a list (a 4 MB
section of NOPs peaked at 620 MB). The new reader decodes a window at a time with capstone's
skipdata. These tests pin that the stream it yields is exactly the old one, wherever the
window boundaries fall, and that its cost no longer depends on how much of the section is data.
"""

import random

import pytest

try:
    import capstone
except ImportError:  # the tests that decode skip one by one
    capstone = None
needs_capstone = pytest.mark.skipif(capstone is None, reason="capstone is not installed")

from android_re_mcp.handlers import sosec  # noqa: E402
from android_re_mcp.handlers.sosec import SoSecHandler  # noqa: E402
from test_sosec import MOVR, NOP, RET, _add_imm, _adrp, _bl, _elf64  # noqa: E402

AARCH64, ARM, X86_64, X86 = 183, 40, 62, 3
MACHINES = [AARCH64, ARM, X86_64, X86]
WIDTH = {AARCH64: 4, ARM: 4, X86_64: 1, X86: 1}

# words that decode, to mix with random ones so a stream is part code and part data
GOOD_WORDS = {
    AARCH64: [NOP, RET, MOVR[1], bytes.fromhex("fd7bc1a8")],
    ARM: [bytes.fromhex("0000a0e1"), bytes.fromhex("1eff2fe1"), bytes.fromhex("f08fbde8")],
}


def old_decode_stream(md, chunk, base, width):
    """The reader as it was before F-63, kept as the reference the new one must equal."""
    insns = []
    pos = 0
    while pos < len(chunk):
        got = False
        for insn in md.disasm(chunk[pos:], base + pos):
            insns.append({"address": insn.address, "mnemonic": insn.mnemonic,
                          "op_str": insn.op_str or "", "size": insn.size})
            pos += insn.size
            got = True
        if not got:
            pos += width
    return insns


def mixed_bytes(machine, rnd, size):
    if machine in GOOD_WORDS:
        words = [rnd.choice(GOOD_WORDS[machine]) if rnd.random() < 0.5 else rnd.randbytes(4)
                 for _ in range(size // 4)]
        return b"".join(words) + rnd.randbytes(size % 4)
    return rnd.randbytes(size)


def new_stream(machine, data, start, size, base, window=None):
    md, _ = sosec._capstone_for(machine)
    return list(sosec._iter_insns(md, data, start, size, base, window))


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize("window", [1, 3, 4, 7, 16, 100, 4096, None])
@pytest.mark.parametrize("seed", [1, 2, 3])
@needs_capstone
def test_the_stream_equals_the_old_one_wherever_a_window_ends(machine, window, seed):
    rnd = random.Random(seed)
    chunk = mixed_bytes(machine, rnd, 1500 + seed)  # not a multiple of 4: the tail is a partial word
    pad = rnd.randbytes(37)
    data = pad + chunk + rnd.randbytes(21)           # the section is a slice of the file, not all of it
    md, _ = sosec._capstone_for(machine)
    want = old_decode_stream(md, chunk, 0x4000, WIDTH[machine])
    assert want, "the generator made a stream with no instructions"
    assert new_stream(machine, data, len(pad), len(chunk), 0x4000, window) == want


@pytest.mark.parametrize("machine", MACHINES)
@pytest.mark.parametrize("size", [0, 1, 2, 3, 4, 5])
@needs_capstone
def test_a_section_shorter_than_an_instruction_ends_cleanly(machine, size):
    data = bytes.fromhex("e8010203040506")
    md, _ = sosec._capstone_for(machine)
    want = old_decode_stream(md, data[:size], 0, WIDTH[machine])
    assert new_stream(machine, data, 0, size, 0) == want


class CountingMd:
    """Forwards to a capstone object and counts the decode calls."""

    def __init__(self, md):
        object.__setattr__(self, "md", md)
        object.__setattr__(self, "calls", 0)
        object.__setattr__(self, "longest", 0)

    def __getattr__(self, name):
        return getattr(self.md, name)

    def __setattr__(self, name, value):
        setattr(self.md, name, value)

    def disasm_lite(self, code, offset):
        object.__setattr__(self, "calls", self.calls + 1)
        object.__setattr__(self, "longest", max(self.longest, len(code)))
        return self.md.disasm_lite(code, offset)


@needs_capstone
def test_data_in_a_section_costs_no_extra_capstone_calls():
    """F-63: one call per resync, each copying the rest of the section, made data quadratic."""
    data = random.Random(5).randbytes(64 * 1024)  # random words: about half do not decode
    md, _ = sosec._capstone_for(AARCH64)
    counting = CountingMd(md)
    list(sosec._iter_insns(counting, data, 0, len(data), 0x1000))
    assert counting.calls == 1
    counting = CountingMd(sosec._capstone_for(AARCH64)[0])
    list(sosec._iter_insns(counting, data, 0, len(data), 0x1000, window=16 * 1024))
    assert counting.calls == 4  # one per window
    assert counting.longest <= 16 * 1024 + sosec._MAX_INSN_LEN  # and none sees more than its window


@needs_capstone
def test_the_reader_decodes_a_window_at_a_time():
    """F-64: nothing past the first window is decoded until the caller asks for it."""
    data = random.Random(6).randbytes(1024 * 1024)
    counting = CountingMd(sosec._capstone_for(AARCH64)[0])
    stream = sosec._iter_insns(counting, data, 0, len(data), 0x1000, window=4096)
    next(stream)
    assert counting.calls == 1
    assert counting.longest <= 4096 + sosec._MAX_INSN_LEN


def test_with_context_hands_out_the_neighbours_the_old_indexing_did():
    for n in (0, 1, 3, 10):
        items = list(range(n))
        for before in (0, 1, 5):
            for after in (0, 4):
                got = [(list(prev), cur, list(ahead))
                       for prev, cur, ahead in sosec._with_context(iter(items), before, after)]
                want = [(items[max(0, i - before):i] if before else [], items[i], items[i + 1:i + 1 + after])
                        for i in range(n)]
                assert got == want, (n, before, after)


@needs_capstone
def test_a_long_section_does_not_stay_in_memory():
    """F-64: 128K instructions used to be 128K dicts at once (about 60 MB); now only a window's worth."""
    import tracemalloc

    data = NOP * (128 * 1024)
    md, _ = sosec._capstone_for(AARCH64)
    tracemalloc.start()
    try:
        count = sum(1 for _ in sosec._with_context(sosec._iter_insns(md, data, 0, len(data), 0), 20, 4))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert count == 128 * 1024
    assert peak < 8 * 1024 * 1024, f"peak {peak / 1e6:.1f} MB"


def _mixed_library(seed=9, words=4000):
    """AArch64 text with calls, adrp+add pairs to two targets, rets, data words, and a pairing that is overwritten."""
    rnd = random.Random(seed)
    base = 0x10000
    targets = [base + 0x100, base + 0x2300]
    body = bytearray()
    while len(body) < words * 4:
        pc = base + len(body)
        r = rnd.random()
        if r < 0.15:
            body += NOP
        elif r < 0.30:
            body += MOVR[rnd.choice([1, 2, 3])]
        elif r < 0.40:
            body += RET
        elif r < 0.50:
            body += bytes.fromhex("fd7bc1a8")
        elif r < 0.60:
            body += _bl(pc, rnd.choice(targets))
        elif r < 0.70:
            t, reg = rnd.choice(targets), rnd.choice([0, 1, 8])
            body += _adrp(pc, t & ~0xFFF, reg) + _add_imm(rnd.choice([reg, 2]), reg, t & 0xFFF)
        elif r < 0.75:
            body += _adrp(pc, rnd.choice(targets) & ~0xFFF, 5) + _add_imm(5, 5, 0)
        elif r < 0.90:
            body += rnd.randbytes(4)
        else:
            body += bytes.fromhex("ffffffff")
    return _elf64([(".text", bytes(body), base, 0x6)]), targets


@needs_capstone
def test_the_tools_give_the_same_answer_whatever_the_window(tmp_path, monkeypatch):
    blob, targets = _mixed_library()
    so = tmp_path / "libmixed.so"
    so.write_bytes(blob)
    calls = [("rop_gadgets", {"depth": 5}), ("rop_gadgets", {"depth": 20, "filter": "ldp"})]
    calls += [("so_xrefs", {"address": hex(t)}) for t in targets]
    handler = SoSecHandler()
    reference = [getattr(handler, tool)({"so_path": str(so), **extra}) for tool, extra in calls]
    assert reference[0]["output"]["total"] > 100 and reference[2]["output"]["total"] > 100
    for window in (4, 12, 64, 4093):
        monkeypatch.setattr(sosec, "_WINDOW", window)
        again = [getattr(handler, tool)({"so_path": str(so), **extra}) for tool, extra in calls]
        assert again == reference, window


def _lib(*chunks, base=0x1000):
    return _elf64([(".text", b"".join(chunks), base, 0x6)])


def _gadgets(tmp_path, blob, **args):
    so = tmp_path / "lib.so"
    so.write_bytes(blob)
    out = SoSecHandler().rop_gadgets({"so_path": str(so), **args})["output"]
    return out["gadgets"]


@pytest.mark.parametrize("depth", [1, 3, 20])
@needs_capstone
def test_a_gadget_reaches_back_exactly_depth_instructions(tmp_path, depth):
    """The run before a terminator is `depth` long (the old slice insns[i - depth:i], now a bounded deque)."""
    blob = _lib(NOP * 30, RET)
    gadget = _gadgets(tmp_path, blob, depth=depth)[-1]
    assert gadget["gadget"] == "; ".join(["nop"] * depth + ["ret"])
    assert gadget["address"] == 0x1000 + (30 - depth) * 4


@needs_capstone
def test_a_branch_inside_the_look_back_ends_the_run(tmp_path):
    blob = _lib(NOP * 3, _bl(0x100C, 0x1000), NOP * 2, RET)
    gadget = _gadgets(tmp_path, blob, depth=10)[-1]
    assert gadget["gadget"] == "nop; nop; ret"


@pytest.mark.parametrize("gap, found", [(0, True), (3, True), (4, False)])
@needs_capstone
def test_adrp_pairs_with_an_add_up_to_four_instructions_later(tmp_path, gap, found):
    """The look-ahead is the four instructions after the adrp: the add may be the first or the fourth, not the fifth."""
    base, target = 0x1000, 0x5230
    fillers = [_add_imm(1, 2, 0)] * gap  # `add x1, x2, #0`: neither the page register nor a break
    blob = _lib(_adrp(base, target & ~0xFFF, 0), *fillers, _add_imm(0, 0, target & 0xFFF), RET, base=base)
    so = tmp_path / "lib.so"
    so.write_bytes(blob)
    out = SoSecHandler().so_xrefs({"so_path": str(so), "address": hex(target)})["output"]
    assert (out["total"] == 1) is found, out
    # the fifth instruction is out of reach: no pair, only the page load itself
    assert ("page_loads" in out) is not found, out
