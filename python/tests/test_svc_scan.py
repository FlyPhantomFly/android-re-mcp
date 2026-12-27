"""native_svc_scan: arm64 direct svc #0 sites and the syscall number each one sets.

The attribution cases are ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii),
daemon/test/syscall_watch.test.ts at a0a2077f. libsvc_stubs.so is built from
fixtures/svc/svc_stubs.c by fixtures/svc/build.sh; its disassembly is in the source comments.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from android_re_mcp.handlers.sosec import SoSecHandler, attribute_svc_site, scan_svc_sites

FIXTURE = Path(__file__).parent / "fixtures" / "svc" / "libsvc_stubs.so"

SVC = 0xD4000001
RET = 0xD65F03C0
B = 0x14000001
CBZ_X0 = 0xB4000040
BR_X8 = 0xD61F0100
LDR_X8_SP = 0xF94003E8


def movz(nr: int, w: bool = False) -> int:
    return (0x52800000 if w else 0xD2800000) | ((nr & 0xFFFF) << 5) | 8


def movz_lsl16(nr: int, w: bool = False) -> int:
    return (0x52A00000 if w else 0xD2A00000) | ((nr & 0xFFFF) << 5) | 8


def movk(nr: int, w: bool = False) -> int:
    return (0x72800000 if w else 0xF2800000) | ((nr & 0xFFFF) << 5) | 8


def mov_reg(dst: int, src: int) -> int:
    return 0xAA0003E0 | (src << 16) | dst


def layout(words: list[int]) -> tuple[bytes, int]:
    return struct.pack(f"<{len(words)}I", *words), words.index(SVC) * 4


# ── ported ADH cases ──────────────────────────────────────────────────────

def test_movz_x8_before_svc():
    data, off = layout([movz(160), SVC, RET])
    r = attribute_svc_site(data, off)
    assert (r["nr"], r["how"]) == (160, "movz-imm")


def test_movz_w8_form():
    data, off = layout([movz(178, w=True), SVC, RET])
    assert attribute_svc_site(data, off)["nr"] == 178


def test_movz_lsl16():
    data, off = layout([movz_lsl16(1), SVC, RET])
    assert attribute_svc_site(data, off) | {"evidence": None} == {"nr": 0x10000, "how": "movz-imm-lsl16", "evidence": None}


@pytest.mark.parametrize("closer", [mov_reg(8, 1), LDR_X8_SP, movk(0x2345, w=True)])
def test_a_closer_x8_write_refuses_the_number(closer):
    data, off = layout([movz(63) if closer != movk(0x2345, w=True) else movz(1, w=True), closer, SVC, RET])
    r = attribute_svc_site(data, off)
    assert (r["nr"], r["how"]) == (None, "ambiguous-write")


def test_the_closer_movz_wins():
    data, off = layout([movz(63), movz_lsl16(1, w=True), SVC, RET])
    r = attribute_svc_site(data, off)
    assert (r["nr"], r["how"]) == (0x10000, "movz-imm-lsl16")


@pytest.mark.parametrize("branch", [B, CBZ_X0, BR_X8, RET])
def test_the_walk_stops_at_control_flow(branch):
    words = [movz(63), SVC, branch, SVC, RET]
    data = struct.pack(f"<{len(words)}I", *words)
    r = attribute_svc_site(data, 3 * 4)
    assert r["nr"] is None
    assert any(e.startswith("control flow") for e in r["evidence"])


def test_register_number_is_never_guessed():
    data, off = layout([mov_reg(8, 1), SVC, RET])
    assert attribute_svc_site(data, off)["nr"] is None


def test_nothing_before_the_svc_is_unknown():
    data, off = layout([SVC, RET])
    assert attribute_svc_site(data, off) == {"nr": None, "how": "unknown", "evidence": []}


def test_lookback_is_ten_instructions():
    nop = 0xD503201F
    near = layout([movz(172)] + [nop] * 9 + [SVC])
    far = layout([movz(172)] + [nop] * 10 + [SVC])
    assert attribute_svc_site(*near)["nr"] == 172
    assert attribute_svc_site(*far)["how"] == "unknown"


def test_scan_skips_unaligned_and_non_executable_bytes():
    svc = SVC.to_bytes(4, "little")
    data = b"\x00" * 64 + b"\x00\x00" + svc + b"\x00\x00" + svc + b"\x00" * 6 + svc
    segments = [
        {"type": 1, "flags": 5, "offset": 64, "vaddr": 0x1000, "filesz": 16, "memsz": 16},
        {"type": 1, "flags": 4, "offset": 80, "vaddr": 0x2000, "filesz": 10, "memsz": 10},
    ]
    sites, exec_segments, scanned = scan_svc_sites(data, segments)
    assert sites == [(72, 0x1008)]
    assert (exec_segments, scanned) == (1, 16)


# ── the tool ──────────────────────────────────────────────────────────────

def test_compiled_fixture():
    result = SoSecHandler().native_svc_scan({"so_path": str(FIXTURE)})
    assert result["status"] == "ok"
    out = result["output"]
    by_va = {s["va"]: s for s in out["sites"]}
    # addresses from llvm-objdump -d of the fixture
    assert by_va[0x177C]["syscall"] == {"nr": 172, "name": "getpid"}
    assert by_va[0x178C]["syscall"] == {"nr": 56, "name": "openat"}
    assert by_va[0x179C]["how"] == "ambiguous-write" and by_va[0x179C]["syscall"] is None
    assert by_va[0x17A8]["how"] == "ambiguous-write"
    assert by_va[0x17B4]["how"] == "ambiguous-write"
    assert by_va[0x17C0]["syscall"] == {"nr": 93, "name": "exit"}
    assert by_va[0x17C8]["how"] == "unknown"
    assert by_va[0x17D4]["syscall"] == {"nr": 0x10000, "name": None}
    assert out["total"] == 8 == len(out["sites"])
    assert (out["attributed"], out["ambiguous"], out["unknown"]) == (4, 3, 1)
    assert out["syscalls"] == {"#65536": 1, "exit": 1, "getpid": 1, "openat": 1}
    assert out["exec_segments"] == 1 and out["scanned_bytes"] > 0
    for site in out["sites"]:
        assert site["va"] - site["offset"] == 0x1000  # readelf -l: the R E PT_LOAD is offset 0x718, vaddr 0x1718


def test_not_arm64_is_an_error():
    from test_sosec import _elf64_phdr
    elf = _elf64_phdr([(1, 5, SVC.to_bytes(4, "little"))], machine=62)
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".so") as f:
        f.write(elf)
        f.flush()
        result = SoSecHandler().native_svc_scan({"so_path": f.name})
    assert result["status"] == "error" and result["reason"] == "unsupported_arch"


def test_synthetic_elf_and_no_program_headers(tmp_path):
    from test_sosec import _elf64_phdr
    words = struct.pack("<3I", movz(172), SVC, RET)
    path = tmp_path / "libx.so"
    path.write_bytes(_elf64_phdr([(1, 5, words)]))
    out = SoSecHandler().native_svc_scan({"so_path": str(path)})["output"]
    assert out["total"] == 1 and out["sites"][0]["syscall"]["name"] == "getpid"
    stripped = bytearray(path.read_bytes())
    stripped[0x20:0x28] = b"\x00" * 8  # e_phoff
    path.write_bytes(bytes(stripped))
    result = SoSecHandler().native_svc_scan({"so_path": str(path)})
    assert result["status"] == "error" and result["reason"] == "no_program_headers"
    path.write_bytes(b"not an elf")
    assert SoSecHandler().native_svc_scan({"so_path": str(path)})["status"] == "error"


def test_site_list_is_capped_but_counts_cover_everything(tmp_path, monkeypatch):
    from test_sosec import _elf64_phdr
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "5")
    words = struct.pack("<60I", *([movz(172), SVC, RET] * 20))
    path = tmp_path / "libmany.so"
    path.write_bytes(_elf64_phdr([(1, 5, words)]))
    out = SoSecHandler().native_svc_scan({"so_path": str(path)})["output"]
    assert out["total"] == 20 and out["truncated"] is True and len(out["sites"]) < 20
    assert out["syscalls"] == {"getpid": 20} and out["attributed"] == 20
