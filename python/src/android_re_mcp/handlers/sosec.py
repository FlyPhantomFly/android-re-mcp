"""
handlers/sosec.py — native-ELF security & code search (E-PY-16).

Cherry-picked from the capstone-mcp-server survey (Tokeii0): the pieces
that complement — not duplicate — the radare2 tools in native.py, ported
to the Android .so workflow:

  * elf_checksec            — checksec for ELF binaries (pure Python)
  * so_xrefs                — scan-based cross-references in .text (capstone)
  * rop_gadgets             — ROP gadget search with a filter (capstone)
  * native_crypto_constants — crypto constant tables (AES s-box, SHA IVs, ...)
  * syscall_lookup          — arm64/x86_64 syscall tables (from kernel headers)
  * native_svc_scan         — arm64 direct svc #0 sites and the syscall each makes
  * native_detect_imports   — which libraries import ptrace, access, property readers, dlopen

capstone is the optional ``[native]`` extra; the two capstone tools
degrade to ``missing_tool`` without it, the other three are stdlib-only.
Every heavy list rides the E-PY-15 caps (cap_items) with the honest total
and a narrowing hint; nothing here cuts mid-JSON.

Honest limits (documented in each tool):
  * so_xrefs is scan-based: branch targets, x86_64 [rip+disp] operands and
    arm64 adrp pages (followed through add, add lsl #12 and loads/stores) are
    resolved; literal-pool data references, GOT/PLT indirection and addresses
    built with movz/movk are not followed (the last was claimed here once and
    never implemented).
  * rop_gadgets decodes the forward instruction stream (resyncing past
    data), so gadgets starting mid-instruction are not found — exact on
    fixed-width ARM64, best-effort on variable-width x86.
  * ARM32 is decoded in ARM mode only. Thumb and Thumb-2 code, which is
    most of an armeabi-v7a library, is not decoded as such; both tools
    say so in their note for that architecture.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import stat
from collections import deque
from itertools import islice
from pathlib import Path
from typing import Optional

from android_re_mcp.handlers.caps import cap_items
from android_re_mcp.handlers.crypto_variants import scan_crypto_variants

_ELF_MAGIC = b"\x7fELF"

_MACHINE_NAMES = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x86_64", 183: "AArch64"}

# ── ELF section-header table (32/64-bit little-endian) ────────────────────

def _elf_sections(data: bytes) -> list[dict] | None:
    """``[{"name", "offset", "size", "vaddr", "flags"}]`` for alloc sections.

    ``None`` when there is no (usable) section-header table — stripped or
    packed payloads; callers degrade instead of guessing.
    """
    if len(data) < 0x40 or data[:4] != _ELF_MAGIC:
        return None
    is64 = data[4] == 2
    if data[5] != 1:  # EI_DATA: only little-endian Android ABIs
        return None
    try:
        if is64:
            shoff = int.from_bytes(data[0x28:0x30], "little")
            shentsize = int.from_bytes(data[0x3A:0x3C], "little")
            shnum = int.from_bytes(data[0x3C:0x3E], "little")
            shstrndx = int.from_bytes(data[0x3E:0x40], "little")
            width = 8
        else:
            shoff = int.from_bytes(data[0x20:0x24], "little")
            shentsize = int.from_bytes(data[0x2E:0x30], "little")
            shnum = int.from_bytes(data[0x30:0x32], "little")
            shstrndx = int.from_bytes(data[0x32:0x34], "little")
            width = 4
        if shoff == 0 or shnum == 0 or shstrndx in (0, 0xFFFF):
            return None
        if shoff + shnum * shentsize > len(data):
            return None
        str_hdr = shoff + shstrndx * shentsize
        str_off_field = 0x18 if is64 else 0x10
        str_size_field = 0x20 if is64 else 0x14
        str_off = int.from_bytes(data[str_hdr + str_off_field:str_hdr + str_off_field + width], "little")
        str_size = int.from_bytes(data[str_hdr + str_size_field:str_hdr + str_size_field + width], "little")
        if str_off + str_size > len(data):
            return None
        strtab = data[str_off:str_off + str_size]
        out: list[dict] = []
        for i in range(shnum):
            base = shoff + i * shentsize
            name_off = int.from_bytes(data[base:base + 4], "little")
            end = strtab.find(b"\x00", name_off)
            name = "" if end == -1 else strtab[name_off:end].decode("latin-1")
            sh_type = int.from_bytes(data[base + 4:base + 8], "little")
            if sh_type in (0, 8):  # SHT_NULL; SHT_NOBITS (.bss) has a size but no bytes in the file
                continue
            if is64:
                flags = int.from_bytes(data[base + 8:base + 16], "little")
                addr_off, off_field, size_field = 0x10, 0x18, 0x20
            else:
                # Elf32_Shdr: name 0, type 4, flags 8, addr 12, offset 16, size 20, link 24 ... The old
                # code read the flags from 24 (sh_link), so no 32-bit section ever looked executable or
                # allocated (pass-2 F-52).
                flags = int.from_bytes(data[base + 8:base + 12], "little")
                addr_off, off_field, size_field = 0x0C, 0x10, 0x14
            vaddr = int.from_bytes(data[base + addr_off:base + addr_off + width], "little")
            offset = int.from_bytes(data[base + off_field:base + off_field + width], "little")
            size = int.from_bytes(data[base + size_field:base + size_field + width], "little")
            out.append({"name": name, "offset": offset, "size": size, "vaddr": vaddr, "flags": flags})
        return out
    except (IndexError, ValueError):
        return None


def _exec_sections(data: bytes) -> list[dict]:
    """Executable alloc sections (SHF_EXECINSTR), skipping empty ones."""
    sections = _elf_sections(data) or []
    return [s for s in sections if s["flags"] & 0x4 and s["size"] > 0]


def _va_of_offset(data: bytes, offset: int) -> int | None:
    """File offset → virtual address via SHF_ALLOC sections, or None."""
    for s in _elf_sections(data) or []:
        if s["flags"] & 0x2 and s["offset"] <= offset < s["offset"] + s["size"]:
            return s["vaddr"] + (offset - s["offset"])
    return None


# ── shared input loading ──────────────────────────────────────────────────

def _load_so(args: dict, tool: str, abi_default: str = "arm64-v8a") -> tuple[str, bytes, Path] | dict:
    """Resolve so_path, or apk_path+abi (largest lib wins), to raw bytes.

    Returns ``(name, data, source_path)`` — the real path matters: in-place
    patching must write beside the SOURCE (a bare ``name`` once wrote next
    to the server's CWD, silently clobbering a same-named file there), and
    an APK-extracted lib is a scratch copy that must not be patched
    in place — or an error-result dict shaped for the tool.
    """
    so_path = args.get("so_path", "")
    apk_path = args.get("apk_path", "")
    abi = args.get("abi", abi_default)
    path: Path | None = None
    extracted_from_apk = False
    if so_path:
        path = Path(so_path)
        if not path.is_file():
            return {"status": "error", "tool": tool, "error": f"so_path '{so_path}' not found"}
    elif apk_path:
        from android_re_mcp.handlers.native import ApkExtractionError, _extract_native_libs

        skipped: list[dict] = []
        try:
            files = _extract_native_libs(apk_path, abi, skipped=skipped)
        except ApkExtractionError as exc:
            return {"status": "error", "tool": tool,
                    "error": f"APK extraction failed: {exc}"}
        biggest_skip = max(skipped, key=lambda item: item["size"], default=None)
        if biggest_skip and (not files or biggest_skip["size"] > max(f.stat().st_size for f in files)):
            # "largest lib wins": answering for the next one down would describe a library the caller did not
            # get, so say which one could not be read (pass-5 F-84)
            return {"status": "error", "tool": tool,
                    "error": f"the largest library, {biggest_skip['entry']}, was not read: {biggest_skip['reason']}",
                    "hint": ("Extract it and pass so_path, or raise ANDROID_RE_MCP_MAX_ENTRY_MB "
                             "if it is over the per-entry cap.")}
        if not files:
            return {"status": "error", "tool": tool,
                    "error": f"no .so files under lib/{abi} in the APK", "hint": "Check abi (arm64-v8a, armeabi-v7a, x86_64)."}
        path = max(files, key=lambda f: f.stat().st_size)
        extracted_from_apk = True
    else:
        return {"status": "error", "tool": tool, "error": "provide either so_path or apk_path."}
    try:
        from android_re_mcp.handlers.apkscan import PayloadTooLarge, read_file_capped

        return path.name, read_file_capped(path), path, extracted_from_apk
    except (OSError, PayloadTooLarge) as exc:
        return {"status": "error", "tool": tool, "error": str(exc)}


def _write_patched(source: Path, patched: bytes, out_path: Optional[str], tool: str,
                   from_apk: bool) -> dict:
    """Write a patched .so honestly.

    In-place (no *out_path*) is only allowed for a real ``so_path``
    source: the extracted-from-APK path is a scratch copy. The write goes
    through a temp file + ``os.replace`` so a failed write never leaves a
    half-patched file, and an in-place patch keeps its ``.bak`` beside the
    source.
    """
    if out_path:
        target = Path(out_path)
    elif from_apk:
        return {"status": "error", "tool": tool,
                "error": ("the .so came from apk_path (a scratch copy) — in-place patching "
                          "is refused; pass output_path for the patched file")}
    else:
        target = source
    bak = None
    if out_path is None or (target.exists() and target.samefile(source)):
        bak = target.with_name(target.name + ".bak")
        if not bak.exists():
            shutil.copy2(target, bak)
    tmp = target.with_name(target.name + f".patch-{os.getpid()}.tmp")
    try:
        tmp.write_bytes(patched)
        # the new file would get the umask's mode: keep the replaced file's (a 0755 .so stays 0755)
        mode_from = target if target.exists() else source
        os.chmod(tmp, stat.S_IMODE(mode_from.stat().st_mode))
        os.replace(tmp, target)
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        return {"status": "error", "tool": tool, "error": f"write failed: {exc}"}
    return {"ok": True, "target": target, "bak": bak}


def _capstone_for(machine: int):
    """``(Cs instance, label)`` for an e_machine, or ``(None, reason)``.

    The machine check runs before importing capstone so an unsupported
    architecture is reported as such even when the optional extra is absent.
    """
    if machine not in (183, 40, 62, 3):
        return None, (
            f"machine {_MACHINE_NAMES.get(machine, machine)} is not supported "
            "(supported: AArch64, ARM, x86, x86_64)"
        )

    import capstone as cs

    if machine == 183:
        return cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_LITTLE_ENDIAN), "arm64"
    if machine == 40:
        return cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM | cs.CS_MODE_LITTLE_ENDIAN), "arm"
    if machine == 62:
        return cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64), "x86_64"
    return cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32), "x86"


def _elf_machine(data: bytes) -> int | None:
    if len(data) < 0x14 or data[:4] != _ELF_MAGIC:
        return None
    return int.from_bytes(data[0x12:0x14], "little")


_SKIP = ".byte"        # the pseudo-instruction capstone emits for bytes it cannot decode
_MAX_INSN_LEN = 15     # longest x86 instruction; ARM and AArch64 are fixed at 4
_WINDOW = 1 << 20      # bytes decoded per capstone call: bounds memory, not the result


def _iter_insns(md, data: bytes, start: int, size: int, base: int, window: int | None = None):
    """Yield the instruction stream of ``data[start:start + size]`` one dict at a time.

    ``base`` is the section's virtual address (capstone resolves PC-relative targets
    against it). Bytes capstone cannot decode are skipped (4 bytes on ARM and AArch64,
    1 on x86) instead of ending the stream, so embedded constants split it rather than
    cutting it short. The section is decoded ``window`` bytes at a time: the old loop
    copied the whole rest of the section on every undecodable word, which is quadratic
    on data-heavy sections, and kept every instruction of the section in a list.
    """
    window = window or _WINDOW
    md.skipdata = True
    md.skipdata_setup = (_SKIP, None, None)
    end = start + size
    pos = start
    while pos < end:
        stop = min(end, pos + window)
        # look a little past ``stop`` so an x86 instruction that straddles it decodes whole
        view = data[pos:min(end, stop + _MAX_INSN_LEN)]
        nxt = pos
        for address, length, mnemonic, op_str in md.disasm_lite(view, base + (pos - start)):
            offset = start + (address - base)
            if offset >= stop:
                break  # belongs to the next window
            nxt = offset + length
            if mnemonic != _SKIP:
                yield {"address": address, "mnemonic": mnemonic, "op_str": op_str or "", "size": length}
        if nxt == pos:
            break  # fewer bytes left than the shortest instruction
        pos = nxt


def _with_context(stream, before: int, after: int):
    """Yield ``(prev, insn, ahead)`` for each instruction of *stream*.

    ``prev`` holds up to *before* instructions that precede it (oldest first) and
    ``ahead`` the next *after* ones. Both are live deques that change on the next
    step, so a caller reads them inside its loop body and keeps no reference.
    """
    it = iter(stream)
    ahead: deque = deque(islice(it, after + 1))
    prev: deque = deque(maxlen=before)
    while ahead:
        insn = ahead.popleft()
        yield prev, insn, ahead
        prev.append(insn)
        for more in islice(it, 1):
            ahead.append(more)


# ARM32 condition suffixes (popne, bxeq, blls ...); AL is the unsuffixed form
_ARM_COND = r"(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)"
_ARM_COND_SUFFIX = re.compile(_ARM_COND + "$")
_ARM_BRANCH = re.compile(rf"b(?:l|x|lx|xj)?{_ARM_COND}?")
_PC_IN_LIST = re.compile(r"\bpc\b")


def _is_terminator(machine: int, insn: dict) -> bool:
    """Does *insn* end a ROP gadget on this architecture?

    ARM32 has no ``ret``: a return is ``bx lr``, ``pop {..., pc}`` (``ldm`` with pc
    in the list), ``mov pc, lr`` or ``ldr pc, [sp], #4``, each possibly condition-
    suffixed. The old set was ``{"ret", "bx"}``, which never matched a mnemonic that
    capstone prints in ARM mode and so missed every pop-to-pc gadget.
    """
    mnem, ops = insn["mnemonic"], insn["op_str"]
    if machine == 40:
        base = _ARM_COND_SUFFIX.sub("", mnem)  # popne -> pop, bxeq -> bx
        if base == "bx":
            return True
        if base in ("pop", "ldm", "ldmib", "ldmda", "ldmdb"):
            return bool(_PC_IN_LIST.search(ops))
        if base in ("mov", "ldr"):
            return ops.replace(" ", "").startswith("pc,")
        return False
    return mnem in SoSecHandler._TERMINATORS.get(machine, {"ret"})


def _is_branch(machine: int, insn: dict) -> bool:
    """A control-flow transfer that ends the run of instructions before a terminator."""
    mnem = insn["mnemonic"]
    if mnem in _BRANCH_MNEMONICS or mnem.startswith("j"):
        return True
    if machine == 183:  # capstone prints conditional branches as b.eq, b.ne ...
        return mnem.startswith("b.") or mnem in ("retaa", "retab")
    if machine == 40:  # bne, bleq, blx ... are not in the generic set
        return bool(_ARM_BRANCH.fullmatch(mnem)) or _is_terminator(machine, insn)
    return False


_BRANCH_MNEMONICS = {
    "b", "bl", "br", "blr", "cbz", "cbnz", "tbz", "tbnz", "ret",
    "jmp", "call", "loop", "loope", "loopne", "jrcxz", "jge", "jle", "jg", "jl", "je", "jne",
    "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp",
}

# ARM32 is decoded in ARM mode only (pass-2 F-32); say so wherever the result is for that architecture
_ARM_MODE_NOTE = {"arm": (" ARM32 is decoded in ARM mode only: Thumb and Thumb-2 code, which is most of an "
                          "armeabi-v7a library, is not decoded as such, so results there are incomplete "
                          "and may include instructions that are really Thumb data.")}

_RIP_REL = re.compile(r"\[rip ([+-]) (0x[0-9a-fA-F]+|\d+)\]")  # x86_64: capstone's `[rip + 0xff4]`

_HEX_TAIL = re.compile(r"(0x[0-9a-fA-F]+)(?!.*0x[0-9a-fA-F]+)")


def _hex_in(text: str) -> int | None:
    """The last hex number in a capstone operand string, if any."""
    m = _HEX_TAIL.search(text)
    return int(m.group(1), 16) if m else None


def _branch_dest(op_str: str) -> int | None:
    """Branch target from the last operand (capstone prints small targets in decimal like #8)."""
    part = op_str.rsplit(",", 1)[-1].strip()
    if part.startswith("#"):
        part = part[1:].strip()
    try:
        if part.lower().startswith("0x") or part.lower().startswith("-0x"):
            return int(part, 16)
        return int(part, 10)
    except ValueError:
        return _hex_in(op_str)


# ── the handler ───────────────────────────────────────────────────────────

_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PT_DYNAMIC = 2
_DT_BIND_NOW = 24
_DT_FLAGS = 30
_DT_RPATH = 15
_DT_RUNPATH = 29
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1


# ── arm64 adrp-based references (so_xrefs) ─────────────────────────────
#
# The ADRP, ADD (immediate) and LDR (immediate) decoders follow AndroidDecryptHub's
# daemon/src/elf_xref.ts (MIT, Copyright (c) 2026 taisuii) at a0a2077f; the load/store decoder is
# widened to the whole unsigned-offset family (stores, bytes and halfwords) and the pairing tracks
# registers through chained adds.

def decode_adrp(word: int, pc: int) -> tuple[int, int] | None:
    """``(rd, page)`` for ADRP, else None."""
    if word & 0x9F000000 != 0x90000000:
        return None
    imm = ((((word >> 5) & 0x7FFFF) << 2) | ((word >> 29) & 0x3)) << 12
    if imm & 0x100000000:
        imm -= 0x200000000
    return word & 0x1F, ((pc & ~0xFFF) + imm) & 0xFFFFFFFFFFFFFFFF


def decode_add_imm(word: int) -> dict | None:
    """ADD (immediate), 32- or 64-bit: ``{rd, rn, imm, shift, is64}`` with ``imm`` already shifted."""
    top = word & 0xFF800000
    if top not in (0x91000000, 0x11000000):
        return None
    shift = 12 if (word >> 22) & 1 else 0
    return {"rd": word & 0x1F, "rn": (word >> 5) & 0x1F, "imm": ((word >> 10) & 0xFFF) << shift,
            "shift": shift, "is64": top == 0x91000000}


def decode_ldst_imm(word: int) -> dict | None:
    """Load/store register, unsigned immediate offset: ``{rt, rn, offset, bytes, load}``.

    Covers the integer forms (strb/ldrb/ldrsb ... str/ldr, prfm) and the SIMD/FP forms up to 128
    bits; ``offset`` is imm12 scaled by the access size.
    """
    if word & 0x3B000000 != 0x39000000:
        return None
    size, opc = word >> 30, (word >> 22) & 0x3
    if (word >> 26) & 1:  # SIMD/FP: opc bit 1 widens to 128 bits, bit 0 is the load bit
        scale = size | ((opc & 2) << 1)
        if scale > 4:
            return None
        load = bool(opc & 1)
    else:
        scale, load = size, opc != 0
    return {"rt": word & 0x1F, "rn": (word >> 5) & 0x1F,
            "offset": ((word >> 10) & 0xFFF) << scale, "bytes": 1 << scale, "load": load}


def _ends_pairing(word: int) -> bool:
    """Unconditional branches, calls and returns: register values do not survive them."""
    return ((word & 0x7C000000) == 0x14000000                       # b / bl
            or (word & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000, 0xD63F0000)  # ret / br / blr
            or (word & 0xFFFFFFFF) in (0xD65F0BFF, 0xD65F0FFF))      # retaa / retab


def _writes_reg(word: int, reg: int) -> bool:
    """Whether the instruction may overwrite ``reg``; a false yes only ends a pairing early."""
    if _is_control_flow(word):
        return False  # bits 4:0 of a branch are not a destination; _ends_pairing decides about branches
    ldst = decode_ldst_imm(word)
    if ldst is not None:
        return ldst["load"] and ldst["rt"] == reg
    if (word & 0x3B200400) == 0x38000400 and (word >> 5) & 0x1F == reg:  # pre/post-index writeback
        return True
    if (word & 0x3A000000) == 0x28000000:  # load/store pair: a load writes Rt and Rt2
        return bool((word >> 22) & 1) and reg in (word & 0x1F, (word >> 10) & 0x1F)
    return word & 0x1F == reg


def adrp_refs(words: list[tuple[int, int]], target: int, window: int = 0) -> list[dict]:
    """References to ``target`` from the ADRP that is ``words[0]``.

    ``words`` is ``[(address, word), ...]``: the adrp and the contiguous instructions after it.
    Registers derived from the page by ``add #imm`` are followed; an add that lands exactly on the
    target is an ``add``/``add-lsl12`` reference, a load or store whose address is the target is a
    ``ldr``/``str`` reference, and one landing within ``window`` bytes after it is reported with
    ``near``. When the adrp loads the target's page and nothing in the window uses the register,
    the adrp itself is reported as ``adrp-only``. Each entry is ``{address, form, value, ...}``.
    """
    address, word = words[0]
    decoded = decode_adrp(word, address)
    if decoded is None or decoded[0] == 31:
        return []
    rd, page = decoded
    tracked = {rd: page}
    out: list[dict] = []
    consumed = False
    for at, follow in words[1:]:
        add = decode_add_imm(follow)
        ldst = decode_ldst_imm(follow) if add is None else None
        if add is not None and add["rn"] in tracked:
            consumed = True
            mask = 0xFFFFFFFFFFFFFFFF if add["is64"] else 0xFFFFFFFF
            value = (tracked[add["rn"]] + add["imm"]) & mask
            if value == target:
                out.append({"address": at, "form": "add-lsl12" if add["shift"] else "add", "value": value})
            tracked[add["rd"]] = value
        elif ldst is not None and ldst["rn"] in tracked:
            consumed = True
            value = (tracked[ldst["rn"]] + ldst["offset"]) & 0xFFFFFFFFFFFFFFFF
            if target <= value < target + max(window, 1):
                entry = {"address": at, "form": "ldr" if ldst["load"] else "str", "value": value,
                         "width": ldst["bytes"]}
                if value != target:
                    entry["near"] = True
                out.append(entry)
            if ldst["load"]:
                tracked.pop(ldst["rt"], None)
        else:
            for reg in [r for r in tracked if _writes_reg(follow, r)]:
                del tracked[reg]
        if not tracked or _ends_pairing(follow):
            break
    if not consumed and page == target & ~0xFFF:
        out.append({"address": address, "form": "adrp-only", "value": page})
    return out


# ── arm64 direct syscalls (native_svc_scan) ──────────────────────────────
#
# Ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii) at a0a2077f: svcScan in
# daemon/src/analysis.ts and attributeSite in daemon/src/syscall_watch.ts.

_SVC0 = 0xD4000001
_SVC0_BYTES = _SVC0.to_bytes(4, "little")
_PT_LOAD = 1
_PF_X = 1
_EM_AARCH64 = 183


def _is_control_flow(word: int) -> bool:
    """Exception-generating, branch, compare-and-branch, test-and-branch, ret, br and blr."""
    return ((word & 0xFF000000) == 0xD4000000           # svc and the other exception generators
            or (word & 0x7C000000) == 0x14000000         # b / bl
            or (word & 0x7E000000) == 0x34000000         # cbz / cbnz
            or (word & 0x7E000000) == 0x36000000         # tbz / tbnz
            or (word & 0xFF000010) == 0x54000000         # b.cond
            or (word & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000, 0xD63F0000))  # ret / br / blr


def _may_write_x8(word: int) -> bool:
    """Whether the instruction might write x8/w8. A false yes only costs coverage."""
    if (word & 0x3B000000) == 0x39000000:              # LDR/STR (unsigned offset): bit 22 set = load
        return (word >> 22) & 1 == 1 and word & 0x1F == 8
    if (word & 0x3A000000) == 0x28000000:              # LDP/STP family
        if (word >> 22) & 1 != 1:
            return False
        return word & 0x1F == 8 or (word >> 10) & 0x1F == 8
    if _is_control_flow(word):
        return False
    return word & 0x1F == 8                            # anything else naming Rd = 8


def attribute_svc_site(data: bytes, offset: int, lookback: int = 10) -> dict:
    """``{nr, how, evidence}`` for the ``svc #0`` at file ``offset``.

    Walks back at most ``lookback`` instructions for the ``movz x8/w8`` that sets the number.
    Anything closer to the svc that may write x8 (including a ``movk``, which this does not
    model) makes the site ``ambiguous-write``; a control-flow instruction ends the walk, so a
    neighbouring stub's number is never borrowed. ``how`` is ``movz-imm``, ``movz-imm-lsl16``,
    ``ambiguous-write`` or ``unknown``; ``nr`` is None unless the number was found.
    """
    evidence: list[str] = []
    shadowed = False
    for i in range(1, lookback + 1):
        off = offset - i * 4
        if off < 0:
            break
        word = int.from_bytes(data[off:off + 4], "little")
        reg = "x8" if word & 0x80000000 else "w8"
        masked = word & 0xFFE0001F
        if masked in (0xD2800008, 0x52800008):         # movz x8/w8, #imm16
            nr = (word >> 5) & 0xFFFF
            evidence.append(f"movz {reg}, #{nr} @ {off:#x}")
            return {"nr": None, "how": "ambiguous-write", "evidence": evidence} if shadowed else \
                {"nr": nr, "how": "movz-imm", "evidence": evidence}
        if masked in (0xD2A00008, 0x52A00008):         # movz x8/w8, #imm16, lsl #16
            half = (word >> 5) & 0xFFFF
            evidence.append(f"movz {reg}, #{half}, lsl #16 @ {off:#x}")
            return {"nr": None, "how": "ambiguous-write", "evidence": evidence} if shadowed else \
                {"nr": half << 16, "how": "movz-imm-lsl16", "evidence": evidence}
        if masked in (0xF2800008, 0x72800008):         # movk x8/w8: half of a constant, not modelled
            evidence.append(f"movk {reg} (not modelled) @ {off:#x}")
            shadowed = True
            continue
        if _may_write_x8(word):
            evidence.append(f"x8 write @ {off:#x}")
            shadowed = True
        if _is_control_flow(word):
            evidence.append(f"control flow @ {off:#x}")
            break
    return {"nr": None, "how": "ambiguous-write" if shadowed else "unknown", "evidence": evidence}


def scan_svc_sites(data: bytes, segments: list[dict]) -> tuple[list[tuple[int, int]], int, int]:
    """``([(file offset, va)], executable PT_LOADs, bytes scanned)`` for every aligned ``svc #0``."""
    sites: list[tuple[int, int]] = []
    exec_segments = scanned = 0
    for seg in segments:
        if seg["type"] != _PT_LOAD or not seg["flags"] & _PF_X:
            continue
        exec_segments += 1
        start = seg["offset"]
        end = min(start + seg["filesz"], len(data))
        if end <= start:
            continue
        scanned += (end - start) // 4 * 4
        idx = data.find(_SVC0_BYTES, start, end)
        while idx >= 0:
            if (idx - start) % 4 == 0:
                sites.append((idx, seg["vaddr"] + (idx - start)))
                idx = data.find(_SVC0_BYTES, idx + 4, end)
            else:
                idx = data.find(_SVC0_BYTES, idx + 1, end)
    return sites, exec_segments, scanned


def checksec_data(name: str, data: bytes) -> dict:
    """Compute checksec facts for one ELF byte blob; returns the output dict.

    Raises ValueError with a concise message when the input is not a readable
    little-endian ELF. Shared by elf_checksec and the sweep orchestrator so both
    report identical facts.
    """
    if data[:4] != _ELF_MAGIC or len(data) < 0x34:
        raise ValueError(f"'{name}' is not an ELF")
    is64 = data[4] == 2
    if data[5] != 1:
        raise ValueError("big-endian ELF is not an Android ABI")
    e_type = int.from_bytes(data[0x10:0x12], "little")
    machine = _elf_machine(data) or 0

    notes: list[str] = []
    try:
        if is64:
            phoff = int.from_bytes(data[0x20:0x28], "little")
            phentsize = int.from_bytes(data[0x36:0x38], "little")
            phnum = int.from_bytes(data[0x38:0x3A], "little")
        else:
            phoff = int.from_bytes(data[0x1C:0x20], "little")
            phentsize = int.from_bytes(data[0x2A:0x2C], "little")
            phnum = int.from_bytes(data[0x2C:0x2E], "little")
    except (IndexError, ValueError) as exc:
        raise ValueError("truncated ELF header") from exc

    gnu_stack_flags = None
    has_relro = False
    dyn_bytes = b""
    load_aligns: list[int] = []
    if phoff and phnum and phoff + phnum * phentsize <= len(data):
        for i in range(phnum):
            base = phoff + i * phentsize
            p_type = int.from_bytes(data[base:base + 4], "little")
            if p_type == _PT_LOAD:
                align_field = 0x30 if is64 else 0x1C
                load_aligns.append(int.from_bytes(data[base + align_field:base + align_field + (8 if is64 else 4)], "little"))
            if p_type == _PT_GNU_STACK:
                flags_field = 0x4 if is64 else 0x18
                gnu_stack_flags = int.from_bytes(data[base + flags_field:base + flags_field + 4], "little")
            elif p_type == _PT_GNU_RELRO:
                has_relro = True
            elif p_type == _PT_DYNAMIC:
                off_field = 0x8 if is64 else 0x4
                size_field = 0x20 if is64 else 0x10
                off = int.from_bytes(data[base + off_field:base + off_field + (8 if is64 else 4)], "little")
                filesz = int.from_bytes(data[base + size_field:base + size_field + (8 if is64 else 4)], "little")
                if off + filesz <= len(data):
                    dyn_bytes = data[off:off + filesz]
    else:
        notes.append("program-header table unreadable — features degrade")

    bind_now = False
    runpath = False
    rpath = False
    w, es = (8, 16) if is64 else (4, 8)
    for i in range(len(dyn_bytes) // es):
        base = i * es
        tag = int.from_bytes(dyn_bytes[base:base + w], "little")
        val = int.from_bytes(dyn_bytes[base + w:base + 2 * w], "little")
        if tag == _DT_BIND_NOW:
            bind_now = True
        elif tag == _DT_FLAGS and val & _DF_BIND_NOW:
            bind_now = True
        elif tag == _DT_FLAGS_1 and val & _DF_1_NOW:
            bind_now = True
        elif tag == _DT_RUNPATH:
            runpath = True
        elif tag == _DT_RPATH:
            rpath = True

    def _dynsym_names() -> set[str]:
        """Dynamic symbol names (including undefined imports) from SHT_DYNSYM or PT_DYNAMIC.

        Raw substring search over the file mistook .rodata strings like
        "__stack_chk_fail" for stack-canary imports and any "*_chk" text for FORTIFY.
        """
        names: set[str] = set()
        w = 8 if is64 else 4
        entsz = 24 if is64 else 16
        off_f, size_f, link_f, ents_f = ((24, 32, 40, 56) if is64 else (16, 20, 24, 36))
        sh_off = int.from_bytes(data[0x28:0x30] if is64 else data[0x20:0x24], "little")
        shentsize = int.from_bytes(data[0x3A:0x3C] if is64 else data[0x2E:0x30], "little")
        shnum = int.from_bytes(data[0x3C:0x3E] if is64 else data[0x32:0x34], "little")

        def read_cstr(buf: bytes, offset: int) -> "str | None":
            if offset < 0 or offset >= len(buf):
                return None
            end = buf.find(b"\x00", offset)
            if end < 0:
                return None
            return buf[offset:end].decode("utf-8", "replace") or None

        if sh_off and shnum and shentsize >= (64 if is64 else 40) and sh_off + shnum * shentsize <= len(data):
            for i in range(shnum):
                b = sh_off + i * shentsize
                if int.from_bytes(data[b + 4:b + 8], "little") != 11:  # SHT_DYNSYM
                    continue
                sy_off = int.from_bytes(data[b + off_f:b + off_f + w], "little")
                sy_size = int.from_bytes(data[b + size_f:b + size_f + w], "little")
                sh_link = int.from_bytes(data[b + link_f:b + link_f + 4], "little")
                sy_ents = int.from_bytes(data[b + ents_f:b + ents_f + w], "little") or entsz
                if sy_ents < entsz or sh_link >= shnum or sy_off + sy_size > len(data):
                    continue
                sb = sh_off + sh_link * shentsize
                st_off = int.from_bytes(data[sb + off_f:sb + off_f + w], "little")
                st_size = int.from_bytes(data[sb + size_f:sb + size_f + w], "little")
                if st_off + st_size > len(data):
                    continue
                strtab = data[st_off:st_off + st_size]
                for idx in range(min(sy_size // sy_ents, 200_000)):
                    s_pos = sy_off + idx * sy_ents
                    st_name = int.from_bytes(data[s_pos:s_pos + 4], "little")
                    nm = read_cstr(strtab, st_name)
                    if nm:
                        names.add(nm)
            return names
        names.clear()

        # Sectionless fallback via PT_LOAD VA mapping and PT_DYNAMIC entries.
        loads: list[tuple[int, int, int]] = []
        dyn_tags: dict[int, int] = {}
        phoff = int.from_bytes(data[0x20:0x28] if is64 else data[0x1C:0x20], "little")
        phentsize = int.from_bytes(data[0x36:0x38] if is64 else data[0x2A:0x2C], "little")
        phnum = int.from_bytes(data[0x38:0x3A] if is64 else data[0x2C:0x2E], "little")
        if phoff and phentsize >= (56 if is64 else 32) and phoff + phnum * phentsize <= len(data):
            for i in range(phnum):
                b = phoff + i * phentsize
                p_type = int.from_bytes(data[b:b + 4], "little")
                po_f, pv_f, ps_f = ((8, 16, 32) if is64 else (4, 8, 16))
                p_off = int.from_bytes(data[b + po_f:b + po_f + w], "little")
                p_va = int.from_bytes(data[b + pv_f:b + pv_f + w], "little")
                p_fs = int.from_bytes(data[b + ps_f:b + ps_f + w], "little")
                if p_type == 1:
                    loads.append((p_va, p_off, p_fs))
                elif p_type == _PT_DYNAMIC and p_off < len(data):
                    dbytes = data[p_off:p_off + max(0, min(p_fs, len(data) - p_off))]
                    step = 16 if is64 else 8
                    for j in range(len(dbytes) // step):
                        tag = int.from_bytes(dbytes[j * step:j * step + w], "little")
                        val = int.from_bytes(dbytes[j * step + w:(j + 1) * step], "little")
                        if tag == 0:
                            break
                        dyn_tags[tag] = val

        def va_to_off(va: int) -> int | None:
            for vaddr, off, filesz in loads:
                if vaddr <= va < vaddr + filesz:
                    mapped = off + (va - vaddr)
                    return mapped if mapped < len(data) else None
            return va if va < len(data) else None

        str_va, sym_va, str_sz = dyn_tags.get(5), dyn_tags.get(6), dyn_tags.get(10)
        if not str_va or not sym_va or not str_sz:
            return set()
        str_off, sym_off = va_to_off(str_va), va_to_off(sym_va)
        if str_off is None or sym_off is None or str_off + str_sz > len(data):
            return set()
        count = 0
        h_addr = dyn_tags.get(4)
        gh_addr = dyn_tags.get(0x6FFFFEF5)
        h_off = va_to_off(h_addr) if h_addr else None
        gh_off = va_to_off(gh_addr) if gh_addr else None
        if h_off is not None and h_off + 8 <= len(data):
            count = int.from_bytes(data[h_off + 4:h_off + 8], "little")
        elif gh_off is not None and gh_off + 16 <= len(data):
            nbuckets = int.from_bytes(data[gh_off:gh_off + 4], "little")
            symoffset = int.from_bytes(data[gh_off + 4:gh_off + 8], "little")
            bloom_size = int.from_bytes(data[gh_off + 8:gh_off + 12], "little")
            buckets_off = gh_off + 16 + bloom_size * w
            chains_off = buckets_off + nbuckets * 4
            max_idx = symoffset - 1
            if 0 < nbuckets <= 1_000_000 and buckets_off + nbuckets * 4 <= len(data):
                steps = 0
                for bi in range(nbuckets):
                    bpos = buckets_off + bi * 4
                    idx = int.from_bytes(data[bpos:bpos + 4], "little")
                    if idx == 0:
                        continue
                    while steps < 500_000:
                        cpos = chains_off + (idx - symoffset) * 4
                        if cpos < 0 or cpos + 4 > len(data):
                            break
                        cval = int.from_bytes(data[cpos:cpos + 4], "little")
                        steps += 1
                        if idx > max_idx:
                            max_idx = idx
                        idx += 1
                        if cval & 1:
                            break
            count = max_idx + 1 if max_idx >= symoffset else 0
        count = min(count, 200_000)
        if sym_off >= len(data):
            return set()
        count = min(count, (len(data) - sym_off) // entsz)
        strtab = data[str_off:str_off + str_sz]
        for idx in range(count):
            s_pos = sym_off + idx * entsz
            nm = read_cstr(strtab, int.from_bytes(data[s_pos:s_pos + 4], "little"))
            if nm:
                names.add(nm)
        return names

    sym_names = _dynsym_names()
    canary = "__stack_chk_fail" in sym_names or "__stack_chk_guard" in sym_names
    chk_names = sorted(n.encode("utf-8") for n in sym_names
                       if n.endswith("_chk") and not n.startswith("__stack_chk"))
    fortify = bool(chk_names)

    nx = None
    nx_detail = "no PT_GNU_STACK segment (treated as executable stack)"
    if gnu_stack_flags is not None:
        nx = not (gnu_stack_flags & 0x1)
        nx_detail = "PT_GNU_STACK is RW (no execute)" if nx else "PT_GNU_STACK is RWX (stack is executable)"

    pie = e_type == 3
    relro = "full" if (has_relro and bind_now) else ("partial" if has_relro else False)

    def feature(value, detail):
        return {"value": value, "detail": detail}

    features = {
        "pie": feature(pie, "ET_DYN (shared object or PIE)" if pie else "ET_EXEC — no PIE"),
        "nx": feature(nx, nx_detail),
        "relro": feature(relro,
                         "PT_GNU_RELRO + BIND_NOW" if relro == "full"
                         else "PT_GNU_RELRO without BIND_NOW" if relro == "partial"
                         else "no PT_GNU_RELRO segment"),
        "canary": feature(canary, "stack-protector symbols present" if canary else "no __stack_chk_* symbols"),
        "fortify": feature(fortify, f"{len(chk_names)} fortified _chk symbols" + (f" (e.g. {chk_names[0].decode()})" if chk_names else "")),
        "runpath": feature(bool(runpath or rpath),
                           "DT_RUNPATH entry present" if runpath else "DT_RPATH entry present" if rpath else "no RUNPATH/RPATH"),
    }
    hardened = sum(1 for f in (features["pie"], features["nx"], features["canary"], features["fortify"]) if f["value"]) \
        + (1 if features["relro"]["value"] == "full" else 0)
    if chk_names:
        notes.append("fortified names: " + ", ".join(n.decode() for n in chk_names[:10])
                     + (f" (+{len(chk_names) - 10} more)" if len(chk_names) > 10 else ""))
    return {
        "lib": name,
        "elf": f"ELF {'64' if is64 else '32'}-bit {_MACHINE_NAMES.get(machine, machine)}, "
               f"{'DYN' if e_type == 3 else 'EXEC' if e_type == 2 else e_type}",
        "features": features,
        "hardened": f"{hardened}/5",
        "page_size": page_size_facts(is64, load_aligns),
        "notes": notes,
    }


PAGE_16K = 16384


def page_size_facts(is64: bool, load_aligns: list[int]) -> dict:
    """PT_LOAD p_align values and whether the library loads on a 16 KB-page device.

    Android's 16 KB devices are 64-bit only, so a 32-bit library is exempt (``page_size_16k`` None).
    A 64-bit library needs every PT_LOAD aligned to a multiple of 16 KB.
    """
    facts: dict = {"load_alignments": [hex(a) for a in load_aligns]}
    if not is64:
        facts.update(page_size_16k=None, note="32-bit library: exempt, 16 KB-page devices run 64-bit code only")
    elif not load_aligns:
        facts.update(page_size_16k=None, note="no PT_LOAD segment read")
    else:
        facts["page_size_16k"] = all(a and a % PAGE_16K == 0 for a in load_aligns)
    return facts


class SoSecHandler:
    """Native-ELF security & code search (E-PY-16 cherry-pick)."""

    # ── so_xrefs ──────────────────────────────────────────────────────────

    @staticmethod
    def _word_at(data: bytes, section: dict, address: int) -> int:
        offset = section["offset"] + (address - section["vaddr"])
        return int.from_bytes(data[offset:offset + 4], "little")

    def so_xrefs(self, args: dict) -> dict:
        """[TOOL] Find code references to an address in a .so (scan-based)."""
        loaded = _load_so(args, "so_xrefs")
        if isinstance(loaded, dict):
            return loaded
        name, data = loaded[:2]

        raw = args.get("address", "")
        try:
            target = int(str(raw), 0)
        except ValueError:
            try:
                target = int(str(raw), 10)  # decimal with leading zeros
            except ValueError:
                return {"status": "error", "tool": "so_xrefs",
                        "error": f"address '{raw}' is not a number (hex like 0x12340 or decimal)"}

        machine = _elf_machine(data)
        if machine is None:
            return {"status": "error", "tool": "so_xrefs", "error": f"'{name}' is not an ELF"}
        try:
            md, arch = _capstone_for(machine)
        except ImportError:
            return {"status": "missing_tool", "tool": "so_xrefs",
                    "error": "capstone is not installed in this Python environment.",
                    "hint": "pip install capstone (the android-re-mcp[native] extra)."}
        if md is None:
            return {"status": "error", "tool": "so_xrefs", "error": arch}

        scan_ahead = int(args.get("scan_ahead", 4))
        window = int(args.get("window", 0))
        refs: list[dict] = []
        page_loads: list[dict] = []
        for section in _exec_sections(data):
            stream = _iter_insns(md, data, section["offset"], section["size"], section["vaddr"])
            for _prev, insn, ahead in _with_context(stream, 0, scan_ahead):
                mnem = insn["mnemonic"]
                # 1. branches whose target is the address
                if _is_branch(machine, insn) and "[" not in insn["op_str"]:  # [..] is a load of the target
                    dest = _branch_dest(insn["op_str"])
                    if dest == target:
                        refs.append({"address": insn["address"], "insn": f"{mnem} {insn['op_str']}".strip(),
                                     "kind": "branch", "section": section["name"]})
                # 2. x86_64 RIP-relative operand: the next instruction's address plus the displacement
                # (lea of a string, a load of a global, a call through the GOT)
                if arch == "x86_64":
                    rip = _RIP_REL.search(insn["op_str"])
                    if rip is not None:
                        disp = int(rip.group(2), 0)
                        ea = insn["address"] + insn["size"] + (disp if rip.group(1) == "+" else -disp)
                        if ea == target:
                            refs.append({"address": insn["address"], "insn": f"{mnem} {insn['op_str']}".strip(),
                                         "kind": "rip-relative", "section": section["name"]})
                # 3. adrp Xn, page and the instructions after it that use Xn (or a register an add
                # derived from it): add, add lsl #12, and loads/stores from the page. The walk stops at
                # undecodable bytes, a branch or return, or when every tracked register is overwritten.
                if arch == "arm64" and mnem == "adrp":
                    words = [(insn["address"], self._word_at(data, section, insn["address"]))]
                    next_at = insn["address"] + insn["size"]
                    for follow in ahead:
                        if follow["address"] != next_at:
                            break  # undecodable bytes sit between the two: the pairing cannot run through them
                        words.append((follow["address"], self._word_at(data, section, follow["address"])))
                        next_at += follow["size"]
                    by_address = {insn["address"]: insn, **{f["address"]: f for f in ahead}}
                    for ref in adrp_refs(words, target, window):
                        found = by_address[ref["address"]]
                        entry = {"address": ref["address"], "insn": f"{found['mnemonic']} {found['op_str']}".strip(),
                                 "section": section["name"]}
                        if ref["form"] == "adrp-only":
                            page_loads.append(entry)
                            continue
                        entry["kind"] = "adrp+add" if ref["form"] == "add" else f"adrp+{ref['form']}"
                        if ref["form"] != "add":
                            entry["value"] = hex(ref["value"])
                        for key in ("width", "near"):
                            if key in ref:
                                entry[key] = ref[key]
                        refs.append(entry)
        refs.sort(key=lambda r: r["address"])
        shown, info = cap_items(
            refs, "the ref list is capped — raise ANDROID_RE_MCP_MAX_OUTPUT_LINES or scan a narrower .so")
        out: dict = {"target": hex(target), "lib": name, "arch": arch,
                     "total": info["total"], "refs": shown}
        if info["truncated"]:
            out["shown"] = info["shown"]
            out["truncated"] = True
            out["hint"] = info["hint"]
        if page_loads:
            page_loads.sort(key=lambda r: r["address"])
            loads_shown, loads_info = cap_items(page_loads, "raise scan_ahead to resolve more of them")
            out["page_loads"] = {"total": loads_info["total"], "sites": loads_shown}
            if loads_info["truncated"]:
                out["page_loads"]["truncated"] = True
        note = ("scan-based: branch targets, x86_64 [rip+disp] operands and arm64 adrp pages are resolved; after an "
                f"adrp the next {scan_ahead} instructions are followed for add, add lsl #12 (through chained adds) "
                "and loads/stores from the page, exact unless window is set (window hits carry near: true). An adrp of "
                "the target's page whose register nothing in that reach uses is listed in page_loads, not refs: its "
                "use may be further on, often for another address in the same page; "
                "literal pools, GOT/PLT indirection and movz/movk-built constants are not followed."
                + _ARM_MODE_NOTE.get(arch, ""))
        return {"status": "ok", "tool": "so_xrefs", "output": {**out, "note": note}}

    # ── rop_gadgets ───────────────────────────────────────────────────────

    # ARM32 (machine 40) is decided by _is_terminator: it has no `ret`
    _TERMINATORS = {
        183: {"ret", "retaa", "retab"},
        62: {"ret", "jmp", "call"},
        3: {"ret", "jmp", "call"},
    }

    def rop_gadgets(self, args: dict) -> dict:
        """[TOOL] Find ROP gadgets ending in ret (ARM64/ARM/x86) in a .so."""
        loaded = _load_so(args, "rop_gadgets")
        if isinstance(loaded, dict):
            return loaded
        name, data = loaded[:2]

        raw = args.get("depth")
        try:
            depth = max(1, min(int(raw) if raw is not None else 5, 20))
        except (TypeError, ValueError):
            depth = 5
        needle = str(args.get("filter", "") or "").lower()

        machine = _elf_machine(data)
        if machine is None:
            return {"status": "error", "tool": "rop_gadgets", "error": f"'{name}' is not an ELF"}
        try:
            md, arch = _capstone_for(machine)
        except ImportError:
            return {"status": "missing_tool", "tool": "rop_gadgets",
                    "error": "capstone is not installed in this Python environment.",
                    "hint": "pip install capstone (the android-re-mcp[native] extra)."}
        if md is None:
            return {"status": "error", "tool": "rop_gadgets", "error": arch}

        gadgets: list[dict] = []
        for section in _exec_sections(data):
            stream = _iter_insns(md, data, section["offset"], section["size"], section["vaddr"])
            for prev, insn, _ahead in _with_context(stream, depth, 0):
                if not _is_terminator(machine, insn):
                    continue
                # x86 jmp/call terminators only count when register-indirect
                if insn["mnemonic"] in ("jmp", "call") and not insn["op_str"].startswith(("r", "e")):
                    continue
                run: list[dict] = [insn]
                for back in reversed(prev):
                    if _is_branch(machine, back) or back["address"] + back["size"] != run[0]["address"]:
                        break  # a control-flow transfer, or undecodable bytes, end the run
                    run.insert(0, back)
                if len(run) < 2 and depth > 0:
                    continue  # bare ret only — noise
                text = "; ".join(f"{b['mnemonic']} {b['op_str']}".strip() for b in run)
                if needle and needle not in text.lower():
                    continue
                gadgets.append({"address": run[0]["address"], "gadget": text, "section": section["name"]})
        gadgets.sort(key=lambda g: g["address"])
        shown, info = cap_items(
            gadgets, "use the filter parameter to narrow (e.g. filter='pop', or raise depth)")
        out: dict = {"lib": name, "arch": arch, "depth": depth,
                     "total": info["total"], "gadgets": shown}
        if info["truncated"]:
            out["shown"] = info["shown"]
            out["truncated"] = True
            out["hint"] = info["hint"]
        note = ("forward-stream decode with resync: gadgets starting mid-instruction "
                "are not found (exact on ARM64, best-effort on x86)." + _ARM_MODE_NOTE.get(arch, ""))
        return {"status": "ok", "tool": "rop_gadgets", "output": {**out, "note": note}}

    # ── elf_checksec ──────────────────────────────────────────────────────

    _PT_GNU_STACK = 0x6474E551
    _PT_GNU_RELRO = 0x6474E552
    _PT_DYNAMIC = 2
    _DT_BIND_NOW = 24
    _DT_FLAGS = 30
    _DT_RPATH = 15
    _DT_RUNPATH = 29
    _DT_FLAGS_1 = 0x6FFFFFFB
    _DF_BIND_NOW = 0x8
    _DF_1_NOW = 0x1

    def elf_checksec(self, args: dict) -> dict:
        """[TOOL] checksec for an ELF: PIE, NX, RELRO, canary, fortify, rpath."""
        loaded = _load_so(args, "elf_checksec")
        if isinstance(loaded, dict):
            return loaded
        name, data = loaded[:2]
        try:
            output = checksec_data(name, data)
        except ValueError as exc:
            return {"status": "error", "tool": "elf_checksec", "error": str(exc)}
        return {"status": "ok", "tool": "elf_checksec", "output": output}

    def native_initializers(self, args: dict) -> dict:
        """[TOOL] DT_INIT/INIT_ARRAY/FINI entries resolved through relocations, plus JNI_OnLoad (GAP-6)."""
        from struct import error as struct_error

        from android_re_mcp.handlers.elfinit import ElfError, native_initializers_data

        loaded = _load_so(args, "native_initializers")
        if isinstance(loaded, dict):
            return loaded
        name, data = loaded[:2]
        try:
            output = native_initializers_data(name, data)
        except (ElfError, struct_error) as exc:
            return {"status": "error", "tool": "native_initializers", "error": f"not a readable ELF: {exc}"}
        return {"status": "ok", "tool": "native_initializers", "output": output}

    # ── native_crypto_constants ───────────────────────────────────────────

    _CONSTANTS = [
        ("AES s-box", bytes.fromhex("637C777BF26B6FC53001672BFED7AB76"), "AES encryption table"),
        ("AES inverse s-box", bytes.fromhex("52096AD53036A538BF40A39E81F3D7FB"), "AES decryption table"),
        # The SHA-2 IVs are the fractional bits of the square roots of the first primes
        # (the tests re-derive them); each is listed big-endian and as the little-endian
        # image that ARM and x86 builds keep in .rodata.
        ("SHA-256 IV (BE)", bytes.fromhex("6A09E667BB67AE853C6EF372A54FF53A"), "SHA-256 initial hash, first four 32-bit words"),
        ("SHA-256 IV (LE)", bytes.fromhex("67E6096A85AE67BB72F36E3C3AF54FA5"), "SHA-256 initial hash stored little-endian"),
        ("SHA-512 IV (BE)", bytes.fromhex("6A09E667F3BCC908BB67AE8584CAA73B"), "SHA-512 initial hash, first two 64-bit words"),
        ("SHA-512 IV (LE)", bytes.fromhex("08C9BCF367E6096A3BA7CA8485AE67BB"), "SHA-512 initial hash stored little-endian"),
        ("SHA-1/MD5 IV (BE)", bytes.fromhex("67452301EFCDAB8998BADCFE10325476"), "SHA-1, MD5 and RIPEMD-160 initial state, big-endian words"),
        ("SHA-1/MD5 IV (LE)", bytes.fromhex("0123456789ABCDEFFEDCBA9876543210"), "SHA-1, MD5 and RIPEMD-160 initial state stored little-endian"),
        ("MD5 T-table (LE)", bytes.fromhex("78A46AD7"), "MD5 sine table first word (0xd76aa478)"),
        ("CRC-32 table (LE)", bytes.fromhex("0000000096300777"), "reflected CRC-32 (IEEE 802.3) lookup table"),
        ("TEA/XTEA delta (BE)", bytes.fromhex("9E3779B9"), "golden-ratio delta used by TEA/XTEA/XXTEA"),
        ("TEA/XTEA delta (LE)", bytes.fromhex("B979379E"), "TEA delta stored little-endian"),
        ("Base64 (std)", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "standard Base64 alphabet"),
        ("Base64 (url)", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", "URL-safe Base64 alphabet"),
        ("Blowfish P-array (BE)", bytes.fromhex("243F6A8885A308D3"), "Blowfish key schedule constants"),
    ]

    def native_crypto_constants(self, args: dict) -> dict:
        """[TOOL] Locate known crypto constant tables inside a .so."""
        loaded = _load_so(args, "native_crypto_constants")
        if isinstance(loaded, dict):
            return loaded
        name, data = loaded[:2]

        hits: list[dict] = []
        for label, pattern, note in self._CONSTANTS:
            start = 0
            while True:
                off = data.find(pattern, start)
                if off == -1:
                    break
                entry: dict = {"name": label, "offset": off, "note": note}
                va = _va_of_offset(data, off)
                if va is not None:
                    entry["va"] = va
                hits.append(entry)
                start = off + 1
        hits.sort(key=lambda h: h["offset"])
        shown, info = cap_items(
            hits, "constant hits are capped — the full list is usually small; raise ANDROID_RE_MCP_MAX_OUTPUT_LINES if needed")
        out: dict = {"lib": name, "total": info["total"], "constants": shown}
        if info["truncated"]:
            out["shown"] = info["shown"]
            out["truncated"] = True
            out["hint"] = info["hint"]
        if args.get("variants"):
            out["variants"] = self._crypto_variants(data)
        return {"status": "ok", "tool": "native_crypto_constants", "output": out}

    @staticmethod
    def _crypto_variants(data: bytes) -> dict:
        """The structural scan of ``crypto_variants`` with a ``va`` beside each offset."""
        report = scan_crypto_variants(data)
        for finding in report["families"]:
            va = _va_of_offset(data, finding["anchor"]["offset"])
            if va is not None:
                finding["anchor"]["va"] = va
        for alphabet in report["alphabets"]:
            va = _va_of_offset(data, alphabet["offset"])
            if va is not None:
                alphabet["va"] = va
        return report

    # ── native_map_address ────────────────────────────────────────────────

    @staticmethod
    def _program_headers(data: bytes) -> list[dict] | None:
        """``[{type, flags, offset, vaddr, filesz, memsz}]`` for ELF32/64 LE.

        ``None`` when the program-header table is unreadable (packed blobs).
        """
        if len(data) < 0x34 or data[:4] != _ELF_MAGIC:
            return None
        is64 = data[4] == 2
        if data[5] != 1:
            return None
        try:
            if is64:
                phoff = int.from_bytes(data[0x20:0x28], "little")
                phentsize = int.from_bytes(data[0x36:0x38], "little")
                phnum = int.from_bytes(data[0x38:0x3A], "little")
            else:
                phoff = int.from_bytes(data[0x1C:0x20], "little")
                phentsize = int.from_bytes(data[0x2A:0x2C], "little")
                phnum = int.from_bytes(data[0x2C:0x2E], "little")
            if not phoff or not phnum or phoff + phnum * phentsize > len(data):
                return None
            out = []
            for i in range(phnum):
                base = phoff + i * phentsize
                p_type = int.from_bytes(data[base:base + 4], "little")
                if is64:
                    flags = int.from_bytes(data[base + 4:base + 8], "little")
                    offset = int.from_bytes(data[base + 8:base + 16], "little")
                    vaddr = int.from_bytes(data[base + 16:base + 24], "little")
                    filesz = int.from_bytes(data[base + 32:base + 40], "little")
                    memsz = int.from_bytes(data[base + 40:base + 48], "little")
                else:
                    offset = int.from_bytes(data[base + 4:base + 8], "little")
                    vaddr = int.from_bytes(data[base + 8:base + 12], "little")
                    filesz = int.from_bytes(data[base + 16:base + 20], "little")
                    memsz = int.from_bytes(data[base + 20:base + 24], "little")
                    flags = int.from_bytes(data[base + 24:base + 28], "little")
                out.append({"type": p_type, "flags": flags, "offset": offset,
                            "vaddr": vaddr, "filesz": filesz, "memsz": memsz})
            return out
        except (IndexError, ValueError):
            return None

    _PT_LOAD = 1
    _PT_TYPE_NAMES = {1: "LOAD", 2: "DYNAMIC", 4: "NOTE", 6: "PHDR",
                      0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK",
                      0x6474E552: "GNU_RELRO"}

    def native_map_address(self, args: dict) -> dict:
        """[TOOL] Map a virtual address to a file offset (and back) via PT_LOAD."""
        loaded = _load_so(args, "native_map_address")
        if isinstance(loaded, dict):
            return loaded
        name, data = loaded[:2]

        address = str(args.get("address", "")).strip()
        kind = args.get("address_kind", "va")
        if kind not in ("va", "file_offset"):
            return {"status": "error", "tool": "native_map_address",
                    "error": "address_kind must be 'va' or 'file_offset'"}
        try:
            addr = int(address, 0)
        except ValueError:
            return {"status": "error", "tool": "native_map_address",
                    "error": f"address '{address}' is not a number (hex like 0x12340 or decimal)"}

        segments = self._program_headers(data)
        if not segments:
            return {"status": "error", "tool": "native_map_address",
                    "error": f"no readable program-header table in '{name}' "
                             "(packed or stripped blobs cannot be mapped)"}
        for seg in segments:
            if seg["type"] != self._PT_LOAD:
                continue
            # A segment's file-backed extent ends at filesz AND at EOF (never map past EOF).
            backed_end_off = min(seg["offset"] + seg["filesz"], len(data))
            backed_end_va = seg["vaddr"] + max(0, backed_end_off - seg["offset"])
            if kind == "va" and seg["vaddr"] <= addr < seg["vaddr"] + seg["memsz"]:
                if addr >= backed_end_va:
                    return {"status": "error", "tool": "native_map_address",
                            "reason": "bss_zero_fill",
                            "error": (f"va 0x{addr:x} is in the zero-fill (BSS) region of a PT_LOAD segment "
                                      f"in '{name}' — it has no file-backed bytes to map")}
                file_offset = seg["offset"] + (addr - seg["vaddr"])
                if file_offset >= len(data):
                    continue
                return self._map_result(name, addr, kind, "file_offset",
                                        file_offset, seg, True)
            if kind == "file_offset" and seg["offset"] <= addr < seg["offset"] + seg["filesz"]:
                if addr >= len(data) or addr >= backed_end_off:
                    continue
                va = seg["vaddr"] + (addr - seg["offset"])
                return self._map_result(name, addr, kind, "va", va, seg, True)
        return {"status": "error", "tool": "native_map_address",
                "error": f"{kind} 0x{addr:x} is not mapped by any file-backed PT_LOAD range in '{name}'"}

    @staticmethod
    def _map_result(name: str, addr: int, in_kind: str, out_kind: str,
                    out_addr: int, seg: dict, file_backed: bool) -> dict:
        return {"status": "ok", "tool": "native_map_address", "output": {
            "lib": name,
            "input": f"0x{addr:x}", "kind": in_kind, out_kind: f"0x{out_addr:x}",
            "segment": {"type": SoSecHandler._PT_TYPE_NAMES.get(seg["type"], f"type{seg['type']}"),
                        "flags": seg["flags"], "vaddr": f"0x{seg['vaddr']:x}",
                        "filesz": seg["filesz"]},
            "inside_exec": bool(seg["flags"] & 0x1),
            # what the flag always meant: the mapped byte exists in the file
            # (within filesz), not in the segment's zero-filled tail
            "file_backed": file_backed,
        }}

    # ── native_patch_string ───────────────────────────────────────────────

    def native_patch_string(self, args: dict) -> dict:
        """[TOOL] Patch a UTF-8 string inside a .so (zero-padded, expected-text guarded)."""
        loaded = _load_so(args, "native_patch_string")
        if isinstance(loaded, dict):
            return loaded
        name, data, source, from_apk = loaded
        expected = args.get("expected_text", "")
        replacement = args.get("replacement_text", "")
        padding = args.get("padding_mode", "zero")
        if not expected:
            return {"status": "error", "tool": "native_patch_string",
                    "error": "expected_text is required (the exact current string)"}
        if padding not in ("zero",):
            return {"status": "error", "tool": "native_patch_string",
                    "error": "padding_mode must be 'zero' (the 'shift' mode is rejected — it moves offsets)"}
        expected_bytes = expected.encode("utf-8")
        replacement_bytes = replacement.encode("utf-8")
        if len(replacement_bytes) > len(expected_bytes):
            return {"status": "error", "tool": "native_patch_string",
                    "error": f"replacement is {len(replacement_bytes)} bytes but the expected string is "
                             f"{len(expected_bytes)} — shorter only (the binary cannot shift)"}
        occurrences = [m.start() for m in re.finditer(re.escape(expected_bytes), data)]
        if not occurrences:
            return {"status": "error", "tool": "native_patch_string",
                    "error": f"expected_text not found in '{name}' — copy it exactly from "
                             f"native_strings output"}
        sites = []
        patched = bytearray(data)
        padded = replacement_bytes + b"\x00" * (len(expected_bytes) - len(replacement_bytes))
        for off in occurrences:
            before = data[off:off + len(expected_bytes)]
            patched[off:off + len(expected_bytes)] = padded
            va = _va_of_offset(data, off)
            sites.append({"file_offset": off, "address": f"0x{va:x}" if va else None,
                          "before_hex": before.hex(), "after_hex": padded.hex(),
                          "bytes_written": len(expected_bytes)})
        out_path = args.get("output_path")
        written = _write_patched(source, bytes(patched), out_path, "native_patch_string", from_apk)
        if "ok" not in written:
            return written
        target = written["target"]
        occurrences = len(sites)
        shown_sites, info = cap_items(sites, "narrow expected_text to reduce matching sites")
        out = {
            "lib": name, "out": str(target), "occurrences": occurrences, "sites": shown_sites,
            **({"backup": str(written["bak"])} if written["bak"] else {}),
            "note": "every byte occurrence of expected_text is replaced (exact-byte match anywhere "
                    "in the file, which can also hit substrings, DT_NEEDED sonames or section names — "
                    "pick a distinctive string); the remainder is zero-padded; re-sign/repack afterwards "
                    "(zip_update swap back into the APK, then apk_sign)",
        }
        if info["truncated"]:
            out["shown"] = info["shown"]
            out["truncated"] = True
            out["hint"] = info["hint"]
        return {"status": "ok", "tool": "native_patch_string", "output": out}
    # ── native_patch_instructions ─────────────────────────────────────────

    def native_patch_instructions(self, args: dict) -> dict:
        """[TOOL] Assemble replacement instructions (keystone) into a .so at an address."""
        loaded = _load_so(args, "native_patch_instructions")
        if isinstance(loaded, dict):
            return loaded
        name, data, source, from_apk = loaded

        address = str(args.get("address", "")).strip()
        expected_hex = str(args.get("expected_hex", "")).replace(" ", "").lower()
        assembly = args.get("replacement_assembly", "")
        padding = args.get("padding_mode", "nop")
        if not address or not expected_hex or not assembly:
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": "address, expected_hex and replacement_assembly are all required"}
        if padding not in ("nop",):
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": "padding_mode must be 'nop'"}
        try:
            addr = int(address, 0)
        except ValueError:
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": f"address '{address}' is not a number"}
        try:
            expected = bytes.fromhex(expected_hex)
        except ValueError as exc:
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": f"bad expected_hex: {exc}"}

        segments = self._program_headers(data)
        machine = _elf_machine(data)
        thumb_arg = args.get("thumb")
        if thumb_arg is not None and not isinstance(thumb_arg, bool):
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": "thumb must be a boolean when given"}
        if machine != 40 and thumb_arg is not None:
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": "thumb is only meaningful for 32-bit ARM libraries"}
        thumb = machine == 40 and (thumb_arg if isinstance(thumb_arg, bool) else bool(addr & 1))
        # an odd code address is the ARM/Thumb interworking marker: the
        # executable bytes live at the EVEN file offset (addr & ~1); keystone
        # Thumb mode also wants the even instruction address for PC-relative ops
        effective = (addr & ~1) if thumb else addr

        # Alignment and whole-instruction block checks: _nop_fill pads with
        # multi-byte NOPs, so an odd/half-instruction block size would overwrite
        # part of the following instruction with half a NOP.
        if machine == 183 or (machine == 40 and not thumb):
            if effective % 4 != 0:
                return {"status": "error", "tool": "native_patch_instructions",
                        "error": f"address 0x{addr:x} is not 4-byte aligned for {'AArch64' if machine == 183 else 'ARM'} code"}
            if len(expected) % 4 != 0 or not expected:
                return {"status": "error", "tool": "native_patch_instructions",
                        "error": "expected_hex must be a non-empty multiple of 4 bytes for AArch64/ARM instructions"}
        elif machine == 40 and thumb:
            if effective % 2 != 0:
                return {"status": "error", "tool": "native_patch_instructions",
                        "error": f"address 0x{addr:x} is not 2-byte aligned for Thumb code"}
            if len(expected) % 2 != 0 or not expected:
                return {"status": "error", "tool": "native_patch_instructions",
                        "error": "expected_hex must be a non-empty multiple of 2 bytes for Thumb instructions"}

        file_offset = None
        in_zero_fill = False
        if segments:
            for seg in segments:
                if seg["type"] != self._PT_LOAD:
                    continue
                if seg["vaddr"] <= effective < seg["vaddr"] + seg["filesz"]:
                    file_offset = seg["offset"] + (effective - seg["vaddr"])
                    break
                if seg["vaddr"] + seg["filesz"] <= effective < seg["vaddr"] + seg["memsz"]:
                    # inside the segment's memory image but past the file
                    # body: BSS / zero-fill, nothing file-backed to patch
                    in_zero_fill = True
        if file_offset is None:
            detail = (f"address 0x{addr:x} is in the zero-fill (BSS) region of "
                      "a PT_LOAD segment — it has no file-backed bytes to patch"
                      if in_zero_fill else
                      f"address 0x{addr:x} is not mapped in '{name}' (no PT_LOAD covers it)")
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": detail}
        if file_offset + len(expected) > len(data):
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": "address extends past end of file"}

        try:
            assembled = self._assemble(machine, assembly, effective if thumb else addr, thumb)
        except ImportError:
            return {"status": "missing_tool", "tool": "native_patch_instructions",
                    "error": "keystone-engine is not installed in this Python environment.",
                    "hint": "pip install keystone-engine (the android-re-mcp[native] extra)."}
        except RuntimeError as exc:
            return {"status": "error", "tool": "native_patch_instructions", "error": str(exc)}
        if len(assembled) > len(expected):
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": f"assembled code is {len(assembled)} bytes but the expected block is "
                             f"{len(expected)} — shorter only (the binary cannot shift)"}
        actual = data[file_offset:file_offset + len(expected)]
        if actual != expected:
            return {"status": "error", "tool": "native_patch_instructions",
                    "error": f"expected_hex mismatch — bytes at 0x{addr:x} are "
                             f"{actual.hex()}, not {expected.hex()}"}
        padded = assembled + self._nop_fill(machine, len(expected) - len(assembled), thumb)
        patched = bytearray(data)
        patched[file_offset:file_offset + len(padded)] = padded

        out_path = args.get("output_path")
        written = _write_patched(source, bytes(patched), out_path, "native_patch_instructions", from_apk)
        if "ok" not in written:
            return written
        target = written["target"]
        return {"status": "ok", "tool": "native_patch_instructions", "output": {
            "lib": name, "out": str(target), "address": f"0x{addr:x}",
            "file_offset": file_offset, "before_hex": actual.hex(),
            "after_hex": padded.hex(), "bytes_written": len(padded),
            "assembled_bytes": len(assembled),
            **({"thumb": True} if thumb else {}),
            **({"backup": str(written["bak"])} if written["bak"] else {}),
            "note": "re-sign/repack afterwards (zip_update swap back, then apk_sign)"}}

    @staticmethod
    def _assemble(machine: int, assembly: str, address: int, thumb: bool = False) -> bytes:
        import keystone as ks_mod
        if machine == 40 and thumb:
            # an odd code address is the ARM/Thumb interworking marker; ARM
            # mode produced 4-byte encodings (and 4-byte NOP padding) that
            # would not even decode on the target
            arch, mode = ks_mod.KS_ARCH_ARM, ks_mod.KS_MODE_THUMB
        else:
            arch_map = {183: (ks_mod.KS_ARCH_ARM64, ks_mod.KS_MODE_LITTLE_ENDIAN),
                        40: (ks_mod.KS_ARCH_ARM, ks_mod.KS_MODE_ARM),
                        62: (ks_mod.KS_ARCH_X86, ks_mod.KS_MODE_64),
                        3: (ks_mod.KS_ARCH_X86, ks_mod.KS_MODE_32)}
            if machine not in arch_map:
                raise RuntimeError(f"machine {_MACHINE_NAMES.get(machine, machine)} is not supported "
                                   "(supported: AArch64, ARM, x86, x86_64)")
            arch, mode = arch_map[machine]
        ks = ks_mod.Ks(arch, mode)
        try:
            encoded, _count = ks.asm(assembly, addr=address)
        except ks_mod.KsError as exc:
            raise RuntimeError(f"keystone assembly failed: {exc}") from exc
        if not encoded:  # blank or comment-only text: padding alone would wipe the block with NOPs
            raise RuntimeError("replacement_assembly has no instructions (write `nop` to blank the block)")
        return bytes(bytearray(encoded))

    @staticmethod
    def _nop_fill(machine: int, size: int, thumb: bool = False) -> bytes:
        if machine == 183:  # arm64: 4-byte NOP
            return (b"\x1f\x20\x03\xd5" * ((size + 3) // 4))[:size]
        if machine == 40 and thumb:  # Thumb: 2-byte NOP (0xBF00)
            return (b"\x00\xbf" * ((size + 1) // 2))[:size]
        if machine == 40:  # arm: MOV R0,R0
            return (b"\x00\x00\xa0\xe1" * ((size + 3) // 4))[:size]
        return b"\x90" * size  # x86/x64: 1-byte NOP

    # ── syscall_lookup ────────────────────────────────────────────────────

    _ARM64_SYSCALL_NUMS = "0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 424 425 426 427 428 429 430 431 432 433 434 435 436 437 438 439 440 441 442 443 444 445 446 447 448 449 450 451 452 453 454 455 456 457 458 459 460 461 462 463 464 465 466 467 468 469 470 471"
    _ARM64_SYSCALL_NAMES = "io_setup io_destroy io_submit io_cancel io_getevents setxattr lsetxattr fsetxattr getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr removexattr lremovexattr fremovexattr getcwd lookup_dcookie eventfd2 epoll_create1 epoll_ctl epoll_pwait dup dup3 fcntl inotify_init1 inotify_add_watch inotify_rm_watch ioctl ioprio_set ioprio_get flock mknodat mkdirat unlinkat symlinkat linkat renameat umount2 mount pivot_root nfsservctl statfs fstatfs truncate ftruncate fallocate faccessat chdir fchdir chroot fchmod fchmodat fchownat fchown openat close vhangup pipe2 quotactl getdents64 lseek read write readv writev pread64 pwrite64 preadv pwritev sendfile pselect6 ppoll signalfd4 vmsplice splice tee readlinkat newfstatat fstat sync fsync fdatasync sync_file_range timerfd_create timerfd_settime timerfd_gettime utimensat acct capget capset personality exit exit_group waitid set_tid_address unshare futex set_robust_list get_robust_list nanosleep getitimer setitimer kexec_load init_module delete_module timer_create timer_gettime timer_getoverrun timer_settime timer_delete clock_settime clock_gettime clock_getres clock_nanosleep syslog ptrace sched_setparam sched_setscheduler sched_getscheduler sched_getparam sched_setaffinity sched_getaffinity sched_yield sched_get_priority_max sched_get_priority_min sched_rr_get_interval restart_syscall kill tkill tgkill sigaltstack rt_sigsuspend rt_sigaction rt_sigprocmask rt_sigpending rt_sigtimedwait rt_sigqueueinfo rt_sigreturn setpriority getpriority reboot setregid setgid setreuid setuid setresuid getresuid setresgid getresgid setfsuid setfsgid times setpgid getpgid getsid setsid getgroups setgroups uname sethostname setdomainname getrlimit setrlimit getrusage umask prctl getcpu gettimeofday settimeofday adjtimex getpid getppid getuid geteuid getgid getegid gettid sysinfo mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr msgget msgctl msgrcv msgsnd semget semctl semtimedop semop shmget shmctl shmat shmdt socket socketpair bind listen accept connect getsockname getpeername sendto recvfrom setsockopt getsockopt shutdown sendmsg recvmsg readahead brk munmap mremap add_key request_key keyctl clone execve mmap fadvise64 swapon swapoff mprotect msync mlock munlock mlockall munlockall mincore madvise remap_file_pages mbind get_mempolicy set_mempolicy migrate_pages move_pages rt_tgsigqueueinfo perf_event_open accept4 recvmmsg arch_specific_syscall wait4 prlimit64 fanotify_init fanotify_mark name_to_handle_at open_by_handle_at clock_adjtime syncfs setns sendmmsg process_vm_readv process_vm_writev kcmp finit_module sched_setattr sched_getattr renameat2 seccomp getrandom memfd_create bpf execveat userfaultfd membarrier mlock2 copy_file_range preadv2 pwritev2 pkey_mprotect pkey_alloc pkey_free statx io_pgetevents rseq kexec_file_load pidfd_send_signal io_uring_setup io_uring_enter io_uring_register open_tree move_mount fsopen fsconfig fsmount fspick pidfd_open clone3 close_range openat2 pidfd_getfd faccessat2 process_madvise epoll_pwait2 mount_setattr quotactl_fd landlock_create_ruleset landlock_add_rule landlock_restrict_self memfd_secret process_mrelease futex_waitv set_mempolicy_home_node cachestat fchmodat2 map_shadow_stack futex_wake futex_wait futex_requeue statmount listmount lsm_get_self_attr lsm_set_self_attr lsm_list_modules mseal setxattrat getxattrat listxattrat removexattrat open_tree_attr file_getattr file_setattr listns rseq_slice_yield"
    _X86_64_SYSCALL_NUMS = "0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89 90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119 120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149 150 151 152 153 154 155 156 157 158 159 160 161 162 163 164 165 166 167 168 169 170 171 172 173 174 175 176 177 178 179 180 181 182 183 184 185 186 187 188 189 190 191 192 193 194 195 196 197 198 199 200 201 202 203 204 205 206 207 208 209 210 211 212 213 214 215 216 217 218 219 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 259 260 261 262 263 264 265 266 267 268 269 270 271 272 273 274 275 276 277 278 279 280 281 282 283 284 285 286 287 288 289 290 291 292 293 294 295 296 297 298 299 300 301 302 303 304 305 306 307 308 309 310 311 312 313 314 315 316 317 318 319 320 321 322 323 324 325 326 327 328 329 330 331 332 333 334 335 336 424 425 426 427 428 429 430 431 432 433 434 435 436 437 438 439 440 441 442 443 444 445 446 447 448 449 450 451 452 453 454 455 456 457 458 459 460 461 462 463 464 465 466 467 468 469 470 471"
    _X86_64_SYSCALL_NAMES = "read write open close stat fstat lstat poll lseek mmap mprotect munmap brk rt_sigaction rt_sigprocmask rt_sigreturn ioctl pread64 pwrite64 readv writev access pipe select sched_yield mremap msync mincore madvise shmget shmat shmctl dup dup2 pause nanosleep getitimer alarm setitimer getpid sendfile socket connect accept sendto recvfrom sendmsg recvmsg shutdown bind listen getsockname getpeername socketpair setsockopt getsockopt clone fork vfork execve exit wait4 kill uname semget semop semctl shmdt msgget msgsnd msgrcv msgctl fcntl flock fsync fdatasync truncate ftruncate getdents getcwd chdir fchdir rename mkdir rmdir creat link unlink symlink readlink chmod fchmod chown fchown lchown umask gettimeofday getrlimit getrusage sysinfo times ptrace getuid syslog getgid setuid setgid geteuid getegid setpgid getppid getpgrp setsid setreuid setregid getgroups setgroups setresuid getresuid setresgid getresgid getpgid setfsuid setfsgid getsid capget capset rt_sigpending rt_sigtimedwait rt_sigqueueinfo rt_sigsuspend sigaltstack utime mknod uselib personality ustat statfs fstatfs sysfs getpriority setpriority sched_setparam sched_getparam sched_setscheduler sched_getscheduler sched_get_priority_max sched_get_priority_min sched_rr_get_interval mlock munlock mlockall munlockall vhangup modify_ldt pivot_root _sysctl prctl arch_prctl adjtimex setrlimit chroot sync acct settimeofday mount umount2 swapon swapoff reboot sethostname setdomainname iopl ioperm create_module init_module delete_module get_kernel_syms query_module quotactl nfsservctl getpmsg putpmsg afs_syscall tuxcall security gettid readahead setxattr lsetxattr fsetxattr getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr removexattr lremovexattr fremovexattr tkill time futex sched_setaffinity sched_getaffinity set_thread_area io_setup io_destroy io_getevents io_submit io_cancel get_thread_area lookup_dcookie epoll_create epoll_ctl_old epoll_wait_old remap_file_pages getdents64 set_tid_address restart_syscall semtimedop fadvise64 timer_create timer_settime timer_gettime timer_getoverrun timer_delete clock_settime clock_gettime clock_getres clock_nanosleep exit_group epoll_wait epoll_ctl tgkill utimes vserver mbind set_mempolicy get_mempolicy mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr kexec_load waitid add_key request_key keyctl ioprio_set ioprio_get inotify_init inotify_add_watch inotify_rm_watch migrate_pages openat mkdirat mknodat fchownat futimesat newfstatat unlinkat renameat linkat symlinkat readlinkat fchmodat faccessat pselect6 ppoll unshare set_robust_list get_robust_list splice tee sync_file_range vmsplice move_pages utimensat epoll_pwait signalfd timerfd_create eventfd fallocate timerfd_settime timerfd_gettime accept4 signalfd4 eventfd2 epoll_create1 dup3 pipe2 inotify_init1 preadv pwritev rt_tgsigqueueinfo perf_event_open recvmmsg fanotify_init fanotify_mark prlimit64 name_to_handle_at open_by_handle_at clock_adjtime syncfs sendmmsg setns getcpu process_vm_readv process_vm_writev kcmp finit_module sched_setattr sched_getattr renameat2 seccomp getrandom memfd_create kexec_file_load bpf execveat userfaultfd membarrier mlock2 copy_file_range preadv2 pwritev2 pkey_mprotect pkey_alloc pkey_free statx io_pgetevents rseq uretprobe uprobe pidfd_send_signal io_uring_setup io_uring_enter io_uring_register open_tree move_mount fsopen fsconfig fsmount fspick pidfd_open clone3 close_range openat2 pidfd_getfd faccessat2 process_madvise epoll_pwait2 mount_setattr quotactl_fd landlock_create_ruleset landlock_add_rule landlock_restrict_self memfd_secret process_mrelease futex_waitv set_mempolicy_home_node cachestat fchmodat2 map_shadow_stack futex_wake futex_wait futex_requeue statmount listmount lsm_get_self_attr lsm_set_self_attr lsm_list_modules mseal setxattrat getxattrat listxattrat removexattrat open_tree_attr file_getattr file_setattr listns rseq_slice_yield"

    def syscall_lookup(self, args: dict) -> dict:
        """[TOOL] arm64/x86_64 syscall numbers ↔ names (kernel-header table)."""
        arch = args.get("arch", "arm64")
        if arch not in ("arm64", "x86_64"):
            return {"status": "error", "tool": "syscall_lookup",
                    "error": f"arch '{arch}' is not supported (supported: arm64, x86_64).",
                    "hint": "arm32 tables are not bundled; most Android targets are arm64."}
        nums, names = (
            (self._ARM64_SYSCALL_NUMS, self._ARM64_SYSCALL_NAMES) if arch == "arm64"
            else (self._X86_64_SYSCALL_NUMS, self._X86_64_SYSCALL_NAMES)
        )
        table = dict(zip(map(int, nums.split()), names.split(), strict=True))

        number = args.get("number")
        name = args.get("name", "")
        if number is None and not name:
            return {"status": "error", "tool": "syscall_lookup", "error": "pass number or name."}

        matches: list[dict] = []
        if number is not None:
            hit = table.get(int(number))
            entry = {"number": int(number), "name": hit} if hit else None
            if entry:
                matches.append(entry)
            if not entry:
                matches.append({"number": int(number), "name": None,
                                "note": "not in the table (private or newer than the bundled kernel headers)"})
        else:
            needle = str(name).lower()
            for num in sorted(table):
                if needle in table[num].lower():
                    matches.append({"number": num, "name": table[num]})
        shown, info = cap_items(
            matches, "narrow the name substring (e.g. name='openat')")
        out: dict = {"arch": arch, "total": info["total"], "matches": shown}
        if info["truncated"]:
            out["shown"] = info["shown"]
            out["truncated"] = True
            out["hint"] = info["hint"]
        return {"status": "ok", "tool": "syscall_lookup",
                "output": {**out, "source": "bundled from Linux kernel headers (asm-generic + x86_64)"}}

    # ── native_detect_imports ─────────────────────────────────────────────

    # The imports a detection routine leans on; after AndroidDecryptHub's detect_modules
    # (MIT, Copyright (c) 2026 taisuii) plus the two loaders its footprint counters watch.
    _DETECT_IMPORTS = {
        "ptrace": "debugger",
        "access": "file probe",
        "faccessat": "file probe",
        "__system_property_get": "system property",
        "__system_property_read_callback": "system property",
        "dlopen": "dynamic loading",
        "android_dlopen_ext": "dynamic loading",
    }

    @staticmethod
    def _dynamic_imports(path: Path) -> tuple[list[str], list[str]] | str:
        """``(undefined dynamic symbol names, DT_NEEDED)`` via pyelftools, or why they cannot be read.

        Section headers are tried first; a sectionless (stripped or packed) library falls back to
        PT_DYNAMIC. An empty, unreadable or missing dynamic symbol table is a reason, never ``[]``.
        """
        from elftools.common.exceptions import ELFError  # noqa: PLC0415
        from elftools.elf.dynamic import DynamicSection, DynamicSegment  # noqa: PLC0415
        from elftools.elf.elffile import ELFFile  # noqa: PLC0415
        from elftools.elf.sections import SymbolTableSection  # noqa: PLC0415

        errors = (ELFError, OSError, ValueError, KeyError, IndexError, AttributeError, TypeError, AssertionError)
        symbols = None
        needed: list[str] = []
        problems: list[str] = []
        try:
            with open(path, "rb") as fh:
                elf = ELFFile(fh)
                # section headers first; packers corrupt them (a SHT_DYNSYM linked to SHT_DYNAMIC was
                # met in the wild), so a failure there falls through to the PT_DYNAMIC segment
                try:
                    for section in elf.iter_sections():
                        if isinstance(section, SymbolTableSection) and section["sh_type"] == "SHT_DYNSYM":
                            symbols = list(section.iter_symbols())
                        elif isinstance(section, DynamicSection):
                            needed = [t.needed for t in section.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
                except errors as exc:
                    problems.append(f"section headers: {type(exc).__name__}: {exc}")
                    symbols, needed = None, []
        except errors as exc:
            return f"not a readable ELF ({type(exc).__name__}: {exc})"
        if not symbols:
            # pyelftools' segment reader still consults section headers when they exist, so read a
            # copy whose e_shoff/e_shnum say there are none: that leaves PT_DYNAMIC alone
            try:
                image = bytearray(path.read_bytes())
                if image[4] == 2:
                    image[0x28:0x30] = bytes(8)
                    image[0x3C:0x40] = bytes(4)
                else:
                    image[0x20:0x24] = bytes(4)
                    image[0x30:0x34] = bytes(4)
                for segment in ELFFile(io.BytesIO(bytes(image))).iter_segments():
                    if isinstance(segment, DynamicSegment):
                        needed = [t.needed for t in segment.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
                        symbols = list(segment.iter_symbols())
                        break
            except errors as exc:
                problems.append(f"PT_DYNAMIC: {type(exc).__name__}: {exc}")
                symbols = None
        if not symbols and problems:
            return "dynamic symbol table unreadable (" + "; ".join(problems) + ")"
        if not symbols:
            return "no dynamic symbol table (packed, stripped of its dynamic section, or static)"
        imports = sorted({sym.name for sym in symbols
                          if sym.name and sym["st_shndx"] == "SHN_UNDEF"})
        return imports, needed

    def native_detect_imports(self, args: dict) -> dict:
        """[TOOL] Which libraries import ptrace, access/faccessat, property readers or dlopen."""
        tool = "native_detect_imports"
        so_path = args.get("so_path", "")
        apk_path = args.get("apk_path", "")
        abi = args.get("abi", "arm64-v8a")
        skipped: list[dict] = []
        if so_path:
            path = Path(so_path)
            if not path.is_file():
                return {"status": "error", "tool": tool, "error": f"so_path '{so_path}' not found or not a file"}
            with open(path, "rb") as fh:
                if fh.read(4) != _ELF_MAGIC:
                    return {"status": "error", "tool": tool, "error": f"so_path '{so_path}' is not an ELF file"}
            libs = [path]
        elif apk_path:
            from android_re_mcp.handlers.native import ApkExtractionError, _extract_native_libs  # noqa: PLC0415
            try:
                libs = _extract_native_libs(apk_path, abi, skipped=skipped)
            except ApkExtractionError as exc:
                return {"status": "error", "tool": tool, "error": f"APK extraction failed: {exc}"}
        else:
            return {"status": "error", "tool": tool, "error": "Provide so_path or apk_path"}
        names = [lib.name for lib in libs]
        dups = sorted({n for n in names if names.count(n) > 1})
        if dups:
            return {"status": "error", "tool": tool,
                    "error": "duplicate library entry names: " + ", ".join(dups[:10]),
                    "hint": "duplicate zip entries detected — run zip_test or zip_extract the entries explicitly"}

        results: list[dict] = []
        packed: list[dict] = []
        not_elf: list[str] = []
        by_import: dict[str, list[str]] = {}
        for lib in sorted(libs, key=lambda p: p.name):
            with open(lib, "rb") as fh:
                if fh.read(4) != _ELF_MAGIC:
                    not_elf.append(lib.name)
                    continue
            read = self._dynamic_imports(lib)
            if isinstance(read, str):
                packed.append({"lib": lib.name, "reason": read})
                continue
            imports, needed = read
            hits = [name for name in imports if name in self._DETECT_IMPORTS]
            for name in hits:
                by_import.setdefault(name, []).append(lib.name)
            results.append({"lib": lib.name, "imports_of_interest": hits,
                            "categories": sorted({self._DETECT_IMPORTS[n] for n in hits}),
                            "imports_total": len(imports), "needed": needed})
        out: dict = {
            "libs_analyzed": len(results),
            "with_imports_of_interest": sum(1 for r in results if r["imports_of_interest"]),
            "by_import": {name: by_import[name] for name in self._DETECT_IMPORTS if name in by_import},
            "libs": results,
        }
        if apk_path and not so_path:
            out["abi"] = abi
        if packed:
            out["skipped_packed"] = packed
        if not_elf:
            out["not_elf"] = not_elf
        if skipped:
            out["skipped"] = skipped
        out["note"] = ("Imports are undefined symbols of the dynamic symbol table: a library that resolves these "
                       "functions with dlsym, or calls the kernel directly (see native_svc_scan), does not show "
                       "here, and an import is code that can run, not code that did. Libraries whose dynamic "
                       "symbols cannot be read are in skipped_packed, never reported as importing nothing.")
        return {"status": "ok", "tool": tool, "output": out}

    # ── native_svc_scan ───────────────────────────────────────────────────

    def native_svc_scan(self, args: dict) -> dict:
        """[TOOL] arm64 direct ``svc #0`` sites in a .so, with the syscall each one makes."""
        tool = "native_svc_scan"
        loaded = _load_so(args, tool)
        if isinstance(loaded, dict):
            return loaded
        name, data = loaded[:2]
        if data[:4] != _ELF_MAGIC:
            return {"status": "error", "tool": tool, "error": f"{name} is not an ELF file."}
        machine = _elf_machine(data)
        if machine != _EM_AARCH64 or data[4] != 2:
            return {"status": "error", "tool": tool, "reason": "unsupported_arch",
                    "error": f"{name} is not an arm64 ELF (e_machine {machine}); only arm64 svc sites are scanned.",
                    "hint": "pass abi='arm64-v8a' for an APK, or the arm64 copy of the library."}
        segments = self._program_headers(data)
        if segments is None:
            return {"status": "error", "tool": tool, "reason": "no_program_headers",
                    "error": f"{name} has no readable program headers (packed or truncated), so no executable segment is known."}
        table = dict(zip(map(int, self._ARM64_SYSCALL_NUMS.split()),
                         self._ARM64_SYSCALL_NAMES.split(), strict=True))
        found, exec_segments, scanned = scan_svc_sites(data, segments)
        sites: list[dict] = []
        counts = {"movz-imm": 0, "movz-imm-lsl16": 0, "ambiguous-write": 0, "unknown": 0}
        by_syscall: dict[str, int] = {}
        for offset, va in found:
            attribution = attribute_svc_site(data, offset)
            counts[attribution["how"]] += 1
            nr = attribution["nr"]
            syscall = None if nr is None else {"nr": nr, "name": table.get(nr)}
            if syscall is not None:
                key = syscall["name"] or f"#{nr}"
                by_syscall[key] = by_syscall.get(key, 0) + 1
            sites.append({"offset": offset, "va": va, "syscall": syscall,
                          "how": attribution["how"], "evidence": attribution["evidence"]})
        shown, info = cap_items(sites, "the site list is capped; syscalls and the counts cover every site")
        out: dict = {
            "lib": name, "arch": "arm64",
            "exec_segments": exec_segments, "scanned_bytes": scanned,
            "total": info["total"],
            "attributed": counts["movz-imm"] + counts["movz-imm-lsl16"],
            "ambiguous": counts["ambiguous-write"], "unknown": counts["unknown"],
            "syscalls": dict(sorted(by_syscall.items(), key=lambda kv: (-kv[1], kv[0]))),
            "sites": shown,
        }
        if info["truncated"]:
            out["shown"] = info["shown"]
            out["truncated"] = True
            out["hint"] = info["hint"]
        out["note"] = ("svc #0 in executable PT_LOAD segments, 4-byte aligned. The number comes from the closest "
                       "movz x8/w8 within 10 instructions with no other x8 write or control flow in between; "
                       "a movk-built or register-loaded number stays null (ambiguous or unknown), never guessed. "
                       "Code decrypted or generated at runtime is not in the file.")
        return {"status": "ok", "tool": tool, "output": out}
