"""What a shared library runs when it is loaded and unloaded (GAP-6), read the way the dynamic loader reads it.

Everything comes from the program headers and the dynamic segment: DT_INIT, DT_PREINIT_ARRAY, DT_INIT_ARRAY,
DT_FINI and DT_FINI_ARRAY with their sizes. Packed libraries often zero the arrays on disk and let relocations
fill them, so each slot is resolved through the relocation that writes it: REL, RELA, the PLT table, RELR (DT_RELR
or the pre-API-30 DT_ANDROID_RELR tags) and Android's APS2 packed format (DT_ANDROID_REL/RELA). Section headers are
used only for nearest-symbol names (.symtab), since packers damage or drop them.
"""
from __future__ import annotations

import bisect
import struct

_ELF_MAGIC = b"\x7fELF"

_PT_LOAD, _PT_DYNAMIC = 1, 2
_PF_X = 1

_DT_NULL, _DT_PLTRELSZ, _DT_HASH, _DT_STRTAB, _DT_SYMTAB = 0, 2, 4, 5, 6
_DT_RELA, _DT_RELASZ, _DT_RELAENT, _DT_STRSZ, _DT_SYMENT = 7, 8, 9, 10, 11
_DT_INIT, _DT_FINI = 12, 13
_DT_REL, _DT_RELSZ, _DT_RELENT, _DT_PLTREL, _DT_JMPREL = 17, 18, 19, 20, 23
_DT_INIT_ARRAY, _DT_FINI_ARRAY, _DT_INIT_ARRAYSZ, _DT_FINI_ARRAYSZ = 25, 26, 27, 28
_DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ = 32, 33
_DT_RELRSZ, _DT_RELR, _DT_RELRENT = 35, 36, 37
_DT_GNU_HASH = 0x6FFFFEF5
_DT_ANDROID_REL, _DT_ANDROID_RELSZ = 0x6000000F, 0x60000010
_DT_ANDROID_RELA, _DT_ANDROID_RELASZ = 0x60000011, 0x60000012
_DT_ANDROID_RELR, _DT_ANDROID_RELRSZ = 0x6FFFE000, 0x6FFFE001

_MACHINES = {183: "aarch64", 40: "arm", 62: "x86_64", 3: "x86"}
# relocation type numbers per machine: RELATIVE, and the ones that store a symbol's address (S + A)
_RELATIVE = {183: {1027}, 40: {23}, 62: {8}, 3: {8}}
_ABSOLUTE = {183: {257, 1025}, 40: {2, 21}, 62: {1, 6}, 3: {1, 6}}

_MAX_RELOCS = 2_000_000
_CODE_SYMBOL_TYPES = {0, 2, 10}  # STT_NOTYPE, STT_FUNC, STT_GNU_IFUNC: names for code addresses  # a hostile count must not spin forever


class ElfError(ValueError):
    pass


def _sleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        if pos >= len(data):
            raise ElfError("APS2 stream ends inside a number")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, pos
        if shift > 70:
            raise ElfError("APS2 number too long")


class _Elf:
    def __init__(self, data: bytes):
        if len(data) < 0x34 or data[:4] != _ELF_MAGIC:
            raise ElfError("not an ELF file")
        if data[5] != 1:
            raise ElfError("big-endian ELF is not an Android ABI")
        self.data = data
        self.is64 = data[4] == 2
        self.word = 8 if self.is64 else 4
        self.wfmt = "<Q" if self.is64 else "<I"
        self.machine = struct.unpack_from("<H", data, 0x12)[0]
        if self.is64:
            phoff, = struct.unpack_from("<Q", data, 0x20)
            self.shoff, = struct.unpack_from("<Q", data, 0x28)
            phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", data, 0x36)
        else:
            phoff, = struct.unpack_from("<I", data, 0x1C)
            self.shoff, = struct.unpack_from("<I", data, 0x20)
            phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", data, 0x2A)
        self.shentsize, self.shnum = shentsize, shnum
        self.loads: list[tuple[int, int, int, int, int]] = []  # vaddr, offset, filesz, memsz, flags
        self.dynamic: tuple[int, int] | None = None
        for i in range(phnum):
            base = phoff + i * phentsize
            if base + phentsize > len(data) or phentsize < (56 if self.is64 else 32):
                break
            if self.is64:
                p_type, p_flags, p_offset, p_vaddr, _p, p_filesz, p_memsz = struct.unpack_from("<IIQQQQQ", data, base)
            else:
                p_type, p_offset, p_vaddr, _p, p_filesz, p_memsz, p_flags = struct.unpack_from("<IIIIIII", data, base)
            if p_type == _PT_LOAD:
                self.loads.append((p_vaddr, p_offset, p_filesz, p_memsz, p_flags))
            elif p_type == _PT_DYNAMIC:
                self.dynamic = (p_offset, p_filesz)

    def offset_of(self, va: int) -> int | None:
        for vaddr, offset, filesz, _m, _f in self.loads:
            if vaddr <= va < vaddr + filesz:
                return offset + va - vaddr
        return None

    def executable(self, va: int) -> bool:
        return any(vaddr <= va < vaddr + memsz and flags & _PF_X for vaddr, _o, _fs, memsz, flags in self.loads)

    def read(self, va: int, size: int) -> bytes | None:
        off = self.offset_of(va)
        if off is None or off + size > len(self.data):
            return None
        return self.data[off:off + size]

    def word_at(self, va: int) -> int | None:
        blob = self.read(va, self.word)
        return struct.unpack(self.wfmt, blob)[0] if blob else None

    def dyn_tags(self) -> list[tuple[int, int]]:
        if not self.dynamic:
            return []
        off, size = self.dynamic
        ent = 16 if self.is64 else 8
        fmt = "<qQ" if self.is64 else "<iI"
        tags = []
        for pos in range(off, min(off + size, len(self.data) - ent + 1), ent):
            tag, val = struct.unpack_from(fmt, self.data, pos)
            if tag == _DT_NULL:
                break
            tags.append((tag & 0xFFFFFFFFFFFFFFFF, val))
        return tags


def _reloc_info(elf: _Elf, info: int) -> tuple[int, int]:
    return (info & 0xFFFFFFFF, info >> 32) if elf.is64 else (info & 0xFF, info >> 8)


def _read_table(elf: _Elf, va: int, size: int, rela: bool, notes: list[str], label: str):
    """(r_offset, type, sym, addend | None) rows of a REL/RELA table; addend None means "in the word"."""
    ent = (24 if rela else 16) if elf.is64 else (12 if rela else 8)
    start = elf.offset_of(va)
    if start is None:
        notes.append(f"{label} at {va:#x} is outside every loaded segment")
        return
    fmt = ("<QQq" if rela else "<QQ") if elf.is64 else ("<IIi" if rela else "<II")
    for pos in range(start, min(start + size, len(elf.data) - ent + 1), ent):
        row = struct.unpack_from(fmt, elf.data, pos)
        rtype, sym = _reloc_info(elf, row[1])
        yield row[0], rtype, sym, (row[2] if rela else None)


def _read_relr(elf: _Elf, va: int, size: int, notes: list[str]):
    start = elf.offset_of(va)
    if start is None:
        notes.append(f"RELR table at {va:#x} is outside every loaded segment")
        return
    word, bits = elf.word, elf.word * 8 - 1
    where = 0
    for pos in range(start, min(start + size, len(elf.data) - word + 1), word):
        entry, = struct.unpack_from(elf.wfmt, elf.data, pos)
        if entry & 1 == 0:
            yield entry
            where = entry + word
        else:
            mask = entry >> 1
            for i in range(bits):
                if mask & (1 << i):
                    yield where + i * word
            where += bits * word


def _read_aps2(elf: _Elf, va: int, size: int, rela: bool, notes: list[str]):
    """Android's packed relocations (bionic's packed_reloc_iterator): "APS2", then SLEB128 count and offset,
    then groups of (size, flags[, offset delta][, info][, addend]) followed by each relocation's own fields."""
    start = elf.offset_of(va)
    if start is None or start + size > len(elf.data):
        notes.append(f"APS2 table at {va:#x} is outside the file")
        return
    blob = elf.data[start:start + size]
    if blob[:4] != b"APS2":
        notes.append(f"packed relocations at {va:#x} do not start with APS2 ({blob[:4]!r}); not decoded")
        return
    pos = 4
    count, pos = _sleb128(blob, pos)
    offset, pos = _sleb128(blob, pos)
    if count > _MAX_RELOCS:
        notes.append(f"APS2 claims {count} relocations; stopped")
        return
    info = addend = 0
    done = 0
    while done < count:
        group_size, pos = _sleb128(blob, pos)
        flags, pos = _sleb128(blob, pos)
        by_info, by_delta, by_addend, has_addend = flags & 1, flags & 2, flags & 4, flags & 8
        delta = 0
        if by_delta:
            delta, pos = _sleb128(blob, pos)
        if by_info:
            info, pos = _sleb128(blob, pos)
        if has_addend and by_addend:
            a, pos = _sleb128(blob, pos)
            addend += a
        elif not has_addend:
            addend = 0
        if group_size <= 0 or done + group_size > count:
            notes.append("APS2 group size does not fit the count; stopped")
            return
        for _ in range(group_size):
            if by_delta:
                offset += delta
            else:
                d, pos = _sleb128(blob, pos)
                offset += d
            if not by_info:
                info, pos = _sleb128(blob, pos)
            if has_addend and not by_addend:
                a, pos = _sleb128(blob, pos)
                addend += a
            rtype, sym = _reloc_info(elf, info & (0xFFFFFFFFFFFFFFFF if elf.is64 else 0xFFFFFFFF))
            yield offset & (0xFFFFFFFFFFFFFFFF if elf.is64 else 0xFFFFFFFF), rtype, sym, (addend if rela else None)
        done += group_size


def _dynsym(elf: _Elf, tags: dict[int, int], code_only: bool = False) -> list[tuple[str, int, int, int]]:
    """(name, value, size, shndx) for the dynamic symbols; the count comes from DT_HASH or DT_GNU_HASH."""
    symtab, strtab = tags.get(_DT_SYMTAB), tags.get(_DT_STRTAB)
    if symtab is None or strtab is None:
        return []
    syment = tags.get(_DT_SYMENT) or (24 if elf.is64 else 16)
    count = None
    if _DT_HASH in tags and (blob := elf.read(tags[_DT_HASH], 8)):
        count = struct.unpack("<II", blob)[1]
    elif _DT_GNU_HASH in tags:
        count = _gnu_hash_count(elf, tags[_DT_GNU_HASH])
    if count is None:
        # the string table follows the symbol table in every lld and bfd layout
        count = max(0, (strtab - symtab) // syment) if strtab > symtab else 0
    strsz = tags.get(_DT_STRSZ, 1 << 20)
    return _symbols_at(elf, elf.offset_of(symtab), count, syment, elf.offset_of(strtab), strsz, code_only)


def _gnu_hash_count(elf: _Elf, va: int) -> int | None:
    head = elf.read(va, 16)
    if not head:
        return None
    nbuckets, symoffset, bloom_size, _shift = struct.unpack("<IIII", head)
    buckets_va = va + 16 + bloom_size * elf.word
    buckets = elf.read(buckets_va, nbuckets * 4)
    if buckets is None:
        return None
    last = max(struct.unpack(f"<{nbuckets}I", buckets), default=0)
    if last < symoffset:
        return symoffset
    chain_va = buckets_va + nbuckets * 4
    while True:
        value = elf.read(chain_va + (last - symoffset) * 4, 4)
        if value is None:
            return None
        if struct.unpack("<I", value)[0] & 1:
            return last + 1
        last += 1
        if last > 10_000_000:
            return None


def _symbols_at(elf: _Elf, sym_off: int | None, count: int, syment: int, str_off: int | None,
                strsz: int, code_only: bool = False) -> list[tuple[str, int, int, int]]:
    if sym_off is None or str_off is None:
        return []
    out = []
    data = elf.data
    for i in range(min(count, 5_000_000)):
        pos = sym_off + i * syment
        if pos + syment > len(data):
            break
        if elf.is64:
            name, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", data, pos)
        else:
            name, value, size, info, _other, shndx = struct.unpack_from("<IIIBBH", data, pos)
        if not name or name >= strsz:
            continue
        if code_only and info & 0xF not in _CODE_SYMBOL_TYPES:
            continue
        end = data.find(b"\0", str_off + name)
        if end < 0:
            continue
        out.append((data[str_off + name:end].decode("utf-8", "replace"), value, size, shndx))
    return out


def _static_symbols(elf: _Elf) -> list[tuple[str, int, int, int]]:
    """.symtab (SHT_SYMTAB) through the section headers, when they are present and sane."""
    if not elf.shoff or not elf.shnum or elf.shentsize < (64 if elf.is64 else 40):
        return []
    data = elf.data
    sections = []
    for i in range(elf.shnum):
        base = elf.shoff + i * elf.shentsize
        if base + elf.shentsize > len(data):
            return []
        if elf.is64:
            _n, sh_type, _f, _a, sh_offset, sh_size, sh_link, _i, _al, sh_entsize = struct.unpack_from(
                "<IIQQQQIIQQ", data, base)
        else:
            _n, sh_type, _f, _a, sh_offset, sh_size, sh_link, _i, _al, sh_entsize = struct.unpack_from(
                "<IIIIIIIIII", data, base)
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
    out = []
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type != 2 or not sh_entsize or sh_link >= len(sections):
            continue
        str_type, str_off, str_size, _l, _e = sections[sh_link]
        if str_type != 3 or sh_offset + sh_size > len(data):
            continue
        out += _symbols_at(elf, sh_offset, sh_size // sh_entsize, sh_entsize, str_off, str_size, code_only=True)
    return out


def native_initializers_data(name: str, data: bytes) -> dict:
    """DT_INIT/DT_*_ARRAY/DT_FINI* entries resolved to code addresses, with the nearest symbol, plus
    JNI_OnLoad/JNI_OnUnload. Raises ElfError for input that is not a little-endian ELF."""
    elf = _Elf(data)
    notes: list[str] = []
    if elf.machine not in _MACHINES:
        notes.append(f"machine {elf.machine} is not an Android ABI; relocations are not interpreted")
    if not elf.dynamic:
        notes.append("no PT_DYNAMIC segment: the loader runs nothing from this file")
    tag_list = elf.dyn_tags()
    tags: dict[int, int] = {}
    for tag, val in tag_list:
        tags.setdefault(tag, val)

    # relocation map: slot va -> (kind, value, symbol index)
    writes: dict[int, tuple[str, int | None, int]] = {}
    formats: list[str] = []
    relative = _RELATIVE.get(elf.machine, set())
    absolute = _ABSOLUTE.get(elf.machine, set())

    def take(rows, fmt: str) -> None:
        n = 0
        for r_offset, rtype, sym, addend in rows:
            n += 1
            if n > _MAX_RELOCS:
                notes.append(f"{fmt}: more than {_MAX_RELOCS} relocations; stopped")
                break
            if rtype in relative:
                writes[r_offset] = ("relative", addend if addend is not None else elf.word_at(r_offset), sym)
            elif rtype in absolute:
                writes[r_offset] = ("absolute", addend if addend is not None else elf.word_at(r_offset), sym)
            else:
                writes.setdefault(r_offset, ("other", None, sym))
        formats.append(f"{fmt} ({n})")

    if _DT_RELA in tags and tags.get(_DT_RELASZ):
        take(_read_table(elf, tags[_DT_RELA], tags[_DT_RELASZ], True, notes, "RELA"), "RELA")
    if _DT_REL in tags and tags.get(_DT_RELSZ):
        take(_read_table(elf, tags[_DT_REL], tags[_DT_RELSZ], False, notes, "REL"), "REL")
    if _DT_JMPREL in tags and tags.get(_DT_PLTRELSZ):
        rela = tags.get(_DT_PLTREL, _DT_RELA if elf.is64 else _DT_REL) == _DT_RELA
        take(_read_table(elf, tags[_DT_JMPREL], tags[_DT_PLTRELSZ], rela, notes, "JMPREL"), "JMPREL")
    for va_tag, sz_tag, fmt in ((_DT_RELR, _DT_RELRSZ, "RELR"), (_DT_ANDROID_RELR, _DT_ANDROID_RELRSZ, "ANDROID_RELR")):
        if va_tag in tags and tags.get(sz_tag):
            rows = ((where, next(iter(relative), 0), 0, None) for where in _read_relr(elf, tags[va_tag], tags[sz_tag], notes))
            take(rows, fmt)
    for va_tag, sz_tag, rela, fmt in ((_DT_ANDROID_RELA, _DT_ANDROID_RELASZ, True, "ANDROID_RELA (APS2)"),
                                      (_DT_ANDROID_REL, _DT_ANDROID_RELSZ, False, "ANDROID_REL (APS2)")):
        if va_tag in tags and tags.get(sz_tag):
            try:
                take(_read_aps2(elf, tags[va_tag], tags[sz_tag], rela, notes), fmt)
            except ElfError as exc:
                notes.append(f"{fmt}: {exc}")

    dynsym = _dynsym(elf, tags)
    thumb_bit = ~1 if elf.machine == 40 else ~0  # ARM code symbols carry the Thumb bit, like the targets
    symbols = [(v & thumb_bit, s, n) for n, v, s, shndx in _dynsym(elf, tags, code_only=True) + _static_symbols(elf)
               if shndx and v and n and not n.startswith("$")]
    symbols.sort()

    def nearest(va: int) -> str | None:
        """The symbol at or below *va* with the highest address (name, or name+offset)."""
        at = bisect.bisect_right(symbols, (va, float("inf"), "\uffff")) - 1
        if at < 0:
            return None
        value, _size, sym_name = symbols[at]
        return sym_name if value == va else f"{sym_name}+{va - value:#x}"

    def describe(target: int | None, via: str, **extra) -> dict:
        entry: dict = {**extra, "via": via}
        if target is None:
            entry["target"] = None
            entry.setdefault("note", "unresolved")
            return entry
        code = target & ~1 if elf.machine == 40 else target  # ARM: bit 0 selects Thumb
        entry["target"] = hex(code)
        if elf.machine == 40 and target & 1:
            entry["thumb"] = True
        entry["file_offset"] = (hex(off) if (off := elf.offset_of(code)) is not None else None)
        entry["executable"] = elf.executable(code)
        entry["symbol"] = nearest(code)
        return entry

    def resolve_slot(slot: int) -> dict:
        kind, value, sym = writes.get(slot, (None, None, 0))
        if kind == "relative":
            return describe(value, "relative", slot=hex(slot))
        if kind == "absolute":
            base = dynsym[sym - 1][1] if 0 < sym <= len(dynsym) else None
            sym_name = dynsym[sym - 1][0] if 0 < sym <= len(dynsym) else None
            if base is None:
                return describe(None, "absolute", slot=hex(slot), note=f"symbol #{sym} not found")
            result = describe(base + (value or 0), "absolute", slot=hex(slot))
            result["relocation_symbol"] = sym_name
            return result
        if kind == "other":
            return describe(None, "relocation", slot=hex(slot), note="written by a relocation type this tool does not evaluate")
        word = elf.word_at(slot)
        if word is None:
            return describe(None, "file", slot=hex(slot), note="slot is outside the file (bss)")
        if word in (0, (1 << (elf.word * 8)) - 1):
            return describe(None, "file", slot=hex(slot), sentinel=True,
                            note=f"{'0' if word == 0 else '-1'} on disk and no relocation writes it: the loader skips it")
        return describe(word, "file", slot=hex(slot))

    def array(va_tag: int, sz_tag: int, label: str) -> list[dict] | None:
        if va_tag not in tags:
            return None
        base, size = tags[va_tag], tags.get(sz_tag, 0)
        if size % elf.word:
            notes.append(f"{label} size {size} is not a multiple of the word size")
        entries = []
        count = size // elf.word
        if count > 4096:
            notes.append(f"{label} has {count} entries; the first 4096 are listed")
        for i in range(min(count, 4096)):
            entries.append({"index": i, **resolve_slot(base + i * elf.word)})
        return entries

    init = describe(tags[_DT_INIT], "dynamic") if _DT_INIT in tags else None
    fini = describe(tags[_DT_FINI], "dynamic") if _DT_FINI in tags else None
    jni = {}
    for sym_name in ("JNI_OnLoad", "JNI_OnUnload"):
        found = next(((v, shndx) for n, v, _s, shndx in dynsym if n == sym_name), None)
        if found and found[1]:
            jni[sym_name] = {"present": True, **describe(found[0], "dynsym")}
        else:
            jni[sym_name] = {"present": False, **({"note": "imported, not defined"} if found else {})}

    result = {
        "lib": name,
        "elf": f"ELF {'64' if elf.is64 else '32'}-bit {_MACHINES.get(elf.machine, elf.machine)}",
        "preinit_array": array(_DT_PREINIT_ARRAY, _DT_PREINIT_ARRAYSZ, "DT_PREINIT_ARRAY"),
        "init": init,
        "init_array": array(_DT_INIT_ARRAY, _DT_INIT_ARRAYSZ, "DT_INIT_ARRAY"),
        "fini_array": array(_DT_FINI_ARRAY, _DT_FINI_ARRAYSZ, "DT_FINI_ARRAY"),
        "fini": fini,
        "jni": jni,
        "relocations": formats,
        "run_order": "DT_PREINIT_ARRAY (executables only), DT_INIT, then DT_INIT_ARRAY in order; on unload "
                     "DT_FINI_ARRAY in reverse, then DT_FINI. JNI_OnLoad runs after them, when System.loadLibrary "
                     "returns to the runtime.",
        "symbols": "dynsym + symtab" if _static_symbols(elf) else ("dynsym" if dynsym else "none"),
        "notes": notes,
    }
    return result
