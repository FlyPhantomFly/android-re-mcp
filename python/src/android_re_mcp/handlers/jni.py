"""
handlers/jni.py — native declarations ↔ JNI candidate linking.

Links original ``ACC_NATIVE`` declarations from the APK's standard root
``classes*.dex`` members to the JNI candidates that the bundled ELF
libraries actually export (and to ``JNINativeMethod``-style registration
tables their data sections contain). Everything is static byte reading:
the APK is never loaded into a decompiler and no code is executed.

Honesty rules (the point of this tool):

- ``matched`` means candidate presence was observed — one or more exported
  symbols or table rows whose names this server derived from the
  declaration under the JNI name rules. It is never a claim of uniqueness
  and never a claim that a binding actually registers or invokes.
- A partial scan (an unexamined ABI, a library that failed to parse, a dex
  entry above the cap) never establishes absence: a declaration with no
  candidates while libraries were missing is ``unknown``, not ``unmatched``.
  The scan scope is part of every result.
- ``JNINativeMethod`` rows carry no class name. A row attributes uniquely
  only when exactly one declaration in the complete recorded inventory has
  that ``(name, descriptor)`` pair; several classes stay ambiguous, and a
  table pointer that does not resolve (APS2-compressed relocations, an
  unmapped function pointer) degrades to an honest unknown.
- Runtime registration (``RegisterNatives`` calls from arbitrary code),
  ``System.loadLibrary`` behavior and actual invocation remain unknown.
"""

from __future__ import annotations

import re
import struct
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from android_re_mcp.handlers.apkscan import open_apk
from android_re_mcp.handlers.caps import cap_items
from android_re_mcp.paths import scratch_dir

_NATIVE_FLAG = 0x100
_MAX_CANDIDATES = 16
_ROWS_SHOWN = 64
# Each parameter can match one way only: the earlier form let `L` runs split in
# exponentially many ways, so one odd string in .data hung the scan.
_DESCRIPTOR = re.compile(r"\((?:\[*(?:[ZBCSIJFD]|L[^;()\[\s]+;))*\)(?:V|\[*(?:[ZBCSIJFD]|L[^;()\[\s]+;))\Z")
# Longest name or signature read from a table row; a signature with many class
# parameters passes 128 bytes easily.
_MAX_JNI_STRING = 4096

_ESCAPES = {"_": "_1", ";": "_2", "[": "_3", "$": "_00024"}


def _escape(text: str) -> str:
    out = []
    for ch in text:
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif ord(ch) > 127:
            # JNI escapes UTF-16 code units, one _0xxxx per unit. A
            # supplementary-plane character is a surrogate pair in UTF-16
            # (javac -h emits _0d840_0dc00 for U+20000), not one 5-digit run.
            encoded = ch.encode("utf-16-be")
            for i in range(0, len(encoded), 2):
                out.append("_0%04x" % int.from_bytes(encoded[i:i + 2], "big"))
        else:
            out.append(ch)
    return "".join(out)


def jni_mangled_short(class_dotted: str, method_name: str) -> str:
    """``Java_com_example_Foo_native_1name`` — the short JNI form.

    The JNI spec escapes the fully-qualified name first (``_``→``_1``,
    ``;``→``_2``, ``[``→``_3``, ``$``→``_00024`` — javac -h probed live —
    other non-ASCII→``_0xxxx``) and then turns package/class separators
    into ``_``. Without the ``$`` escape every native in a nested class
    (and Kotlin's ``Companion``) could never match an export."""
    raw = f"{class_dotted}.{method_name}"
    return "Java_" + _escape(raw).replace(".", "_")


def _mangle_arg(descriptor: str) -> str:
    """One argument's long-name form: ``I``, ``_3I`` (arrays),
    ``Ljava_lang_String_2`` (classes)."""
    dims = 0
    d = descriptor
    while d.startswith("["):
        dims += 1
        d = d[1:]
    if d in ("Z", "B", "C", "S", "I", "J", "F", "D"):
        mangled = d
    elif d == "V":
        mangled = "V"  # not a legal argument, but reported honestly if seen
    else:
        if not (d.startswith("L") and d.endswith(";")):
            return "_unknown_"  # non-descriptor input stays a visible unknown
        # Lcom/foo/Bar; -> Lcom.foo.Bar; -> escape (';' becomes _2) -> dots to _
        dotted = "L" + d[1:-1].replace("/", ".") + ";"
        mangled = _escape(dotted).replace(".", "_")
    return "_3" * dims + mangled


def jni_mangled_long(class_dotted: str, method_name: str,
                     arg_descriptors: list[str]) -> str:
    """``Java_..._name__II`` — the long (signature-suffixed) JNI form.

    An overloaded method with zero arguments still carries the ``__``
    separator (``javac -h`` emits ``Java_p_Foo_bar__``); a non-overloaded
    zero-argument method uses the short form, which the linker checks
    separately.
    """
    suffix = "__" + "".join(_mangle_arg(a) for a in arg_descriptors)
    return jni_mangled_short(class_dotted, method_name) + suffix


def _descriptor_args(descriptor: str) -> list[str]:
    """`(Ljava/lang/String;I[B)Z` → ["Ljava/lang/String;", "I", "[B"].

    Raises ValueError on a descriptor this cannot parse; callers decide how
    to report that (link() keeps the short-name comparison and drops the
    long name instead of fabricating one)."""
    match = re.match(r"^\((.*)\)(.+)$", descriptor)
    if not match:
        raise ValueError(f"malformed method descriptor: {descriptor!r}")
    args, _ret = match.group(1), match.group(2)
    out: list[str] = []
    i = 0
    try:
        while i < len(args):
            dims = 0
            while i < len(args) and args[i] == "[":
                dims += 1
                i += 1
            if i >= len(args):
                raise ValueError(f"malformed method descriptor: {descriptor!r}")
            if args[i] == "L":
                end = args.index(";", i)
                out.append("[" * dims + args[i:end + 1])
                i = end + 1
            else:
                out.append("[" * dims + args[i])
                i += 1
    except ValueError:
        raise
    except (IndexError, AttributeError) as exc:
        raise ValueError(f"malformed method descriptor: {descriptor!r}") from exc
    return out


def _split_class(descriptor: str) -> str:
    """`Lcom/example/Foo;` → `com.example.Foo`."""
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


# ── declarations ──────────────────────────────────────────────────────────

# ART loads classes.dex, classes2.dex, ... (never classes1.dex, classes0.dex, classes-old.dex).
_ROOT_DEX_NAME = re.compile(r"classes(?:[2-9]|[1-9]\d+)?\.dex")


def collect_declarations(apk_path: str) -> dict[str, Any]:
    """ACC_NATIVE methods from the APK's root classes*.dex members."""
    from android_re_mcp.handlers.dex import DexHandler  # noqa: PLC0415

    scan = DexHandler().native_methods(apk_path)
    if scan is not None:
        return _declarations_from_scan(apk_path, scan)
    try:
        from androguard.core.dex import DEX  # noqa: PLC0415 — heavy import, call time
    except ImportError:
        return {
            "missing_tool": "androguard",
            "scope": "apk-root-dex-declarations", "methods": [],
            "coverage": {"dex_entries": 0, "examined_dex_entries": 0,
                         "examined_classes": 0, "examined_methods": 0},
            "unknowns": ["androguard is not installed — install the [static] extra "
                         "(or: pip install androguard) to read native declarations"],
        }
    # androguard 4.x logs through loguru (not stdlib logging); a DEBUG flood on
    # the server's stderr is noise, not a result.
    try:
        from loguru import logger as _loguru

        _loguru.disable("androguard")
    except Exception:  # noqa: BLE001 — loguru absent is fine
        pass

    declarations: list[dict[str, Any]] = []
    unknowns: list[str] = []
    examined = 0
    examined_classes = 0
    examined_methods = 0
    cap_mb = _entry_cap_mb()
    with open_apk(apk_path) as z:
        infos = z.infolist()
        dex_names = [(idx, info) for idx, info in enumerate(infos)
                     if _ROOT_DEX_NAME.fullmatch(info.filename)]
        dex_entries = [info.filename for _idx, info in dex_names]
        from android_re_mcp.handlers.apkscan import _read_entry, entry_over_cap
        for dex_ordinal, (_zip_index, info) in enumerate(dex_names):
            if entry_over_cap(info, cap_mb):
                unknowns.append(f"{info.filename}: {info.file_size / (1024*1024):.0f} MB is above the "
                                f"{cap_mb} MB entry cap — not examined")
                continue
            data = _read_entry(z, info, cap_mb)
            if data is None:
                unknowns.append(f"{info.filename}: could not be read (entry cap)")
                continue
            try:
                dex = DEX(data)
            except Exception as exc:  # noqa: BLE001 — a hostile dex is an unknown, not a crash
                unknowns.append(f"{info.filename}: dex parse failed ({exc})")
                continue
            examined += 1
            classes = sorted(dex.get_classes(), key=lambda c: c.get_class_idx())
            examined_classes += len(classes)
            for cls in classes:
                for m in cls.get_methods():
                    examined_methods += 1
                    if not (m.get_access_flags() & _NATIVE_FLAG):
                        continue
                    descriptor = m.get_descriptor().replace(" ", "")
                    declarations.append({
                        "source_index": len(declarations),
                        "class_name": _split_class(m.get_class_name()),
                        "method_name": m.get_name(),
                        "descriptor": descriptor,
                        "dex_entry": info.filename,
                        "dex_entry_index": dex_ordinal,
                        "class_index": cls.get_class_idx(),
                        "method_index": m.get_method_idx(),
                        "short_jni_name": jni_mangled_short(_split_class(m.get_class_name()),
                                                            m.get_name()),
                    })
    return {
        "scope": "apk-root-dex-declarations",
        "methods": declarations,
        "coverage": {"dex_entries": len(dex_entries), "examined_dex_entries": examined,
                     "examined_classes": examined_classes, "examined_methods": examined_methods},
        "unknowns": unknowns,
    }


def _declarations_from_scan(apk_path: str, scan: dict[str, Any]) -> dict[str, Any]:
    """The same result from dexfile-cli's list of native methods."""
    with open_apk(apk_path) as z:
        entries = [i.filename for i in z.infolist()
                   if _ROOT_DEX_NAME.fullmatch(i.filename)]
    order = {name: index for index, name in enumerate(entries)}
    declarations = []
    for m in scan["methods"]:
        entry = m["dex"].partition("#")[0]
        declarations.append({
            "class_name": m["class"], "method_name": m["method"], "descriptor": m["descriptor"],
            "dex_entry": entry, "dex_entry_index": order[entry],
            "class_index": m["class_index"], "method_index": m["method_index"],
            "short_jni_name": jni_mangled_short(m["class"], m["method"]),
        })
    declarations.sort(key=lambda d: (d["dex_entry_index"], d["class_index"], d["method_index"]))
    skipped = scan.get("skipped") or []
    unknowns = [f"{s['name']}: dex parse failed ({s['error']})" for s in skipped]
    if scan.get("unreadable_classes"):
        unknowns.append(f"{scan['unreadable_classes']} classes could not be read")
    return {
        "scope": "apk-root-dex-declarations",
        "methods": [{"source_index": index, **d} for index, d in enumerate(declarations)],
        "coverage": {"dex_entries": len(entries), "examined_dex_entries": len(entries) - len(skipped),
                     "examined_classes": scan["classes_scanned"], "examined_methods": scan["methods_scanned"]},
        "unknowns": unknowns,
    }


def _entry_cap_mb() -> int:
    from android_re_mcp.handlers.apkscan import entry_cap_mb

    return entry_cap_mb()


# ── libraries ─────────────────────────────────────────────────────────────

def collect_libraries(apk_path: str, abis: Optional[list[str]] = None,
                      library_paths: Optional[list[str]] = None) -> dict[str, Any]:
    """Export candidates and static table rows from the bundled ELF libraries.

    ``abis`` selects whole ABIs (e.g. ["arm64-v8a"]); ``library_paths``
    selects exact logical APK paths (``lib/arm64-v8a/libx.so``). An omitted
    filter includes everything; an EMPTY abis list is treated the same as
    omitted by the handler (``abis or None``) — i.e. it also includes
    everything. The unexamined remainder is always reported."""
    import hashlib  # noqa: PLC0415

    work = Path(scratch_dir("jni"))
    from android_re_mcp.handlers.apkscan import entry_cap_mb

    available: list[dict[str, Any]] = []
    with open_apk(apk_path) as z:
        for info in z.infolist():
            parts = info.filename.split("/")
            if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so"):
                available.append({"path": info.filename, "abi": parts[1],
                                  "size": info.file_size})
        selected = [lib for lib in available
                    if (not abis or lib["abi"] in abis)
                    and (not library_paths or lib["path"] in library_paths)]
        examined: list[dict[str, Any]] = []
        from android_re_mcp.handlers.apkscan import read_entry_ex, skip_reason_text

        for lib in selected:
            info = z.getinfo(lib["path"])
            data, why = read_entry_ex(z, info, entry_cap_mb())
            if data is None:
                examined.append({
                    "path": lib["path"], "abi": lib["abi"], "size": lib["size"],
                    "sha256": None, "exports": [], "export_count": 0,
                    "jni_export_count": 0, "_jni_exports": [],
                    "export_error": ("library member is above the entry cap — not examined" if why == "over_cap"
                                     else f"library member is {skip_reason_text(why)} — not examined"),
                    "table_rows": [], "table_unknowns": [],
                })
                continue
            # unique per call: two concurrent jni_bindings calls shared
            # <scratch>/jni/<basename>.so and could analyze each other's bytes
            target = work / f"{Path(lib['path']).name}.{time.time_ns()}"
            target.write_bytes(data)
            try:
                exports, export_error = _elf_exports(target)
                tables, table_unknowns = _jni_tables(target)
            finally:
                target.unlink(missing_ok=True)
            jni_exports = [e for e in exports if e["name"].startswith("Java_")]
            examined.append({
                "path": lib["path"], "abi": lib["abi"], "size": lib["size"],
                "sha256": hashlib.sha256(data).hexdigest(),
                "exports": jni_exports[:_MAX_CANDIDATES],
                "export_count": len(exports),
                "jni_export_count": len(jni_exports),
                "_jni_exports": jni_exports,
                "export_error": export_error,
                "table_rows": tables,
                "table_unknowns": table_unknowns,
            })
    unexamined = [lib["path"] for lib in available if lib not in selected]
    return {"available": available, "examined": examined, "unexamined": unexamined,
            "requested": {"abis": abis or [], "library_paths": library_paths or []}}


def _elf_exports(so_path: Path) -> tuple[list[dict[str, Any]], Optional[str]]:
    """Defined dynamic symbols via pyelftools: (name, address, size)."""
    try:
        from elftools.elf.elffile import ELFFile  # noqa: PLC0415
    except ImportError:
        return [], "pyelftools is not importable (it is a core dependency: pip install 'pyelftools~=0.33' into the interpreter running android-re-mcp)"
    try:
        with open(so_path, "rb") as fh:
            elf = ELFFile(fh)
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                return [], "no .dynsym — the library exports nothing through the dynamic table"
            exports = []
            for sym in dynsym.iter_symbols():
                if sym["st_info"]["type"] not in ("STT_FUNC", "STT_OBJECT"):
                    continue
                if sym["st_info"]["bind"] not in ("STB_GLOBAL", "STB_WEAK"):
                    continue
                if sym["st_shndx"] == "SHN_UNDEF":
                    continue  # imported, not exported
                exports.append({"name": sym.name,
                                "address": sym["st_value"],
                                "size": sym["st_size"],
                                "kind": "function" if sym["st_info"]["type"] == "STT_FUNC"
                                        else "object"})
            return exports, None
    except Exception as exc:  # noqa: BLE001 — a hostile ELF is an honest failure
        return [], f"elf parse failed: {exc}"


# ── JNINativeMethod tables ────────────────────────────────────────────────

def _jni_tables(so_path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Static ``JNINativeMethod``-shaped pointer triples in the data sections.

    Every triple is ``(char* name, char* sig, void* fn)`` read from the
    section bytes, with each pointer resolved through its relocation (or the
    file bytes when no relocation overrode it). Unknowns stay unknown:
    unsupported relocation forms and pointers that do not resolve into a
    readable string or an executable section are reported, never guessed."""
    try:
        from elftools.elf.elffile import ELFFile  # noqa: PLC0415
        from elftools.elf.relocation import RelocationSection  # noqa: PLC0415
        from elftools.elf.relocation import (  # noqa: PLC0415
            ENUM_RELOC_TYPE_AARCH64, ENUM_RELOC_TYPE_ARM, ENUM_RELOC_TYPE_i386,
            ENUM_RELOC_TYPE_x64,
        )
    except ImportError:
        return [], ["pyelftools not installed — table attribution unavailable"]

    unknowns: list[str] = []
    try:
        with open(so_path, "rb") as fh:
            elf = ELFFile(fh)
            is64 = elf.elfclass == 64
            little = elf.little_endian
            word = 8 if is64 else 4
            word_fmt = ("<Q" if little else ">Q") if is64 else ("<I" if little else ">I")
            machine = elf.header["e_machine"]  # 'EM_AARCH64' | 'EM_X86_64' | 'EM_ARM' | 'EM_386'
            _ENUMS = {"EM_AARCH64": ENUM_RELOC_TYPE_AARCH64, "EM_X86_64": ENUM_RELOC_TYPE_x64,
                      "EM_ARM": ENUM_RELOC_TYPE_ARM, "EM_386": ENUM_RELOC_TYPE_i386}
            reloc_enum = _ENUMS.get(machine)
            if reloc_enum is None:
                return [], [f"machine {machine} is not supported for table attribution"]
            relative = {v for k, v in reloc_enum.items() if k.endswith("_RELATIVE")}
            absolute = {v for k, v in reloc_enum.items()
                        if k.endswith("_ABS64") or k.endswith("_ABS32")
                        or k.endswith("_ABS") or k in ("R_X86_64_64", "R_X86_64_32",
                                                       "R_X86_64_32S")}

            segments = [(seg["p_vaddr"], seg["p_filesz"], seg["p_offset"])
                        for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
            sections = [(section["sh_addr"], max(section["sh_size"], 1),
                         section["sh_flags"], section.name)
                        for section in elf.iter_sections()]

            def read_at(vaddr: int, size: int) -> Optional[bytes]:
                for v, filesz, offset in segments:
                    if v <= vaddr < v + filesz:
                        fh.seek(offset + (vaddr - v))
                        return fh.read(size)
                return None

            def section_of(vaddr: int):
                for addr, size, flags, name in sections:
                    if addr and addr <= vaddr < addr + size:
                        return {"sh_flags": flags, "name": name}
                return None

            # relocation map: vaddr -> (resolved value | None, kind, note)
            relocs: dict[int, tuple[Optional[int], str]] = {}
            unsupported_relocs: dict[int, int] = {}
            data_sections = [s for s in elf.iter_sections()
                             if s.name in (".data.rel.ro", ".data") and s["sh_size"]]
            scanned_ranges = [(s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in data_sections]
            for section in elf.iter_sections():
                # Android's packed relocation formats (APS2) are not a
                # pyelftools RelocationSection; the table pointers they write
                # are unknown, but that must be said, not silently skipped.
                if section["sh_type"] in ("SHT_ANDROID_REL", "SHT_ANDROID_RELA"):
                    unknowns.append(f"{section.name}: Android packed relocations "
                                    f"({section['sh_type']}) are not decoded — table pointers "
                                    "written by them are unknown")
                    continue
                if not isinstance(section, RelocationSection):
                    if section.name in (".rel.dyn", ".rela.dyn"):
                        unknowns.append(f"{section.name}: relocation section type "
                                        f"{section['sh_type']} is not decoded — table pointers "
                                        "written by it are unknown")
                    continue
                symtab = elf.get_section(section["sh_link"])
                has_addend = section["sh_type"] == "SHT_RELA"
                for rel in section.iter_relocations():
                    offset = rel["r_offset"]
                    rtype = rel["r_info_type"]
                    if rtype in relative:
                        if has_addend:
                            relocs[offset] = (rel.entry["r_addend"], "relative")
                        else:
                            # SHT_REL stores the addend in the relocated word;
                            # for ARM32 a JNI table pointer lives there. Reading
                            # it is the only way to see the target.
                            blob = read_at(offset, word)
                            value = struct.unpack(word_fmt, blob)[0] if blob and len(blob) == word else None
                            relocs[offset] = (value, "relative")
                    elif rtype in absolute:
                        # S + A: a pointer into an exported array carries its offset in the
                        # addend (RELA) or in the relocated word (REL)
                        sym_idx = rel["r_info_sym"]
                        value = None
                        if symtab is not None and sym_idx:
                            sym = symtab.get_symbol(sym_idx)
                            if sym["st_value"]:  # 0: an undefined (imported) symbol, unknown here
                                if has_addend:
                                    addend = rel.entry["r_addend"]
                                else:
                                    blob = read_at(offset, word)
                                    addend = (struct.unpack(word_fmt, blob)[0]
                                              if blob and len(blob) == word else 0)
                                value = (sym["st_value"] + addend) & ((1 << (8 * word)) - 1)
                        relocs[offset] = (value, "symbol")
                    elif any(lo <= offset < hi for lo, hi in scanned_ranges):
                        unsupported_relocs[rtype] = unsupported_relocs.get(rtype, 0) + 1
            for rtype, count in unsupported_relocs.items():
                unknowns.append(f"{count} relocation(s) of unsupported type {rtype} inside the "
                                "scanned data sections — the pointers they write are unknown")

            rows: list[dict[str, Any]] = []
            for section in data_sections:
                if not section["sh_addr"]:
                    continue
                base = section["sh_addr"]
                size = section["sh_size"]
                if size > _TABLE_SCAN_CAP:
                    unknowns.append(f"{section.name}: {size / (1024*1024):.0f} MB exceeds the "
                                    f"{_TABLE_SCAN_CAP // (1024*1024)} MB table scan cap — "
                                    "rows beyond it were not examined")
                fh.seek(section["sh_offset"])
                raw = fh.read(min(size, _TABLE_SCAN_CAP))
                count = len(raw) // word
                if count < 3:
                    continue
                for i in range(count - 2):
                    triple = []
                    for j in range(3):
                        vaddr = base + (i + j) * word
                        if vaddr in relocs:
                            value, kind = relocs[vaddr]
                            triple.append({"vaddr": vaddr, "value": value, "how": kind})
                        else:
                            blob = raw[(i + j) * word:(i + j) * word + word]
                            if len(blob) < word:
                                triple.append({"vaddr": vaddr, "value": None, "how": "truncated"})
                                break
                            triple.append({"vaddr": vaddr,
                                           "value": struct.unpack(word_fmt, blob)[0],
                                           "how": "file"})
                    if len(triple) != 3:
                        continue
                    name_ptr, sig_ptr, fn_ptr = (t["value"] for t in triple)
                    if not name_ptr or not sig_ptr:
                        continue
                    name_blob = read_at(name_ptr, _MAX_JNI_STRING)
                    sig_blob = read_at(sig_ptr, _MAX_JNI_STRING)
                    try:
                        name = name_blob.split(b"\x00", 1)[0].decode("utf-8") if name_blob else None
                        sig = sig_blob.split(b"\x00", 1)[0].decode("utf-8") if sig_blob else None
                    except UnicodeDecodeError:
                        continue  # not ModUTF8 strings: not a table row, and no claim made
                    fn_section = section_of(fn_ptr) if fn_ptr else None
                    executable = bool(fn_section is not None
                                      and fn_section["sh_flags"] & 0x4) if fn_section else False
                    plausible = bool(name and re.match(r"^[A-Za-z_$][\w$<>]*$", name)
                                     and sig and re.match(_DESCRIPTOR, sig))
                    if not plausible:
                        continue
                    rows.append({
                        "library_section": section.name,
                        "name": name, "descriptor": sig,
                        "fn_address": fn_ptr,
                        "fn_executable": executable,
                        "status": "candidate" if executable else "unknown",
                        "unknown_reason": None if executable else
                        ("function pointer does not resolve (relocation target unknown)"
                         if fn_ptr is None else
                         "function pointer does not resolve into an executable section"),
                        "pointers": triple,
                    })
            seen: set[tuple] = set()
            unique: list[dict[str, Any]] = []
            for row in rows:
                key = (row["library_section"], row["name"], row["descriptor"],
                       row["fn_address"])
                if key in seen:
                    continue
                seen.add(key)
                unique.append(row)
            if len(rows) > len(unique):
                unknowns.append(f"{len(rows) - len(unique)} duplicate table rows skipped")
            return unique, unknowns
    except Exception as exc:  # noqa: BLE001
        return [], [f"table scan failed: {exc}"]


_TABLE_SCAN_CAP = 4 * 1024 * 1024


# ── linking ───────────────────────────────────────────────────────────────

def link(rows_source: list[dict[str, Any]], full_declarations: list[dict[str, Any]],
         libraries: dict[str, Any],
         scope_complete: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Export-based binding rows + table attributions + coverage counts.

    ``rows_source`` drives the binding rows (already filtered by the
    caller's class/method/descriptor filters); ``full_declarations`` is the
    complete recorded inventory and is what table attribution consults — a
    class filter never narrows it. ``matched`` is candidate presence, never
    uniqueness. Zero candidates is ``unmatched`` only when the whole scan
    is complete; under a partial scan the same absence is ``unknown`` (the
    missing library or dex entry may hold the candidate). With no library
    examined at all, every row is ``unknown`` — an empty partial scan is
    never ``unmatched``."""
    rows: list[dict[str, Any]] = []
    if not libraries["examined"]:
        for decl in rows_source:
            rows.append({
                "source_index": decl["source_index"],
                "class_name": decl["class_name"],
                "method_name": decl["method_name"],
                "descriptor": decl["descriptor"],
                "dex_entry": decl["dex_entry"],
                "abi": None,
                "library": None,
                "candidates": [],
                "status": "unknown",
                "note": "no library was examined within the requested scope — "
                        "absence is not established",
            })
        return rows, [], {r["status"]: len(rows) for r in rows}
    for decl in rows_source:
        short = decl["short_jni_name"]
        try:
            args = _descriptor_args(decl["descriptor"])
            long_name: Optional[str] = jni_mangled_long(
                decl["class_name"], decl["method_name"], args)
        except ValueError:
            # an unparseable descriptor can't produce an honest long name;
            # the short-name comparison below still applies
            long_name = None
        for lib in libraries["examined"]:
            candidates = []
            for export in lib.get("_jni_exports", []):
                name = export["name"]
                if name == short:
                    candidates.append({"name": name, "kind": "short", "address": export["address"]})
                elif long_name is not None and name == long_name:
                    candidates.append({"name": name, "kind": "long", "address": export["address"]})
            status = ("matched" if len(candidates) == 1
                      else "ambiguous" if len(candidates) > 1
                      else "unknown" if not scope_complete else "unmatched")
            rows.append({
                "source_index": decl["source_index"],
                "class_name": decl["class_name"],
                "method_name": decl["method_name"],
                "descriptor": decl["descriptor"],
                "dex_entry": decl["dex_entry"],
                "abi": lib["abi"],
                "library": lib["path"],
                "candidates": candidates,
                "status": status,
                **({"note": "multiple exports match this declaration; which one registers is unknown"}
                   if len(candidates) > 1 else {}),
                **({"note": "no candidate found, but the scan is partial — absence is not established"}
                   if status == "unknown" else {}),
            })

    # table attributions use the COMPLETE inventory, whatever the caller filtered
    inventory: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for d in full_declarations:
        inventory.setdefault((d["method_name"], d["descriptor"]), []).append(d)
    attributions: list[dict[str, Any]] = []
    for lib in libraries["examined"]:
        for row in lib.get("table_rows", []):
            key = (row["name"], row["descriptor"])
            matches = inventory.get(key, [])
            if row["status"] != "candidate":
                attribution = {"status": "unknown",
                               "reason": row["unknown_reason"]}
            elif not matches:
                attribution = {"status": "no-record",
                               "reason": "no recorded declaration has this (name, descriptor) pair"}
            elif len(matches) == 1 and scope_complete:
                attribution = {"status": "attributed", "class_name": matches[0]["class_name"],
                               "note": "unique (name, descriptor) pair in the complete inventory — "
                                       "candidate presence, not proof of registration"}
            elif len(matches) == 1:
                attribution = {"status": "unknown",
                               "reason": "the inventory is partial; uniqueness is not established"}
            else:
                attribution = {"status": "ambiguous",
                               "reason": "several classes have this (name, descriptor) pair; "
                                         "a JNINativeMethod row names no class",
                               "candidates": sorted({m["class_name"] for m in matches})}
            attributions.append({
                "library": lib["path"], "abi": lib["abi"],
                "library_section": row["library_section"],
                "name": row["name"], "descriptor": row["descriptor"],
                "fn_address": row["fn_address"],
                "fn_executable": row["fn_executable"],
                "attribution": attribution,
            })
    # A binding with no exported candidate can still have a table row that
    # attributes this exact (name, descriptor) to this class. Leaving the
    # binding "unmatched" while table_attributions says "attributed" made the
    # two halves of one result disagree.
    table_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in attributions:
        attribution = row["attribution"]
        if attribution["status"] == "attributed":
            table_by_key.setdefault((row["name"], row["descriptor"]), []).append(row)
    for row in rows:
        if row["status"] != "unmatched":
            continue
        hits = table_by_key.get((row["method_name"], row["descriptor"]))
        if not hits:
            continue
        # Same library only: libB's RegisterNatives table is not evidence
        # about libA, whose exports were the ones this row searched.
        class_hits = [h for h in hits
                      if h["attribution"].get("class_name") == row["class_name"]
                      and h["library"] == row["library"]
                      and h["abi"] == row["abi"]]
        if not class_hits:
            continue
        row["status"] = "matched"
        row["note"] = ("a JNINativeMethod table row attributes this (name, descriptor) "
                       "to this class — candidate presence, not proof of registration")
        row["table_attributions"] = [
            {"library": h["library"], "abi": h["abi"],
             "fn_address": h["fn_address"], "fn_executable": h["fn_executable"]}
            for h in class_hits
        ]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return rows, attributions, counts


def _page_keys(prefix: str, info: dict) -> dict:
    """Per-list pagination keys; three lists sharing total/shown made the
    last one overwrite the others."""
    return {f"{prefix}_{key}": value for key, value in info.items()}


class JniHandler:
    """Stateless JNI binding linker."""

    def jni_bindings(self, args: dict) -> dict:
        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).is_file():
            return {"status": "error", "tool": "jni_bindings",
                    "error": f"apk_path '{apk_path}' not found"}
        try:
            with zipfile.ZipFile(apk_path) as z:
                z.namelist()
        except NotImplementedError as exc:
            # CPython refuses a tampered "version needed to extract"; Android
            # ignores the field. Answer honestly instead of crashing.
            return {"status": "error", "tool": "jni_bindings",
                    "error": f"unsupported zip: {exc} (Android ignores the field — "
                             "treat the archive as untrusted)"}
        except zipfile.BadZipFile:
            return {"status": "error", "tool": "jni_bindings",
                    "error": f"apk_path '{apk_path}' is not a readable zip archive"}

        abis = args.get("abis") or None
        library_paths = args.get("library_paths") or None
        class_filter = args.get("class_name") or None
        method_filter = set(args.get("method_names") or [])
        descriptor_filter = set(args.get("descriptors") or [])

        dex = collect_declarations(apk_path)
        if dex.get("missing_tool"):
            return {"status": "missing_tool", "tool": "jni_bindings",
                    "error": "androguard is required for native declarations",
                    "hint": "pip install androguard (the [static] extra), or install_tool androguard"}
        libraries = collect_libraries(apk_path, abis=abis, library_paths=library_paths)

        dex_complete = (dex["coverage"]["examined_dex_entries"] == dex["coverage"]["dex_entries"]
                        and not dex["unknowns"])
        libs_complete = bool(libraries["examined"]) and not libraries["unexamined"] and \
            all(lib["export_error"] is None for lib in libraries["examined"])
        scope_complete = dex_complete and libs_complete

        selected = [d for d in dex["methods"]
                    if (class_filter is None or d["class_name"] == class_filter)
                    and (not method_filter or d["method_name"] in method_filter)
                    and (not descriptor_filter or d["descriptor"] in descriptor_filter)]
        rows, attributions, counts = link(selected, dex["methods"], libraries, scope_complete)

        shown_rows, rows_info = cap_items(
            rows, "narrow with class_name / method_names / descriptors / abis")
        shown_attribution, attribution_info = cap_items(
            attributions, "narrow with abis / library_paths")

        unknowns = list(dex["unknowns"])
        for lib in libraries["examined"]:
            if lib["export_error"]:
                unknowns.append(f"{lib['path']}: exports unavailable ({lib['export_error']})")
            unknowns.extend(f"{lib['path']} table: {u}" for u in lib["table_unknowns"])
        if libraries["unexamined"]:
            unknowns.append(f"{len(libraries['unexamined'])} bundled libraries were not "
                            f"examined (requested scope): {', '.join(libraries['unexamined'][:4])}")

        shown_declarations, decl_info = cap_items(selected, "narrow with class_name / method_names")

        decl_rows = []
        for d in shown_declarations:
            decl_rows.append({k: d[k] for k in ("source_index", "class_name", "method_name",
                                                "descriptor", "dex_entry", "dex_entry_index",
                                                "class_index", "method_index")})
        return {
            "status": "ok",
            "tool": "jni_bindings",
            "output": {
                "apk": apk_path,
                "scan_scope": {
                    "dex": dex["coverage"],
                    "libraries": {"available": len(libraries["available"]),
                                  "examined": len(libraries["examined"]),
                                  "unexamined": libraries["unexamined"],
                                  "requested": libraries["requested"]},
                    "complete": scope_complete,
                    "note": ("matched means candidate presence was observed; it is never "
                             "uniqueness, registration or invocation. unmatched means no static "
                             "candidate exists in the examined scope — runtime registration "
                             "(e.g. RegisterNatives from code paths this scan does not read) "
                             "can still bind such declarations"),
                },
                "declarations": decl_rows, **_page_keys("declarations", decl_info),
                "libraries": [{
                    "path": lib["path"], "abi": lib["abi"], "sha256": lib["sha256"],
                    "export_count": lib["export_count"],
                    "jni_export_count": lib["jni_export_count"],
                    "jni_exports": lib["exports"], "export_error": lib["export_error"],
                    "table_rows": lib["table_rows"][:_ROWS_SHOWN],
                    "table_rows_total": len(lib["table_rows"]),
                    "table_rows_truncated": len(lib["table_rows"]) > _ROWS_SHOWN,
                    "table_unknowns": lib["table_unknowns"],
                } for lib in libraries["examined"]],
                "bindings": shown_rows, **_page_keys("bindings", rows_info),
                "table_attributions": shown_attribution,
                **_page_keys("table_attributions", attribution_info),
                "coverage": counts,
                "unknowns": unknowns,
            },
        }
