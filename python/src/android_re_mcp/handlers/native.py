"""
handlers/native.py — Native library analysis handler.

Gaps covered:
  #1  native_strings    — strings/readelf on .so files
      native_exports    — enumerate exported symbols
      native_disasm     — radare2 batch disassembly of a function
  #8  il2cpp_dump       — run Il2CppDumper on a Unity APK
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

logger = logging.getLogger(__name__)

_TIMEOUT = 120

# GNU readelf spells a symbol type in the OS/processor-specific range as
# "<OS specific>: 10", which split() turns into three columns where
# llvm-readelf has one. Fold it back so the column positions hold.
_OS_SPECIFIC_TYPE = re.compile(r"<(?:OS|processor) specific>:\s*(\d+)")
_ELF_OS_TYPES = {"10": "IFUNC"}  # STT_GNU_IFUNC
_TIMEOUT_LONG = 300
from android_re_mcp.clitools import find_cli, resolve_il2cpp_dumper
from android_re_mcp.handlers.apkscan import open_apk, read_file_capped
from android_re_mcp.guard import SYMBOL_PATTERN
from android_re_mcp.handlers.apkscan import entry_cap_mb, read_entry_ex, skip_reason_text
from android_re_mcp.handlers.caps import cap_items, output_cap
from android_re_mcp.handlers.signing import is_fresh, snapshot_dir
from android_re_mcp.paths import artifact_key, scratch_dir, tools_dir

def _tools_dir() -> Path:
    """Late-bound tools dir (frozen at import time in 1.10.0)."""
    return tools_dir()


def _check(name: str) -> bool:
    return find_cli(name) is not None


def _missing(tool: str, hint: str = "") -> dict:
    return {
        "status": "missing_tool",
        "tool": tool,
        "error": f"'{tool}' not found. Run android-re-mcp --setup, or install '{tool}' yourself.",
        "hint": hint,
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class ApkExtractionError(RuntimeError):
    """The APK could not be opened or read, as opposed to holding no libraries (pass-4 F-75)."""


def _extract_native_libs(apk_path: str, abi: str = "arm64-v8a",
                         skipped: list[dict] | None = None) -> list[Path]:
    """Extract .so files for the requested ABI from an APK into a per-call dir.

    Only entries that really begin with ``lib/<abi>/`` are used; a substring
    match once let ``assets/lib/<abi>/x.so`` overwrite the real payload with
    a decoy. Paths are unique per entry so two files with the same basename
    cannot clobber each other either. Hostile relative paths are skipped.

    Raises ApkExtractionError when the archive itself cannot be read; an
    empty list means the APK was read and simply has no ``lib/<abi>/*.so``.
    Swallowing the open error made every caller answer ok with zero libraries.
    Entries that are present but unreadable (over the per-entry cap, corrupt)
    are appended to *skipped* with the reason instead of vanishing silently.
    """
    import tempfile

    prefix = f"lib/{abi}/"
    extracted: list[Path] = []
    try:
        _clean_stale_native_lib_dirs()
        with open_apk(apk_path) as zf:
            cap = entry_cap_mb()
            work_dir = Path(tempfile.mkdtemp(
                prefix=f"native-{Path(apk_path).stem or 'apk'}-",
                dir=scratch_dir("native_libs")))
            for index, name in enumerate(zf.namelist()):
                if not name.startswith(prefix) or not name.endswith(".so"):
                    continue
                relative = name[len(prefix):]
                parts = relative.split("/")
                # Android libraries are direct children of lib/<abi>/; a
                # deeper path is not a loadable ABI entry and can be a decoy.
                if len(parts) != 1 or ".." in parts or not parts[0] \
                        or relative.startswith("/"):
                    continue
                info = zf.getinfo(name)
                data, why = read_entry_ex(zf, info, cap)
                if data is None:
                    if skipped is not None:
                        skipped.append({"entry": name, "reason": skip_reason_text(why, cap),
                                        "size": info.file_size})
                    continue
                # One directory per entry index keeps two entries apart, and the
                # file keeps the library's own name: the tools report so.name, and
                # "004-libapp.so" was a scratch name the APK does not have (pass-5 F-84).
                tmp = work_dir / f"{index:03d}" / parts[0]
                tmp.parent.mkdir()
                tmp.write_bytes(data)
                extracted.append(tmp)
    except Exception as exc:  # noqa: BLE001
        logger.warning("APK extraction failed: %s", exc)
        raise ApkExtractionError(f"{type(exc).__name__}: {exc}") from exc
    return extracted


def _clean_stale_native_lib_dirs(max_age_s: int = 3600) -> int:
    """Remove per-call native-lib scratch dirs older than *max_age_s*.

    The scratch dir is not shared with the tool's other outputs; this keeps
    repeated APK analyses from leaving an unbounded tree behind.
    """
    import time as _time

    root = scratch_dir("native_libs")
    now = _time.time()
    removed = 0
    try:
        for child in root.iterdir():
            if not child.is_dir():
                continue
            try:
                if now - child.stat().st_mtime > max_age_s:
                    shutil.rmtree(child, ignore_errors=True)
                    removed += 1
            except OSError:
                continue
    except OSError:
        return removed
    return removed


def _filter_interesting_strings(strings: list[str]) -> list[str]:
    """Heuristically filter strings that look like keys, URLs, or class names."""
    interesting = []
    for s in strings:
        if len(s) < 4:
            continue
        # URLs and endpoints
        if s.startswith(("http://", "https://", "ws://")) or "://" in s:
            interesting.append(s)
        # Looks like a path or package name
        elif "/" in s and len(s) > 8:
            interesting.append(s)
        # Hex-looking strings (possible keys)
        elif re.match(r"^[0-9a-fA-F]{16,}$", s):
            interesting.append(s)
        # Long words with mixed case (possible class names / symbols)
        elif len(s) > 20 and any(c.isupper() for c in s):
            interesting.append(s)
    return interesting


# ---------------------------------------------------------------------------
# APK-level native inventory (E-PY-14 — port of the npm android_native_libraries)
# ---------------------------------------------------------------------------
#
# Two identification layers, as in npm:
#   1. a known-library table (packers, RASP/anti-tamper, frameworks, SDKs,
#      runtimes) matched on the basename;
#   2. raw ELF header inspection — class/machine, section-header presence
#      and section-name list. Packers and protectors routinely strip or
#      merge sections, so shnum = 0 on an unpacked-looking .so is a
#      protection signal in its own right.
#
# Zero new dependencies: the ELF parser is struct-free int.from_bytes over
# the entry bytes, and the inventory reads the APK through the shared
# :mod:`apkscan` caps.

# Publicly documented Android native libraries (basename match), ported
# verbatim from the npm KNOWN_ANDROID_LIBS table (patterns, labels, kinds
# and per-entry case-insensitivity all preserved).
_KNOWN_ANDROID_LIBS: list[tuple[re.Pattern[str], str, str]] = [
    # ── Packers / protectors (dex-shelling, VMP) ──────────────────────────
    (re.compile(r"^libjiagu", re.I), "Qihoo 360 Jiagu (加固)", "packer"),
    (re.compile(r"^libDexHelper", re.I), "SecNeo", "packer"),
    (re.compile(r"^libexecmain|^libexecs?\."), "Ijiami (爱加密)", "packer"),
    (re.compile(r"^libchaosvmp"), "Naga (娜迦) VMP", "packer"),
    (re.compile(r"^libddiexec"), "Naga (娜迦)", "packer"),
    (re.compile(r"^libnesec"), "Naga (娜迦)", "packer"),
    (re.compile(r"^libshell"), "Tencent Legu (乐固)", "packer"),
    (re.compile(r"^libtup|^libtos\."), "Tencent Legu (乐固)", "packer"),
    (re.compile(r"^libSecShell", re.I), "Bangcle (梆梆安全)", "packer"),
    (re.compile(r"^libDexProtector", re.I), "DexProtector", "packer"),
    (re.compile(r"^libmobisec", re.I), "Alibaba Mobisec", "packer"),
    (re.compile(r"^libkwscmm|^libkwssgmain|^libkwslinker"), "KiwiSec (几维安全)", "packer"),
    # ── RASP / anti-tamper / anti-cheat ──────────────────────────────────
    (re.compile(r"^libAppGuard", re.I), "AppGuard (INKA Entworks)", "rasp"),
    (re.compile(r"^libsgmain|^libsgsecuritybody"), "Alibaba SecurityGuard (聚安全)", "rasp"),
    (re.compile(r"^libtprt", re.I), "Tencent TP (TenProtect)", "rasp"),
    (re.compile(r"^libnqshield", re.I), "NetQin (网秦)", "rasp"),
    # ── Frameworks / engines ─────────────────────────────────────────────
    (re.compile(r"^libflutter"), "Flutter engine", "framework"),
    (re.compile(r"^libreactnativejni"), "React Native", "framework"),
    (re.compile(r"^libunity"), "Unity engine", "framework"),
    (re.compile(r"^libil2cpp"), "Unity IL2CPP", "framework"),
    (re.compile(r"^libxamarin", re.I), "Xamarin", "framework"),
    (re.compile(r"^libmono"), "Mono runtime (Xamarin)", "framework"),
    (re.compile(r"^libgodot"), "Godot engine", "framework"),
    (re.compile(r"^libQt5"), "Qt", "framework"),
    # ── SDKs ─────────────────────────────────────────────────────────────
    (re.compile(r"^libBugly", re.I), "Tencent Bugly (crash reporting)", "sdk"),
    (re.compile(r"^libjpush", re.I), "JPush (极光推送)", "sdk"),
    (re.compile(r"^libgetuiext", re.I), "GeTui (个推)", "sdk"),
    (re.compile(r"^libumeng", re.I), "Umeng (友盟)", "sdk"),
    # ── Runtimes (benign, useful context) ────────────────────────────────
    (re.compile(r"^libc\+\+_shared"), "NDK libc++ runtime", "runtime"),
    (re.compile(r"^libhoudini"), "Intel ARM translation layer", "runtime"),
    (re.compile(r"^libRSSupport|^librsjni"), "RenderScript support", "runtime"),
]

_ELF_MACHINES = {3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 183: "ARM64", 243: "RISC-V"}
_ELF_MAGIC = b"\x7fELF"
_LIB_ENTRY_RX = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")
_SECTIONS_CAP = 20


def match_known_lib(basename: str) -> dict | None:
    """The first known-library row whose pattern matches *basename*."""
    for rx, label, kind in _KNOWN_ANDROID_LIBS:
        if rx.search(basename):
            return {"label": label, "kind": kind}
    return None


def inspect_elf(data: bytes) -> dict:
    """Parse the interesting parts of an ELF header (+ section names).

    Never raises — a non-ELF blob reports ``ok: false``; a truncated
    header does too (the npm original could throw past its magic check,
    the port degrades instead).
    """

    def fail(detail: str) -> dict:
        return {"ok": False, "detail": detail, "machine": None, "shnum": None,
                "sections": None, "note": None}

    if len(data) < 0x34 or data[:4] != _ELF_MAGIC:
        return fail("not an ELF (missing \\x7fELF magic)")
    ei_class, ei_data = data[4], data[5]
    is64 = ei_class == 2
    if not is64 and ei_class != 1:
        return fail(f"ELF with unknown EI_CLASS {ei_class}")
    if ei_data != 1:
        return fail("big-endian ELF is not an Android ABI")

    # Fixed header fields end at 0x40 (ELF64) / 0x34 (ELF32); the npm
    # original could throw past its length check — the port degrades.
    header_len = 0x40 if is64 else 0x34
    if len(data) < header_len:
        return fail(f"truncated ELF header ({len(data)} < {header_len} bytes)")

    try:
        e_type = int.from_bytes(data[0x10:0x12], "little")
        e_machine = int.from_bytes(data[0x12:0x14], "little")
        machine = _ELF_MACHINES.get(e_machine, f"machine {e_machine}")
        type_str = {2: "EXEC", 3: "DYN (shared object)"}.get(e_type, f"type {e_type}")

        # Section-header table location differs between ELF32 and ELF64.
        width = 8 if is64 else 4
        shoff_off, shentsize_off, shnum_off, shstrndx_off = (
            (0x28, 0x3A, 0x3C, 0x3E) if is64 else (0x20, 0x2E, 0x30, 0x32)
        )
        shoff = int.from_bytes(data[shoff_off:shoff_off + width], "little")
        shentsize = int.from_bytes(data[shentsize_off:shentsize_off + 2], "little")
        shnum = int.from_bytes(data[shnum_off:shnum_off + 2], "little")
        shstrndx = int.from_bytes(data[shstrndx_off:shstrndx_off + 2], "little")

        sections: list[str] | None = None
        note: str | None = None

        if shoff == 0 or shnum == 0:
            note = "no section-header table (stripped or packed — common for packer/RASP payloads)"
        elif shstrndx in (0, 0xFFFF):
            note = "section headers present but no section-name table"
        elif shoff + shnum * shentsize <= len(data):
            str_hdr = shoff + shstrndx * shentsize
            str_off_field, str_size_field = (0x18, 0x20) if is64 else (0x10, 0x14)
            str_off = int.from_bytes(data[str_hdr + str_off_field:str_hdr + str_off_field + width], "little")
            str_size = int.from_bytes(data[str_hdr + str_size_field:str_hdr + str_size_field + width], "little")
            if str_off + str_size <= len(data):
                strtab = data[str_off:str_off + str_size]
                sections = []
                for i in range(shnum):
                    base = shoff + i * shentsize
                    sh_type = int.from_bytes(data[base + 4:base + 8], "little")
                    if sh_type == 0:
                        continue  # SHT_NULL carries no real name
                    name_off = int.from_bytes(data[base:base + 4], "little")
                    end = strtab.find(b"\x00", name_off)
                    name = "" if end == -1 else strtab[name_off:end].decode("latin-1")
                    if name:
                        sections.append(name)
        else:
            note = f"section-header table declares {shnum} entries beyond the file end (malformed or packed)"
    except IndexError:
        return fail("truncated ELF header")

    return {
        "ok": True,
        "detail": f"ELF {'64' if is64 else '32'}-bit {machine}, {type_str}",
        "machine": machine,
        "shnum": shnum,
        "sections": sections,
        "note": note,
    }


def apk_native_inventory(apk_path: str) -> dict:
    """Per-ABI ELF inventory of an APK (the npm tool's whole output).

    Every ``lib/<abi>/*.so`` entry is identified against
    ``_KNOWN_ANDROID_LIBS`` and ELF-inspected; packer/RASP matches and
    suspicious ELF layouts surface as ``protection_signals``. Opens the
    APK through the shared size caps; never raises — a bad APK reports
    ``{"error": ...}`` so callers can degrade gracefully.
    """
    from android_re_mcp.handlers import apkscan  # local: keep native.py import-light

    try:
        zf = apkscan._open_zip(apk_path)
    except (apkscan.PayloadTooLarge, zipfile.BadZipFile, OSError) as exc:
        return {"error": str(exc)}

    notes: list[str] = []
    by_abi: dict[str, list[dict]] = {}
    entry_cap = apkscan._env_max_mb(apkscan.ENTRY_CAP_ENV, apkscan.DEFAULT_ENTRY_CAP_MB)
    try:
        for info in zf.infolist():
            match = _LIB_ENTRY_RX.match(info.filename)
            if not match:
                continue
            abi, basename = match.group(1), match.group(2)
            lib: dict = {
                "entry": info.filename,
                "basename": basename,
                "size": info.file_size,
                "identified": match_known_lib(basename),
            }
            data, why = apkscan.read_entry_ex(zf, info, entry_cap)
            if data is None:
                lib["elf"] = None
                lib["note"] = f"skipped: {apkscan.skip_reason_text(why, entry_cap)}"
                notes.append(f"skipped: '{info.filename}' {apkscan.skip_reason_text(why)}")
            else:
                elf = inspect_elf(data)
                lib["elf"] = elf
                if elf.get("sections") and len(elf["sections"]) > _SECTIONS_CAP:
                    elf["sections_extra"] = len(elf["sections"]) - _SECTIONS_CAP
                    elf["sections"] = elf["sections"][:_SECTIONS_CAP]
                if elf.get("note"):
                    notes.append(f"{basename}: {elf['note']}")
            by_abi.setdefault(abi, []).append(lib)
    finally:
        zf.close()

    signals: list[str] = []
    for abi in sorted(by_abi):
        for lib in by_abi[abi]:
            known, elf = lib.get("identified"), lib.get("elf")
            if known and known["kind"] in ("packer", "rasp"):
                note = elf.get("note") if elf else None
                signals.append(
                    f"{lib['basename']}: {known['label']} ({known['kind']})"
                    + (f" — {note}" if note else "")
                )
            elif not known and elf is not None and elf.get("note"):
                signals.append(
                    f"{lib['basename']}: unrecognised library with a suspicious "
                    f"ELF layout — {elf['note']}"
                )

    counts = {"packer": 0, "rasp": 0, "framework": 0, "sdk": 0, "runtime": 0}
    identified = 0
    total = 0
    for libs in by_abi.values():
        for lib in libs:
            total += 1
            known = lib.get("identified")
            if known:
                identified += 1
                counts[known["kind"]] += 1

    return {
        "by_abi": {abi: by_abi[abi] for abi in sorted(by_abi)},
        "no_native_code": total == 0,
        **({"note": "No lib/<abi>/*.so entries — the APK ships no native code."} if total == 0 else {}),
        "protection_signals": signals,
        "summary": {"total": total, "abis": len(by_abi), "identified": identified, **counts},
        "notes": notes[:5],
    }


# ---------------------------------------------------------------------------
# il2cpp_dump helpers
# ---------------------------------------------------------------------------

_IL2CPP_METADATA_NAME = "global-metadata.dat"
_IL2CPP_METADATA_CANONICAL = "assets/bin/Data/Managed/Metadata/global-metadata.dat"


def _pick_il2cpp_entries(names: list[str], abi: str) -> tuple[dict, str | None]:
    """Choose the metadata and library zip entries by exact name (pass-2 F-36).

    A substring match used to take ``assets/global-metadata.dat.bak`` or
    ``assets/lib/<abi>/libil2cpp.so`` — whichever the archive listed first — and
    the dump then decoded the decoy. The library must be exactly
    ``lib/<abi>/libil2cpp.so``; the metadata is an entry whose base name is exactly
    ``global-metadata.dat``, the canonical Unity path preferred. Several
    candidates with none canonical, or an entry listed twice, is ambiguous:
    return the reason instead of guessing. Returns ``({"metadata", "lib"}, problem)``.
    """
    lib_name = f"lib/{abi}/libil2cpp.so"
    candidates = sorted({n for n in names if n.rsplit("/", 1)[-1] == _IL2CPP_METADATA_NAME})
    if _IL2CPP_METADATA_CANONICAL in candidates:
        meta = _IL2CPP_METADATA_CANONICAL
    elif len(candidates) == 1:
        meta = candidates[0]
    elif candidates:
        return {}, ("several global-metadata.dat entries and none at "
                    f"{_IL2CPP_METADATA_CANONICAL}: {', '.join(candidates[:5])}")
    else:
        meta = None
    lib = lib_name if lib_name in names else None
    for chosen in (meta, lib):
        if chosen and names.count(chosen) > 1:
            return {}, f"'{chosen}' is listed {names.count(chosen)} times in the archive"
    return {"metadata": meta, "lib": lib}, None


def _il2cpp_dumper_command(windows: bool | None = None) -> tuple[list[str] | None, dict | None]:
    """``(argv prefix, None)`` that runs Il2CppDumper, or ``(None, error result)``."""
    plan = resolve_il2cpp_dumper(windows)
    if plan.argv is not None:
        return plan.argv, None
    if plan.problem == "no_dotnet":
        return None, {
            "status": "missing_tool", "tool": "dotnet",
            "error": "'dotnet' not found; Il2CppDumper is a .NET 8 program",
            "hint": ("Install a .NET runtime (8.0 or newer; a newer one works because il2cpp_dump "
                     "sets DOTNET_ROLL_FORWARD=Major unless you set it)"),
        }
    if plan.problem == "apphost_only":
        return None, {
            "status": "missing_tool", "tool": "il2cpp_dump",
            "error": "only Il2CppDumper.exe (the Windows apphost) is installed; the managed Il2CppDumper.dll is missing",
            "hint": f"Re-run android-re-mcp --setup, or extract the Il2CppDumper-net8 release into {_tools_dir()}/il2cppdumper/",
        }
    return None, {
        "status": "missing_tool", "tool": "il2cpp_dump",
        "error": "Il2CppDumper not found",
        "hint": ("Run android-re-mcp --setup, or download Il2CppDumper-net8 from "
                 "https://github.com/c01ns/Il2CppDumper/releases and extract it to "
                 f"{_tools_dir()}/il2cppdumper/"),
    }


def _is_elf(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


class NativeHandler:
    """Native library analysis handler."""

    # =========================================================================
    # Gap #1 — native_strings
    # =========================================================================

    def native_strings(self, args: dict) -> dict:
        """Extract printable strings from a .so file or all .so files in an APK.

        Uses `strings` binary if available, falls back to pure-Python
        extraction for Windows compatibility.
        """
        so_path = args.get("so_path", "")
        apk_path = args.get("apk_path", "")
        abi = args.get("abi", "arm64-v8a")
        raw_min_len = args.get("min_len")
        try:
            min_len = 8 if raw_min_len is None else int(raw_min_len)
        except (TypeError, ValueError):
            return {"status": "error", "tool": "native_strings", "reason": "invalid_argument",
                    "error": "min_len must be an integer between 1 and 4096"}
        if isinstance(raw_min_len, bool) or not 1 <= min_len <= 4096 or (
                raw_min_len is not None and not isinstance(raw_min_len, (int, str))):
            return {"status": "error", "tool": "native_strings", "reason": "invalid_argument",
                    "error": "min_len must be an integer between 1 and 4096"}
        interesting_only = bool(args.get("interesting_only", True))

        if so_path and not Path(so_path).is_file():
            return {"status": "error", "tool": "native_strings",
                    "error": f"so_path '{so_path}' not found or not a file"}
        so_files: list[Path] = []
        skipped: list[dict] = []

        if so_path:
            so_files = [Path(so_path)]
        elif apk_path:
            try:
                so_files = _extract_native_libs(apk_path, abi, skipped=skipped)
            except ApkExtractionError as exc:
                return {"status": "error", "tool": "native_strings",
                        "error": f"APK extraction failed: {exc}"}
        else:
            return {"status": "error", "tool": "native_strings",
                    "error": "Provide so_path or apk_path"}

        counts: dict[str, int] = {}
        for so in so_files:
            counts[so.name] = counts.get(so.name, 0) + 1
        dup_names = sorted(n for n, c in counts.items() if c > 1)
        if dup_names:
            return {"status": "error", "tool": "native_strings",
                    "error": ("duplicate library entry names would overwrite each other in results: "
                              + ", ".join(dup_names[:10])),
                    "hint": "duplicate zip entries detected — run zip_test or zip_extract the entries explicitly"}

        all_results: dict[str, dict] = {}
        # E-PY-15: cap each lib's string list (ANDROID_RE_MCP_MAX_OUTPUT_LINES,
        # default 200) — total_strings stays honest and the hint names the
        # narrowing knobs, so a big .so can't flood the model context.
        for so in so_files:
            strings_list = self._extract_strings(so, min_len)
            filtered = _filter_interesting_strings(strings_list) if interesting_only else strings_list
            shown, info = cap_items(
                filtered,
                "raise min_len, set interesting_only=false to widen, or run search_strings over the extracted .so",
            )
            entry: dict = {
                "total_strings": len(strings_list),
                "shown": len(shown),
                "strings": shown,
            }
            if info["truncated"]:
                entry["truncated"] = True
                entry["hint"] = info["hint"]
            all_results[so.name] = entry

        out: dict = {
            "libs_analyzed": len(so_files),
            "interesting_only": interesting_only,
            "results": all_results,
        }
        if skipped:
            out["skipped"] = skipped
            out["note"] = (f"{len(skipped)} library entr{'y was' if len(skipped) == 1 else 'ies were'} "
                           "not analysed (see skipped)")
        return {"status": "ok", "tool": "native_strings", "output": out}

    def _extract_strings(self, so_path: Path, min_len: int) -> list[str]:
        """Run `strings` binary or fall back to pure-Python extraction."""
        if _check("strings"):
            try:
                proc = subprocess.run(
                    ["strings", f"-n{min_len}", str(so_path)],
                    capture_output=True, text=True, errors="replace", timeout=_TIMEOUT,
                           stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0:
                    return [s.strip() for s in (proc.stdout or "").splitlines() if s.strip()]
                # non-zero exit (bad -n value, unreadable input) must not pass off "" as 0 strings
            except Exception:  # noqa: BLE001
                pass

        # Pure-Python fallback (covers Windows where `strings` isn't on PATH)
        data = read_file_capped(so_path)
        printable = set(range(0x20, 0x7F)) | {0x09, 0x0A}
        current: list[int] = []
        found: list[str] = []
        for byte in data:
            if byte in printable:
                current.append(byte)
            else:
                if len(current) >= min_len:
                    found.append(bytes(current).decode("ascii", errors="ignore"))
                current = []
        if len(current) >= min_len:
            found.append(bytes(current).decode("ascii", errors="ignore"))
        return found

    # =========================================================================
    # Gap #1 — native_exports
    # =========================================================================

    def native_exports(self, args: dict) -> dict:
        """List exported symbols from a .so using readelf or nm.

        Falls back to pure ELF parsing for Windows compatibility.
        """
        so_path = args.get("so_path", "")
        apk_path = args.get("apk_path", "")
        abi = args.get("abi", "arm64-v8a")

        if so_path and not Path(so_path).is_file():
            return {"status": "error", "tool": "native_exports",
                    "error": f"so_path '{so_path}' not found or not a file"}
        if so_path and not _is_elf(Path(so_path)):
            # pass-6 F-96: a file that is not an ELF answered ok with 0 exports
            return {"status": "error", "tool": "native_exports",
                    "error": f"so_path '{so_path}' is not an ELF file (no \\x7fELF magic)"}
        so_files: list[Path] = []
        skipped: list[dict] = []
        if so_path:
            so_files = [Path(so_path)]
        elif apk_path:
            try:
                so_files = _extract_native_libs(apk_path, abi, skipped=skipped)
            except ApkExtractionError as exc:
                return {"status": "error", "tool": "native_exports",
                        "error": f"APK extraction failed: {exc}"}
        else:
            return {"status": "error", "tool": "native_exports",
                    "error": "Provide so_path or apk_path"}

        dup_counts: dict[str, int] = {}
        for so in so_files:
            dup_counts[so.name] = dup_counts.get(so.name, 0) + 1
        dup_names = sorted(n for n, c in dup_counts.items() if c > 1)
        if dup_names:
            return {"status": "error", "tool": "native_exports",
                    "error": ("duplicate library entry names would overwrite each other in exports: "
                              + ", ".join(dup_names[:10])),
                    "hint": "duplicate zip entries detected — run zip_test or zip_extract the entries explicitly"}

        all_results: dict[str, list[dict]] = {}
        not_elf: list[str] = []

        for so in so_files:
            if not _is_elf(so):
                # an APK's lib/ entry can be anything (pass 5 met a zip named libbs.so); "0 exports"
                # would claim an ELF without a dynamic symbol table
                not_elf.append(so.name)
                continue
            exports = self._get_exports(so)
            all_results[so.name] = exports

        total = sum(len(v) for v in all_results.values())
        out: dict = {
            "libs_analyzed": len(so_files) - len(not_elf),
            "total_exports": total,
            "exports": all_results,
        }
        cap = output_cap()
        if cap > 0 and total > cap:  # one cap for the whole answer, spent library by library
            shown: dict[str, list[dict]] = {}
            left = cap
            for lib, exports in all_results.items():
                shown[lib] = exports[:left]
                left -= len(shown[lib])
            out["exports"] = shown
            out["shown"] = cap
            out["truncated"] = True
            out["exports_per_lib"] = {lib: len(exports) for lib, exports in all_results.items()}
            out["hint"] = (f"{total - cap} more omitted. pass one library as so_path, or raise "
                           "ANDROID_RE_MCP_MAX_OUTPUT_LINES")
        if not_elf:
            out["not_elf"] = not_elf
        if skipped:
            out["skipped"] = skipped
            out["note"] = (f"{len(skipped)} library entr{'y was' if len(skipped) == 1 else 'ies were'} "
                           "not analysed (see skipped)")
        return {"status": "ok", "tool": "native_exports", "output": out}

    def _get_exports(self, so_path: Path) -> list[dict]:
        """Return exports via readelf → nm → pure ELF fallback."""
        # readelf first; when it fails or finds nothing, fall through —
        # a file without a dynamic symbol table yields [] everywhere anyway
        if _check("readelf"):
            try:
                proc = subprocess.run(
                    ["readelf", "--dyn-syms", "--wide", str(so_path)],
                    capture_output=True, text=True, errors="replace", timeout=_TIMEOUT,
                    stdin=subprocess.DEVNULL,
                )
                exports = self._parse_readelf(proc.stdout)
                if exports:
                    return exports
            except Exception:  # noqa: BLE001
                pass

        # Try nm (same {name, type, size, bind} shape as the readelf path)
        if _check("nm"):
            try:
                proc = subprocess.run(
                    ["nm", "--dynamic", "--defined-only", "-S", str(so_path)],
                    capture_output=True, text=True, errors="replace", timeout=_TIMEOUT,
                    stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0:
                    exports = self._parse_nm(proc.stdout)
                    if exports:
                        return exports
            except Exception:  # noqa: BLE001
                pass

        # Pure ELF fallback (normalized to the readelf {name, type, size, bind} shape)
        return [
            {"name": r["name"], "type": r["type"], "size": r["size"], "bind": r["bind"]}
            for r in self._parse_elf_exports(so_path)
        ]

    def _parse_readelf(self, output: str) -> list[dict]:
        """Parse `readelf -W --dyn-syms` rows: Num: Value Size Type Bind Vis Ndx Name.

        With -W the columns after split() are Type=3, Bind=4, Vis=5,
        Ndx=6, Name=7 (1.9.0/1.10.0 tested parts[4] — the Bind — against
        FUNC/OBJECT and returned nothing). Undefined symbols (Ndx UND)
        are imports, not exports. The name is stripped of readelf's
        `@VER`/`@@VER` display suffix to match the pure-Python parser's
        bare dynstr names.

        Two renderings shift the columns and have to be normalised first,
        or the name reads as the Ndx number and the symbol is lost:

        * a bracketed marker between Vis and Ndx — `[VARIANT_PCS]` on an
          AArch64 vector-PCS function — is dropped;
        * GNU readelf prints an OS/processor-specific type as
          `<OS specific>: 10` (three tokens) where llvm-readelf prints
          `IFUNC`; it is folded back to one token.

        IFUNC then counts as a function: an ifunc-dispatched export, common
        in optimised crypto, is exported like any other.
        """
        exports = []
        for raw_line in output.splitlines():
            line = _OS_SPECIFIC_TYPE.sub(
                lambda match: _ELF_OS_TYPES.get(match.group(1), "OSTYPE" + match.group(1)),
                raw_line,
            )
            parts = [part for part in line.split()
                     if not (part.startswith("[") and part.endswith("]"))]
            if len(parts) < 8 or not parts[0].rstrip(":").isdigit():
                continue
            sym_type, bind, ndx = parts[3], parts[4], parts[6]
            if sym_type not in ("FUNC", "OBJECT", "IFUNC") or ndx == "UND":
                continue
            name = parts[7].split("@")[0]
            if not name:
                continue
            exports.append({
                "name": name,
                "type": sym_type,
                "size": parts[2],
                "bind": bind,
            })
        return exports

    def _parse_nm(self, output: str) -> list[dict]:
        """Parse `nm -S --dynamic --defined-only` rows into the readelf shape.

        Columns are `<addr> <size> <code> <name>` (or `<addr> <code> <name>` when
        size is omitted). Non code/data symbol kinds (absolute `A`, etc.) are
        skipped, matching readelf's FUNC/OBJECT/IFUNC filter.
        """
        exports = []
        code_map = {
            "T": "FUNC", "W": "FUNC", "I": "IFUNC",
            "D": "OBJECT", "B": "OBJECT", "R": "OBJECT", "S": "OBJECT", "G": "OBJECT", "V": "OBJECT",
        }
        for line in output.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) == 4:
                _addr, raw_size, code, raw_name = parts
                try:
                    size = str(int(raw_size, 16))
                except ValueError:
                    size = "0"
            elif len(parts) == 3:
                _addr, code, raw_name = parts
                size = "0"
            else:
                continue
            if len(code) != 1:
                continue
            sym_type = code_map.get(code.upper())
            if sym_type is None:
                continue
            name = raw_name.split("@")[0]
            if not name:
                continue
            if code in ("W", "w", "V", "v"):
                bind = "WEAK"
            else:
                bind = "LOCAL" if code.islower() else "GLOBAL"
            exports.append({"name": name, "type": sym_type, "size": size, "bind": bind})
        return exports

    def _parse_elf_exports(self, so_path: Path) -> list[dict]:
        """Minimal ELF dynamic symbol table parser (pure Python; ELF32 and ELF64, either byte order).

        The last resort after readelf and nm, so it keeps no dependency and does not need section
        names. ELF32 was wrong twice (pass-2 F-35): the section-table fields were read from offsets
        48/50/52 instead of 46/48/50, and Elf32_Sym (name, value, size, info, other, shndx) was
        unpacked in the Elf64_Sym order (name, info, other, shndx, value, size), so every
        armeabi-v7a or x86 library exported nothing on a host without binutils.
        """
        try:
            data = read_file_capped(so_path)
        except Exception:  # noqa: BLE001
            return []

        if len(data) < 64 or data[:4] != b"\x7fELF":
            return []

        import struct

        is_64 = data[4] == 2  # EI_CLASS
        le = data[5] == 1     # EI_DATA little-endian

        endian = "<" if le else ">"

        if is_64:
            e_shoff, = struct.unpack_from(endian + "Q", data, 40)
            e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from(endian + "HHH", data, 58)
            sh_fmt = endian + "IIQQQQIIQQ"
            sym_fmt = endian + "IBBHQQ"  # Elf64_Sym: name, info, other, shndx, value, size
            sym_size = 24
        else:
            e_shoff, = struct.unpack_from(endian + "I", data, 32)
            e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from(endian + "HHH", data, 46)
            sh_fmt = endian + "IIIIIIIIII"
            sym_fmt = endian + "IIIBBH"  # Elf32_Sym: name, value, size, info, other, shndx
            sym_size = 16

        exports: list[dict] = []

        try:
            sections = []
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                sh = struct.unpack_from(sh_fmt, data, off)
                sections.append(sh)

            SHT_DYNSYM = 11
            SHT_STRTAB = 3
            # Section header fields (identical indices for ELF32 and ELF64):
            # [1] sh_type, [4] sh_offset, [5] sh_size, [6] sh_link.
            dynsym_section = next((sh for sh in sections if sh[1] == SHT_DYNSYM), None)

            # The names live in the string table the symbol table links to (sh_link),
            # not in whichever SHT_STRTAB happens to come first in the file.
            strtab_section = None
            if dynsym_section is not None and dynsym_section[6] < len(sections):
                linked = sections[dynsym_section[6]]
                if linked[1] == SHT_STRTAB:
                    strtab_section = linked
            if strtab_section is None:
                strtab_section = next((sh for sh in sections if sh[1] == SHT_STRTAB), None)
            strtab_data = b""
            if strtab_section is not None:
                strtab_data = data[strtab_section[4]: strtab_section[4] + strtab_section[5]]

            if dynsym_section:
                ds_off = dynsym_section[4]
                ds_sz = dynsym_section[5]
                count = ds_sz // sym_size
                for i in range(count):
                    sym = struct.unpack_from(sym_fmt, data, ds_off + i * sym_size)
                    if is_64:
                        name_off, st_info, _st_other, st_shndx, st_value, st_size = sym
                    else:
                        name_off, st_value, st_size, st_info, _st_other, st_shndx = sym
                    # Match the readelf path: imports are not exports, and
                    # only FUNC/OBJECT/IFUNC symbols are candidate exports.
                    if st_shndx == 0:
                        continue
                    sym_type = st_info & 0xF
                    # STT_OBJECT, STT_FUNC, STT_GNU_IFUNC
                    if sym_type not in (1, 2, 10):
                        continue
                    bind = st_info >> 4
                    if strtab_data and name_off < len(strtab_data):
                        end = strtab_data.index(b"\x00", name_off)
                        name = strtab_data[name_off:end].decode("utf-8", errors="ignore")
                        if name:
                            exports.append({
                                "name": name,
                                "type": {2: "FUNC", 10: "IFUNC"}.get(sym_type, "OBJECT"),
                                "size": str(st_size),
                                "bind": {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(
                                    bind, f"bind_{bind}"),
                                "address": st_value,
                            })
        except Exception:  # noqa: BLE001
            pass

        return exports

    # =========================================================================
    # Gap #1 — native_disasm
    # =========================================================================

    def native_disasm(self, args: dict) -> dict:
        """Disassemble a function or virtual address (VA) in a .so using radare2 (r2).

        Requires radare2 (`r2`) on PATH.
        """
        if not _check("r2"):
            return _missing("r2", "sudo apt install radare2  OR  brew install radare2")

        so_path = args.get("so_path", "")
        target = args.get("target", "")        # symbol name or 0x<hex> virtual address (VA)
        n_instructions = max(1, min(int(args.get("n_instructions", 32)), 2000))
        mode = args.get("mode", "asm")         # asm | graph | pseudocode

        if not so_path or not Path(so_path).is_file():
            return {"status": "error", "tool": "native_disasm",
                    "error": f"so_path '{so_path}' not found or not a file"}

        # radare2 treats ';' and '!' as command syntax, so only plain symbols and offsets get through.
        # The pattern is the guard's SYMBOL_PATTERN (kept in step by construction):
        # '@' is allowed only as a Ghidra-style '@plt' suffix, because radare2
        # uses '@'/'@@' as its own operators and a 'foo@@bar' target would run an iterator.
        if not re.fullmatch(SYMBOL_PATTERN, target):
            return {"status": "error", "tool": "native_disasm",
                    "error": "target must be a symbol name, an 0x virtual address (VA), or a symbol with an @plt suffix"}
        if target.startswith("0x"):
            seek = target
        elif target.endswith("@plt"):
            seek = f"sym.imp.{target.removesuffix('@plt')}"  # radare2's own name for a PLT stub
        else:
            seek = f"sym.{target}"

        if mode == "graph":
            r2_cmds = f"aaa; agf @ {seek}"
        elif mode == "pseudocode":
            r2_cmds = f"aaa; pdg @ {seek}"
        else:
            r2_cmds = f"aaa; pd {n_instructions} @ {seek};"

        def run_r2(commands: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                # -N: no user rc files; no colour codes in the text
                [find_cli("r2") or "r2", "-q", "-N", "-e", "scr.color=0", "-c", commands, str(so_path)],
                capture_output=True, text=True, errors="replace", timeout=_TIMEOUT_LONG,
                stdin=subprocess.DEVNULL,
            )

        try:
            note = None
            proc = run_r2(r2_cmds)
            if mode == "pseudocode" and not proc.stdout.strip() and "r2ghidra" in proc.stderr:
                proc = run_r2(f"aaa; pdc @ {seek}")
                note = ("radare2's own pdc output: the r2ghidra plugin, which gives better pseudocode, "
                        "is not installed (r2pm -ci r2ghidra)")
            text = proc.stdout
            # r2 exits 0 for a target it cannot resolve: an unknown symbol prints nothing, an
            # address outside the file prints rows of ff bytes.
            rows = [line for line in text.splitlines() if line.strip()]
            if not rows or all(line.split()[-1] in ("invalid", "unaligned") for line in rows):
                complaints = [line.strip() for line in proc.stderr.splitlines()
                              if line.startswith("ERROR") and "entrypoint" not in line]
                return {"status": "error", "tool": "native_disasm",
                        "error": f"r2 found no code at '{target}'"
                                 + (f" ({'; '.join(complaints)[:300]})" if complaints else ""),
                        "hint": "list the symbols with native_exports; an import is imp.<name>, and an "
                                "unnamed function needs its 0x address"}

            output = {"so_path": so_path, "target": target, "mode": mode, "disassembly": text}
            if note:
                output["note"] = note
            return {"status": "ok", "tool": "native_disasm", "output": output}
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "native_disasm",
                    "error": "r2 timed out after 300s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "native_disasm", "error": str(exc)}

    # =========================================================================
    # Gap #8 — il2cpp_dump
    # =========================================================================

    def il2cpp_dump(self, args: dict) -> dict:
        """Run Il2CppDumper on a Unity IL2CPP APK.

        Extracts `global-metadata.dat` and `libil2cpp.so` from the APK,
        then runs Il2CppDumper to recover a `dump.cs` symbol file. Success means this
        run wrote a NEW `dump.cs`: Il2CppDumper catches its own errors and can exit 0 after
        failing, and exits non-zero after succeeding when its config asks for a key press with
        stdin closed, so the exit code is reported but is not the verdict.

        Requires a .NET 8 runtime and Il2CppDumper from https://github.com/c01ns/Il2CppDumper
        """
        apk_path = args.get("apk_path", "")
        abi = args.get("abi", "arm64-v8a")
        output_dir = args.get("output_dir", "")

        if not apk_path or not Path(apk_path).exists():
            return {"status": "error", "tool": "il2cpp_dump",
                    "error": f"apk_path '{apk_path}' not found"}

        command, problem = _il2cpp_dumper_command()
        if problem is not None:
            return problem

        # One folder per APK by default: the old shared <apk dir>/il2cpp_out let a
        # second APK in the same directory find (and report) the first one's dump.cs.
        # Absolute, because the dumper runs with out_dir as its cwd: a relative path
        # was resolved a second time inside it and the dumper never found its inputs.
        out_dir = (Path(output_dir) if output_dir
                   else Path(apk_path).parent / "il2cpp_out" / artifact_key(apk_path)).resolve()
        # 1.10.0 extracted straight into out_dir: a failed extraction left a
        # STALE global-metadata.dat next to the new .so and the dump paired
        # them. Stage both in a UNIQUE per-call directory, move only when both
        # landed, and clean only this call's staging on every exit path (R7-15).
        import tempfile

        staging: Path | None = None
        metadata_path = out_dir / "global-metadata.dat"
        il2cpp_so_path = out_dir / f"libil2cpp_{abi}.so"

        try:
            try:
                out_dir.parent.mkdir(parents=True, exist_ok=True)
                staging = Path(tempfile.mkdtemp(prefix=f"{out_dir.name}.staging-", dir=str(out_dir.parent)))
            except OSError as exc:
                return {"status": "error", "tool": "il2cpp_dump",
                        "error": f"cannot create staging dir beside {out_dir}: {exc}"}
            staged_metadata = staging / "global-metadata.dat"
            staged_so = staging / f"libil2cpp_{abi}.so"
            try:
                with open_apk(apk_path) as zf:
                    picked, ambiguity = _pick_il2cpp_entries(zf.namelist(), abi)
                    if ambiguity:
                        return {"status": "error", "tool": "il2cpp_dump",
                                "error": f"cannot choose the IL2CPP inputs: {ambiguity}"}
                    if picked["metadata"] is None:
                        return {"status": "error", "tool": "il2cpp_dump",
                                "error": "global-metadata.dat not found in APK. Is this a Unity IL2CPP app?"}
                    if picked["lib"] is None:
                        return {"status": "error", "tool": "il2cpp_dump",
                                "error": f"libil2cpp.so for abi={abi} not found in APK."}
                    cap = entry_cap_mb()
                    for key, target in (("metadata", staged_metadata), ("lib", staged_so)):
                        data, why = read_entry_ex(zf, zf.getinfo(picked[key]), cap)
                        if data is None:
                            return {"status": "error", "tool": "il2cpp_dump",
                                    "error": f"'{picked[key]}' is {skip_reason_text(why, cap)}"}
                        target.write_bytes(data)
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "tool": "il2cpp_dump",
                        "error": f"APK extraction failed: {exc}"}

            try:
                out_dir.mkdir(parents=True, exist_ok=True)
                shutil.move(str(staged_metadata), str(metadata_path))
                shutil.move(str(staged_so), str(il2cpp_so_path))
            except OSError as exc:
                return {"status": "error", "tool": "il2cpp_dump",
                        "error": f"cannot move staged IL2CPP inputs into {out_dir}: {exc}"}
        finally:
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)

        # What was already in the folder (an explicit output_dir can hold an older
        # dump.cs): only a file this run creates or rewrites counts.
        before = snapshot_dir(out_dir)
        # Il2CppDumper v108.0 targets net8.0; let a newer installed runtime run it.
        env = dict(os.environ)
        env.setdefault("DOTNET_ROLL_FORWARD", "Major")

        try:
            proc = subprocess.run(
                [*command, str(il2cpp_so_path), str(metadata_path), str(out_dir)],
                capture_output=True, text=True, errors="replace",
                cwd=str(out_dir), env=env,
                timeout=_TIMEOUT_LONG,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "il2cpp_dump",
                    "error": "Il2CppDumper timed out after 300s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "il2cpp_dump", "error": str(exc)}

        dump_cs = out_dir / "dump.cs"
        script_json = out_dir / "script.json"
        fresh_dump = dump_cs.is_file() and is_fresh(dump_cs, before)
        output = {
            "output_dir": str(out_dir),
            "dump_cs": str(dump_cs) if fresh_dump else None,
            "script_json": str(script_json) if script_json.is_file() and is_fresh(script_json, before) else None,
            "returncode": proc.returncode,
            "raw": proc.stdout[-2000:] if proc.stdout else (proc.stderr or "")[-2000:],
            "note": (
                "dump.cs contains class/method names. "
                "Use with Ghidra Il2CppDumper script for full analysis."
            ),
        }
        if not fresh_dump:
            stale = " (a dump.cs from an earlier run is in the folder and was not used)" if dump_cs.is_file() else ""
            return {
                "status": "error", "tool": "il2cpp_dump", "output": output,
                "error": (f"Il2CppDumper exited {proc.returncode} without writing a new dump.cs{stale}; "
                          "see output.raw for its messages"),
            }
        if proc.returncode != 0:
            output["warning"] = (
                f"Il2CppDumper exited {proc.returncode} after writing dump.cs (its config.json can "
                "ask for a key press, which fails with stdin closed); the dump itself is fresh")
        return {"status": "ok", "tool": "il2cpp_dump", "output": output}
