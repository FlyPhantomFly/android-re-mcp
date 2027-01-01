"""
handlers/apkscan.py — shared zero-dependency APK byte scanning.

The machinery behind the ports of the npm server's ``strings(1)``-based
scans (``patterns.ts``'s ``scanText``/``renderResults`` plus the zip
guards of ``shared/zip.ts``): printable-string extraction (what
``strings -a -n 8`` yields), capped zip opening/entry reads
(``ANDROID_RE_MCP_MAX_FILE_MB`` / ``ANDROID_RE_MCP_MAX_ENTRY_MB``,
``0`` disables), and a pattern scanner that — like npm's ``scanText``
— records only patterns with at least one match (an empty entry would
make a diff report "no changes").

Pattern *tables* live with the tools that use them (``apkdiff._SECRET_
PATTERNS``, ``googleservices._GOOGLE_PATTERNS``); everything
source-agnostic lives here.
"""

from __future__ import annotations

import copy
import os
import re
import struct
import shutil
import zipfile
from pathlib import Path

_MB = 1024 * 1024

FILE_CAP_ENV = "ANDROID_RE_MCP_MAX_FILE_MB"
DEFAULT_FILE_CAP_MB = 2048

ENTRY_CAP_ENV = "ANDROID_RE_MCP_MAX_ENTRY_MB"
DEFAULT_ENTRY_CAP_MB = 256

DEFAULT_TEXT_EXTS = (".json", ".xml", ".txt", ".properties", ".yaml", ".yml", ".plist")
DEX_ENTRY_RX = re.compile(r"^classes\d*\.dex$")


class PayloadTooLarge(ValueError):
    """Raised when an input or entry exceeds the configured size caps."""


def _env_max_mb(name: str, fallback: int) -> int:
    """Integer MB from env; ``0`` disables; anything else falls back."""
    raw = os.environ.get(name, "")
    try:
        parsed = int(raw)
    except ValueError:
        return fallback
    return parsed if parsed >= 0 else fallback


def _open_zip(path: str) -> zipfile.ZipFile:
    """Open an APK under ANDROID_RE_MCP_MAX_FILE_MB (0 disables)."""
    cap = _env_max_mb(FILE_CAP_ENV, DEFAULT_FILE_CAP_MB)
    if cap:
        size = Path(path).stat().st_size
        if size > cap * _MB:
            raise PayloadTooLarge(
                f"input file is {size / _MB:.1f} MB, above the {cap} MB cap "
                f"(raise {FILE_CAP_ENV}, or set it to 0 to disable the cap)"
            )
    try:
        return ApkZip(path)
    except NotImplementedError as exc:
        # CPython refuses a "version needed to extract" above 6.3 while
        # reading the central directory; Android ignores that field and
        # hostile APKs set it on purpose. Translate so handlers answer
        # instead of crashing on a raw stdlib exception.
        raise zipfile.BadZipFile(
            f"cannot open {path} as a zip archive: {exc} "
            "(Python's zipfile refuses that 'version needed to extract'; "
            "Android ignores the field — treat the archive as untrusted)"
        ) from exc
    except zipfile.BadZipFile as exc:
        raise zipfile.BadZipFile(f"cannot open {path} as a zip archive: {exc}") from exc


class ApkZip(zipfile.ZipFile):
    """A zip read the way Android reads an APK: the encryption flag (bit 0) does not stop a read (pass-4 F-74).

    Packers set the flag on entries they never encrypted. Android's libziparchive ignores it and installs and runs
    the app, while zipfile refuses the entry ("password required"), so every tool that read lib/, assets/ or the
    dexes through zipfile skipped them and answered ok with nothing found. Here the flag is cleared on a copy of the
    entry's ZipInfo before reading; an entry that is really encrypted reads as garbage or fails its CRC, as it
    would on the device. zip_test still reports the flag (zipstruct reads the raw headers).
    """

    def open(self, name, mode="r", pwd=None, *, force_zip64=False):
        if mode == "r":
            info = name if isinstance(name, zipfile.ZipInfo) else self.getinfo(name)
            if info.flag_bits & 0x1:
                info = copy.copy(info)
                info.flag_bits &= ~0x1
            name = info
        return super().open(name, mode, pwd=pwd, force_zip64=force_zip64)


class UnsupportedZip(zipfile.BadZipFile, NotImplementedError):
    """A tampered "version needed to extract": zipfile raises a bare NotImplementedError, which callers that
    handle BadZipFile would let through."""


def open_apk(path) -> ApkZip:
    """Open an APK for reading with ApkZip."""
    try:
        return ApkZip(path)
    except NotImplementedError as exc:
        raise UnsupportedZip(str(exc)) from exc


def clear_encryption_flags(src, dst) -> bool:
    """Copy *src* to *dst* without its entries' encryption flags, for a reader that refuses them (Java's zip code).

    False, and no copy, when no entry carries the flag or the file is not a readable zip. Only the flag bits
    change, so a really encrypted entry still fails to decompress.
    """
    try:
        with open_apk(src) as zf:
            if not any(info.flag_bits & 0x1 for info in zf.infolist()):
                return False
            flag_offsets = [info.header_offset + 6 for info in zf.infolist() if info.flag_bits & 0x1]
            position, count = zf.start_dir, len(zf.infolist())
    except (OSError, zipfile.BadZipFile):
        return False
    shutil.copyfile(src, dst)
    with open(dst, "r+b") as fh:
        for _ in range(count):
            fh.seek(position)
            record = fh.read(46)
            if record[:4] != b"PK\x01\x02":
                break
            flag_offsets.append(position + 8)
            position += 46 + sum(struct.unpack("<HHH", record[28:34]))
        for offset in flag_offsets:
            fh.seek(offset)
            flags = fh.read(1)
            fh.seek(offset)
            fh.write(bytes([flags[0] & ~0x1]))
    return True


def read_entry_ex(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap_mb: int
) -> tuple[bytes | None, str | None]:
    """One entry under *cap_mb* MB (0 disables): ``(data, None)`` or ``(None, reason)``.

    The reason is ``over_cap``, ``corrupt`` (bad CRC, damaged deflate stream or
    header), ``encrypted`` or ``unsupported`` (compression method). Hostile
    APKs plant unreadable entries on purpose, so a caller that skips one must be
    able to say why (pass-2 F-34: a bad CRC used to be reported as "above the cap").
    """
    if entry_over_cap(info, cap_mb):
        return None, "over_cap"
    try:
        return zf.read(info), None
    except NotImplementedError:
        return None, "unsupported"
    except RuntimeError as exc:  # zipfile signals an encrypted entry this way
        text = str(exc).lower()
        return None, "encrypted" if ("encrypted" in text or "password" in text) else "corrupt"
    except Exception:  # noqa: BLE001 — BadZipFile (CRC/header), zlib.error, EOFError, OSError
        return None, "corrupt"


def skip_reason_text(reason: str | None, cap_mb: int | None = None) -> str:
    """Words for a :func:`read_entry_ex` reason, for notes and error strings."""
    if reason == "over_cap":
        return f"above the {cap_mb} MB per-entry cap" if cap_mb else "above the per-entry cap"
    return {
        "corrupt": "unreadable (corrupt entry: bad CRC or damaged data)",
        "encrypted": "unreadable (encrypted entry)",
        "unsupported": "unreadable (unsupported compression method)",
    }.get(reason or "", "unreadable")


def _read_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap_mb: int) -> bytes | None:
    """One entry under *cap_mb* MB (0 disables); None = skip (see read_entry_ex for why)."""
    return read_entry_ex(zf, info, cap_mb)[0]


def sha256_file(path) -> str:
    """SHA-256 in 1 MB chunks — never holds the whole file (R7-12)."""
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_MB)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def read_file_capped(path) -> bytes:
    """Whole-file read under ANDROID_RE_MCP_MAX_FILE_MB (R7-12); raises
    PayloadTooLarge over the cap — same rule as opening an archive."""
    p = Path(path)
    cap = _env_max_mb(FILE_CAP_ENV, DEFAULT_FILE_CAP_MB)
    if cap:
        size = p.stat().st_size
        if size > cap * _MB:
            raise PayloadTooLarge(
                f"file is {size / _MB:.1f} MB, above the {cap} MB cap "
                f"(raise {FILE_CAP_ENV}, or set it to 0 to disable the cap)")
    return p.read_bytes()


def entry_cap_mb() -> int:
    """The per-entry cap in MB (ANDROID_RE_MCP_MAX_ENTRY_MB; 0 disables)."""
    return _env_max_mb(ENTRY_CAP_ENV, DEFAULT_ENTRY_CAP_MB)


def entry_over_cap(info: zipfile.ZipInfo, cap_mb: int) -> bool:
    """True when the entry exceeds *cap_mb* MB (0 disables the cap)."""
    return bool(cap_mb) and (info.file_size > cap_mb * _MB or info.compress_size > cap_mb * _MB)


def _printable_strings(data: bytes, min_len: int = 8) -> str:
    """The printable-ASCII runs of *data* (what ``strings -a -n 8`` yields)."""
    rx = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    return "\n".join(m.group(0).decode("ascii", "ignore") for m in rx.finditer(data))


def _printable_strings_utf16le(data: bytes, min_len: int = 8) -> str:
    """The printable-ASCII runs of *data* stored as UTF-16LE (what ``strings -a -el -n 8`` yields).

    A resources.arsc string pool is UTF-16 unless its UTF-8 flag is set (aapt v1 wrote UTF-16)."""
    rx = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    return "\n".join(m.group(0).decode("utf-16-le", "ignore") for m in rx.finditer(data))


def scan_text(
    text: str,
    patterns: list[tuple[str, re.Pattern[str], str]],
) -> dict[str, dict]:
    """One text over one ``(name, regex, risk)`` pattern set.

    Like the npm ``scanText``: matches are deduplicated per pattern and
    only patterns with at least one match are recorded.
    """
    results: dict[str, dict] = {}
    for name, rx, risk in patterns:
        matches: list[str] = []
        seen: set[str] = set()
        for match in rx.finditer(text):
            value = (match.group(1) if match.lastindex else match.group(0)).strip()
            if value and value not in seen:
                seen.add(value)
                matches.append(value)
        if matches:
            results[name] = {"risk": risk, "matches": matches}
    return results


def scan_zip(
    zf: zipfile.ZipFile,
    patterns: list[tuple[str, re.Pattern[str], str]],
    entry_cap: int,
    notes: list[str],
    *,
    dex: bool = True,
    arsc: bool = True,
    text_assets: bool = True,
) -> dict[str, dict]:
    """Scan an APK's zip sources for *patterns*, merging results across sources.

    Sources: ``classes*.dex`` + ``resources.arsc`` as printable strings
    (the npm ``collectRawApkSecrets`` behaviour) and, optionally,
    in-zip text assets under ``assets/``. Deduplication spans sources;
    over-cap entries are skipped with a note.
    """
    merged: dict[str, dict] = {}

    def absorb(part: dict[str, dict]) -> None:
        for name, entry in part.items():
            got = merged.get(name)
            if got is None:
                merged[name] = entry
                continue
            known = set(got["matches"])
            for value in entry["matches"]:
                if value not in known:
                    known.add(value)
                    got["matches"].append(value)

    for info in zf.infolist():
        name = info.filename
        if (dex and DEX_ENTRY_RX.match(name)) or (arsc and name == "resources.arsc"):
            data, why = read_entry_ex(zf, info, entry_cap)
            if data is None:
                notes.append(f"skipped: '{name}' {skip_reason_text(why)}")
                continue
            absorb(scan_text(_printable_strings(data), patterns))
        elif text_assets and name.startswith("assets/") and name.endswith(DEFAULT_TEXT_EXTS):
            data, why = read_entry_ex(zf, info, entry_cap)
            if data is None:
                notes.append(f"skipped: '{name}' {skip_reason_text(why)}")
                continue
            absorb(scan_text(data.decode("utf-8", "ignore"), patterns))
    return merged


# ── 16 KB page alignment of native libraries in the zip (GAP-23) ─────────

PAGE_16K = 16384
_ABIS_64 = ("arm64-v8a", "x86_64")
_ALIGN_EXTRA_ID = b"\x35\xd9"  # the extra-field id zipalign uses for its padding


def is_native_lib(name: str) -> bool:
    parts = name.split("/")
    return len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so")


def native_lib_alignment(zf: zipfile.ZipFile) -> dict:
    """Where each lib/<abi>/*.so entry's data starts, and whether a stored 64-bit one is 16 KB-aligned.

    Android maps a stored (uncompressed) library straight out of the APK, so on a 16 KB-page device its data
    must start on a 16 KB boundary; a compressed library is extracted at install instead (extractNativeLibs).
    32-bit ABIs are listed but exempt: 16 KB-page devices run 64-bit code only.
    """
    rows: list[dict] = []
    fp = zf.fp
    for info in zf.infolist():
        if not is_native_lib(info.filename):
            continue
        abi = info.filename.split("/")[1]
        row: dict = {"entry": info.filename, "abi": abi, "stored": info.compress_type == zipfile.ZIP_STORED}
        if row["stored"] and fp is not None:
            try:
                fp.seek(info.header_offset)
                header = fp.read(30)
                if len(header) == 30 and header[:4] == b"PK\x03\x04":
                    name_len, extra_len = struct.unpack("<HH", header[26:30])
                    offset = info.header_offset + 30 + name_len + extra_len
                    row["data_offset"] = offset
                    row["aligned_16k"] = offset % PAGE_16K == 0
            except (OSError, ValueError):
                row["note"] = "local header unreadable"
        if abi not in _ABIS_64:
            row["exempt"] = True
        rows.append(row)
    misaligned = [r["entry"] for r in rows if r.get("aligned_16k") is False and not r.get("exempt")]
    return {"libraries": rows, "stored_64bit": sum(1 for r in rows if r["stored"] and not r.get("exempt")),
            "misaligned_16k": misaligned}


def alignment_extra(header_offset: int, name: str, align: int, extra: bytes = b"") -> bytes:
    """The extra field that puts a stored entry's data on an *align* boundary when its local header starts
    at *header_offset* (zipfile writes the extra into the local header as given)."""
    start = header_offset + 30 + len(name.encode("utf-8")) + len(extra)
    pad = (-start) % align
    if pad == 0:
        return extra
    while pad < 4:
        pad += align  # the padding field needs its own 4-byte header
    return extra + _ALIGN_EXTRA_ID + (pad - 4).to_bytes(2, "little") + b"\0" * (pad - 4)


def so_alignment_extra(header_offset: int, name: str, extra: bytes = b"") -> bytes:
    """alignment_extra at 16 KB for a lib/<abi>/*.so entry; other entries keep *extra*."""
    return alignment_extra(header_offset, name, PAGE_16K, extra) if is_native_lib(name) else extra


def align_zip_16k(src: str, dst: str) -> None:
    """What zipalign -P 16 4 does, in Python: every stored entry's data on a 4-byte boundary and every stored
    lib/<abi>/*.so on a 16 KB one, entry order and contents unchanged (compressed entries are re-deflated)."""
    cap = entry_cap_mb()
    with open_apk(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            data, why = read_entry_ex(zin, info, cap)
            if data is None:
                raise ValueError(f"{info.filename} is {skip_reason_text(why, cap)}")
            out = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            out.compress_type = info.compress_type
            out.external_attr = info.external_attr
            out.create_system = info.create_system
            if info.compress_type == zipfile.ZIP_STORED:
                offset = zout.fp.tell()
                out.extra = (so_alignment_extra(offset, info.filename) if is_native_lib(info.filename)
                             else alignment_extra(offset, info.filename, 4))
            zout.writestr(out, data)
