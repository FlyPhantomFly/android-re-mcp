"""
handlers/zipstruct.py — stdlib zip-structure inspection beyond CRCs.

Reads what ``zipfile`` refuses to interpret: raw local-file headers at the
central directory's offsets, so APKEditor-style parser hostility becomes
visible without any Java:

- fake encryption: the general-purpose bit 0 is set, but the stored/deflate
  data is plainly readable (``p -confuse-zip`` sets the bit without
  encrypting anything — Python's zipfile then refuses to read a plain file),
- APKEditor marker paths (``classes.dex/``, ``AndroidManifest.xml/``
  prefixes) that make ``Util.isProtected`` refuse the whole file,
- path aliases: backslashes, ``..`` components, empty components / repeated
  slashes, and names that collide once normalized,
- local-vs-central header mismatches and central offsets that do not point
  at a local header signature.

Proof discipline: an entry is only called fake when the bytes prove it —
a complete raw deflate stream that reaches end-of-stream with matching
length and CRC-32, or stored data that starts with a known APK payload magic
(a real ZipCrypto-encrypted entry is random ciphertext after 12 keystream
bytes and matches neither). Entries that cannot be proven stay unclaimed.
"""

from __future__ import annotations

import posixpath
import struct
import zipfile
from pathlib import Path
from typing import Any

MARKER_PREFIXES = ("classes.dex/", "AndroidManifest.xml/")

# Payload magics used to prove stored "encrypted" entries are plain.
_KNOWN_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"dex\n", "dex"),
    (b"\x03\x00\x08\x00", "binary XML (AXML)"),
    (b"\x02\x00\x0c\x00", "resources.arsc"),
    (b"\x89PNG", "PNG"),
    (b"\x7fELF", "ELF"),
    (b"PK\x03\x04", "nested zip"),
    (b"<?xml", "plain-text XML"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"RIFF", "RIFF (webp/wav)"),
)

_LOCAL_SIG = b"PK\x03\x04"
_DATA_READ_CAP = 4 * 1024 * 1024  # per-entry cap for the fake-encryption proof
_ANOMALY_ENTRIES_SHOWN = 20


def _local_header(fh, header_offset: int) -> tuple[int, int, int, int] | None:
    """Parse a local-file header. Returns (flags, method, data_offset, csize)
    or None when the offset does not point at a local header signature."""
    fh.seek(header_offset)
    head = fh.read(30)
    if len(head) < 30 or head[:4] != _LOCAL_SIG:
        return None
    flags, method = struct.unpack_from("<HH", head, 6)
    csize = struct.unpack_from("<I", head, 18)[0]
    nlen, elen = struct.unpack_from("<HH", head, 26)
    return flags, method, header_offset + 30 + nlen + elen, csize


def _entry_data(fh, data_offset: int, size: int) -> bytes:
    fh.seek(data_offset)
    return fh.read(min(size, _DATA_READ_CAP))


def fake_encryption(path: str | Path) -> dict[str, Any]:
    """Entries whose bit 0 is set but whose bytes prove they are plain."""
    proven: list[dict[str, Any]] = []
    try:
        with open(path, "rb") as fh, zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if not info.flag_bits & 0x1:
                    continue
                if info.compress_type == 99:  # AES: real encryption, no claim
                    continue
                local = _local_header(fh, info.header_offset)
                if local is None:
                    continue
                _lflags, method, data_offset, csize = local
                if csize == 0 or csize != info.compress_size:
                    continue  # data descriptors / odd sizes: no proof
                data = _entry_data(fh, data_offset, csize)
                if method == zipfile.ZIP_DEFLATED:
                    # Real ZipCrypto ciphertext can start with a valid-looking partial
                    # deflate prefix (0.5% of random streams yield 1+ bytes before
                    # failing). Only a COMPLETE stream reaching EOF with exact length
                    # and CRC-32 match proves plain data.
                    import zlib

                    if csize > _DATA_READ_CAP or not (0 < info.file_size <= _DATA_READ_CAP):
                        continue
                    try:
                        dec = zlib.decompressobj(-15)
                        out = dec.decompress(data, info.file_size + 1) + dec.flush()
                    except Exception:  # noqa: BLE001 — random bytes: inflate fails
                        continue
                    if not (dec.eof and not dec.unused_data and len(out) == info.file_size
                            and (zlib.crc32(out) & 0xFFFFFFFF) == info.CRC):
                        continue
                    proven.append({"name": info.filename, "method": "deflate",
                                   "evidence": f"complete raw deflate stream decompresses without a "
                                               f"password to {len(out)} bytes with matching CRC-32"})
                elif method == zipfile.ZIP_STORED:
                    hit = next(((kind, magic) for magic, kind in _KNOWN_MAGICS
                                if data.startswith(magic)), None)
                    if hit is None:
                        continue
                    proven.append({"name": info.filename, "method": "stored",
                                   "evidence": f"stored data starts with the {hit[0]} magic "
                                               "— no ZipCrypto header"})
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError):
        return {"count": 0, "entries": [], "evidence": None}
    if not proven:
        return {"count": 0, "entries": [], "evidence": None}
    names = [p["name"] for p in proven]
    return {
        "count": len(proven),
        "entries": names[:_ANOMALY_ENTRIES_SHOWN],
        "evidence": ("general-purpose bit 0 set, but the data is plain — "
                     "APKEditor-style fake encryption"),
        "proofs": proven[:_ANOMALY_ENTRIES_SHOWN],
    }





def path_anomalies(names: list[str]) -> list[dict[str, Any]]:
    """Structurally suspicious entry names, grouped by code."""
    anomalies: list[dict[str, Any]] = []

    markers = [n for n in names if any(n.startswith(p) for p in MARKER_PREFIXES)]
    if markers:
        anomalies.append({
            "code": "APKEDITOR_MARKER_PATH", "count": len(markers),
            "entries": markers[:_ANOMALY_ENTRIES_SHOWN],
            "evidence": "classes.dex/ / AndroidManifest.xml/ prefixed entries — "
                        "APKEditor's own tools refuse this file (Util.isProtected)",
        })

    backslash = [n for n in names if "\\" in n]
    if backslash:
        anomalies.append({
            "code": "PATH_ALIAS_BACKSLASH", "count": len(backslash),
            "entries": backslash[:_ANOMALY_ENTRIES_SHOWN],
            "evidence": "entry names contain backslashes (Windows-style aliasing)",
        })

    dotdot = [n for n in names if ".." in n.replace("\\", "/").split("/")]
    if dotdot:
        anomalies.append({
            "code": "PATH_DOTDOT", "count": len(dotdot),
            "entries": dotdot[:_ANOMALY_ENTRIES_SHOWN],
            "evidence": "entry names contain .. components",
        })

    slashes = [n for n in names if "//" in n or n.startswith("/")]
    if slashes:
        anomalies.append({
            "code": "PATH_EMPTY_COMPONENT", "count": len(slashes),
            "entries": slashes[:_ANOMALY_ENTRIES_SHOWN],
            "evidence": "empty path components (repeated or leading slashes)",
        })

    seen: dict[str, str] = {}
    collisions = []
    for n in names:
        key = posixpath.normpath(n).replace("\\", "/")
        if key in seen and seen[key] != n:
            collisions.append(n)
        seen.setdefault(key, n)
    if collisions:
        anomalies.append({
            "code": "PATH_COLLISION", "count": len(collisions),
            "entries": collisions[:_ANOMALY_ENTRIES_SHOWN],
            "evidence": "distinct names that collide once separators normalize "
                        "(case-variant names are legal in real APKs and not flagged)",
        })
    return anomalies


def header_anomalies(path: str | Path) -> list[dict[str, Any]]:
    """Local-vs-central mismatches and central offsets that miss a local header."""
    anomalies: list[dict[str, Any]] = []
    try:
        with open(path, "rb") as fh, zipfile.ZipFile(path) as z:
            mismatch: list[str] = []
            bad_offset: list[str] = []
            for info in z.infolist():
                local = _local_header(fh, info.header_offset)
                if local is None:
                    bad_offset.append(info.filename)
                    continue
                lflags, lmethod, _off, _csize = local
                if lflags != info.flag_bits or lmethod != info.compress_type:
                    mismatch.append(info.filename)
            if mismatch:
                anomalies.append({
                    "code": "LOCAL_CENTRAL_MISMATCH", "count": len(mismatch),
                    "entries": mismatch[:_ANOMALY_ENTRIES_SHOWN],
                    "evidence": "local header flags/method differ from the central directory",
                })
            if bad_offset:
                anomalies.append({
                    "code": "BAD_LOCAL_OFFSET", "count": len(bad_offset),
                    "entries": bad_offset[:_ANOMALY_ENTRIES_SHOWN],
                    "evidence": "central-directory offset does not point at a local header "
                                "signature",
                })
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError):
        return []
    return anomalies


def inspect(path: str | Path) -> dict[str, Any]:
    """One call for zip_test / apk_build_check: never raises."""
    names: list[str] = []
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError) as exc:
        return {"anomalies": [], "fake_encryption": {"count": 0, "entries": [],
                                                     "evidence": None},
                "errors": [f"not readable as a zip: {exc}"]}
    return {
        "anomalies": path_anomalies(names) + header_anomalies(path),
        "fake_encryption": fake_encryption(path),
        "errors": [],
    }


def apkeditor_markers(names: list[str]) -> dict[str, Any]:
    """Cheap Util.isProtected pre-flight (no jar, no headers): marker paths."""
    markers = [n for n in names if any(n.startswith(p) for p in MARKER_PREFIXES)]
    return {"protected": bool(markers), "marker_paths": markers[:_ANOMALY_ENTRIES_SHOWN],
            "count": len(markers)}
