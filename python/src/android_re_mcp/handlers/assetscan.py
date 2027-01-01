"""asset_scan (GAP-17): what sits in an APK's assets/, res/raw/ and odd top-level files.

Per entry: size, compression, Shannon entropy over a bounded prefix of the entry's content, the file type from its
magic, magics of other formats found inside it by a bounded scan, and a list of likely encrypted payloads (high
entropy, large, no known magic). Packers keep their real dex or native code in such files. Nothing is written to
disk: every read streams from the zip and stops at a cap.
"""
from __future__ import annotations

import math
import zipfile

SCAN_BYTES = 1 << 20        # entropy and the embedded-magic scan read at most this much of each entry
MAX_ENTRIES = 5000
MAX_EMBEDDED = 8            # embedded magic hits kept per entry
ENCRYPTED_ENTROPY = 7.9     # bits per byte
ENCRYPTED_MIN_SIZE = 64 * 1024

# (label, kind, test) with test(head) -> bool; kind "media" marks formats whose compressed bodies look random
_MAGICS: list[tuple[str, str, object]] = [
    ("dex", "code", lambda h: h[:4] == b"dex\n"),
    ("cdex", "code", lambda h: h[:4] == b"cdex"),
    ("elf", "code", lambda h: h[:4] == b"\x7fELF"),
    ("oat/vdex", "code", lambda h: h[:4] in (b"vdex", b"oat\n")),
    ("hermes bytecode", "code", lambda h: h[:8] == bytes.fromhex("c61fbc03c103191f")),
    ("lua bytecode", "code", lambda h: h[:4] == b"\x1bLua"),
    ("zip/jar/apk", "archive", lambda h: h[:4] in (b"PK\x03\x04", b"PK\x05\x06")),
    ("split zip part", "archive", lambda h: h[:4] == b"PK\x07\x08"),
    ("tflite model", "data", lambda h: h[4:8] == b"TFL3"),
    ("sqlite", "data", lambda h: h[:16] == b"SQLite format 3\x00"),
    ("gzip", "archive", lambda h: h[:2] == b"\x1f\x8b"),
    ("xz", "archive", lambda h: h[:6] == b"\xfd7zXZ\x00"),
    ("7z", "archive", lambda h: h[:6] == b"7z\xbc\xaf\x27\x1c"),
    ("bzip2", "archive", lambda h: h[:3] == b"BZh"),
    ("zstd", "archive", lambda h: h[:4] == b"\x28\xb5\x2f\xfd"),
    ("lz4", "archive", lambda h: h[:4] == b"\x04\x22\x4d\x18"),
    ("tar", "archive", lambda h: h[257:262] == b"ustar"),
    ("png", "media", lambda h: h[:8] == b"\x89PNG\r\n\x1a\n"),
    ("jpeg", "media", lambda h: h[:3] == b"\xff\xd8\xff"),
    ("gif", "media", lambda h: h[:4] == b"GIF8"),
    ("webp", "media", lambda h: h[:4] == b"RIFF" and h[8:12] == b"WEBP"),
    ("wav", "media", lambda h: h[:4] == b"RIFF" and h[8:12] == b"WAVE"),
    ("ogg", "media", lambda h: h[:4] == b"OggS"),
    ("mp3", "media", lambda h: h[:3] == b"ID3" or h[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")),
    ("mp4/m4a", "media", lambda h: h[4:8] == b"ftyp"),
    ("flac", "media", lambda h: h[:4] == b"fLaC"),
    ("ttf/otf font", "media", lambda h: h[:4] in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"wOFF", b"wOF2")),
    ("godot texture", "media", lambda h: h[:4] in (b"GST2", b"GDST")),
    ("godot resource", "archive", lambda h: h[:4] in (b"RSCC", b"RSRC", b"GDPC")),
    ("unity bundle", "archive", lambda h: h[:7] in (b"UnityFS", b"UnityWe", b"UnityRa")),
    ("android binary xml", "data", lambda h: h[:4] == b"\x03\x00\x08\x00"),
    ("pdf", "data", lambda h: h[:5] == b"%PDF-"),
]

# magics searched for inside an entry (offset > 0): formats a packer hides in a blob
_EMBEDDED = [(b"dex\n03", "dex"), (b"cdex0", "cdex"), (b"\x7fELF\x01\x01", "elf32"), (b"\x7fELF\x02\x01", "elf64"),
             (b"PK\x03\x04", "zip"), (b"SQLite format 3\x00", "sqlite")]

# extensions that promise media, fonts or text: code or an archive behind one is a disguise
_HARMLESS_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ttf", ".otf", ".woff", ".woff2",
                 ".mp3", ".ogg", ".wav", ".m4a", ".mp4", ".txt", ".json", ".xml", ".html", ".css", ".properties",
                 ".dat", ".bin", ".mph"}

_STANDARD_TOP = {"AndroidManifest.xml", "resources.arsc", "stamp-cert-sha256"}


def _is_scanned(name: str) -> bool:
    if name.endswith("/"):
        return False
    if name.startswith(("assets/", "res/raw/")):
        return True
    if "/" in name:
        return False
    if name in _STANDARD_TOP:
        return False
    return not (name.startswith("classes") and name.endswith(".dex"))


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 for empty input)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in counts if c)


def file_type(head: bytes) -> tuple[str | None, str | None]:
    for label, kind, test in _MAGICS:
        if test(head):  # type: ignore[operator]
            return label, kind
    return None, None


def embedded(data: bytes) -> list[dict]:
    hits: list[dict] = []
    for magic, label in _EMBEDDED:
        start = 1
        while len(hits) < MAX_EMBEDDED:
            at = data.find(magic, start)
            if at < 0:
                break
            hits.append({"offset": at, "type": label})
            start = at + 1
    return sorted(hits, key=lambda h: h["offset"])[:MAX_EMBEDDED]


def _prefix(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[bytes | None, str | None]:
    try:
        with zf.open(info) as fh:
            return fh.read(SCAN_BYTES), None
    except NotImplementedError:
        return None, "unsupported"
    except RuntimeError as exc:
        text = str(exc).lower()
        return None, "encrypted" if ("encrypted" in text or "password" in text) else "corrupt"
    except Exception:  # noqa: BLE001 — BadZipFile, zlib.error, EOFError, OSError
        return None, "corrupt"


def scan(zf: zipfile.ZipFile, prefix: str | None = None) -> dict:
    rows: list[dict] = []
    skipped: list[dict] = []
    infos = [i for i in zf.infolist() if _is_scanned(i.filename) and (not prefix or i.filename.startswith(prefix))]
    truncated = len(infos) > MAX_ENTRIES
    for info in infos[:MAX_ENTRIES]:
        row: dict = {
            "entry": info.filename,
            "size": info.file_size,
            "compressed_size": info.compress_size,
            "compression": {zipfile.ZIP_STORED: "stored", zipfile.ZIP_DEFLATED: "deflated"}.get(
                info.compress_type, f"method {info.compress_type}"),
        }
        data, why = _prefix(zf, info)
        if data is None:
            row["unreadable"] = why
            skipped.append({"entry": info.filename, "reason": why})
            rows.append(row)
            continue
        label, kind = file_type(data[:512])
        row["type"] = label
        if kind:
            row["kind"] = kind
        row["entropy"] = round(entropy(data), 3)
        row["bytes_read"] = len(data)
        hits = embedded(data)
        if hits:
            row["embedded"] = hits
        rows.append(row)

    disguised = []
    for r in rows:
        ext = "." + r["entry"].rsplit(".", 1)[-1].lower() if "." in r["entry"].rsplit("/", 1)[-1] else ""
        if r.get("kind") in ("code", "archive") and ext in _HARMLESS_EXT:
            disguised.append({"entry": r["entry"], "type": r["type"]})
    likely = [r["entry"] for r in rows
              if r.get("entropy", 0) > ENCRYPTED_ENTROPY and r["size"] > ENCRYPTED_MIN_SIZE and not r.get("type")]
    code = [r["entry"] for r in rows if r.get("kind") == "code" or any(h["type"] in ("dex", "cdex", "elf32", "elf64")
                                                                        for h in r.get("embedded", []))]
    return {
        "entries": rows,
        "scanned": len(rows),
        "truncated": truncated,
        "likely_encrypted_payload": likely,
        "code_payloads": code,
        "disguised": disguised,
        "skipped": skipped,
        "notes": [
            f"entropy and the embedded scan cover the first {SCAN_BYTES // 1024} KiB of each entry's content",
            "likely_encrypted_payload: entropy above 7.9 bits/byte, larger than 64 KiB and no known magic; "
            "compressed media or an unknown compressed format looks the same, so each one needs a look",
        ],
    }
