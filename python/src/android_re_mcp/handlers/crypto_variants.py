"""Structural crypto identification: standard or perturbed implementation.

``native_crypto_constants`` looks for the standard bytes of standard algorithms, which misses an
app that implements an algorithm itself and changes one part of it (a rewritten MD5 IV, a reordered
base64 alphabet). A mutation normally changes one part and leaves the rest, so this scan anchors
each family on the part that survives and calls it ``variant`` when the standard companion part is
missing. Nothing is reported without an anchor, and what a static scan cannot see goes in ``limits``.

Ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii), ``daemon/src/crypto_variants.ts``
at commit a0a2077f. The mutation values come from CYRUS-STUDIO/CyReverse as documented there.
The two scans that walk every byte in the original are rewritten to search for exact pieces first;
the results are the same.
"""

from __future__ import annotations

import re
import struct


def le32(*vals: int) -> bytes:
    """Little-endian u32 words, the form these constants take in ARM and x86 ``.rodata``."""
    return struct.pack(f"<{len(vals)}I", *vals)


#: First four MD5 round constants (the part a variant usually leaves alone).
MD5_K4 = le32(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)
#: MD5 init A..D, the part ``md5_change_constant`` rewrites; also a strict prefix of SHA-1's IV.
MD5_IV = le32(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
#: SHA-1 init A..E, 20 bytes, so it cannot be confused with MD5's 16-byte IV.
SHA1_IV = le32(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
#: SHA-1's four round constants, the part ``sha1_change_constant`` rewrites.
SHA1_RC = le32(0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6)
SHA256_K4 = le32(0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
SHA256_INIT = le32(0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
#: Table-generating polynomials: all that is left when the 256-entry table is built at runtime.
CRC32_POLY = le32(0xEDB88320)
CRC32C_POLY = le32(0x82F63B78)
#: TEA/XXTEA delta (golden-ratio constant).
TEA_DELTA = le32(0x9E3779B9)
#: 16-byte prefixes, the same size ``native_crypto_constants`` matches (a test keeps them equal).
AES_SBOX = bytes.fromhex("637C777BF26B6FC53001672BFED7AB76")
AES_INV_SBOX = bytes.fromhex("52096AD53036A538BF40A39E81F3D7FB")
B64_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64_URL = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

_VOCAB = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_"
_VOCAB_SET = frozenset(_VOCAB)
_VOCAB_RUN = re.compile(rb"[A-Za-z0-9+/_\-]+")

LIMITS = (
    "static scan only: a table this image builds at runtime (e.g. a base64 alphabet computed as "
    "`i ^ (len % 64)`, or a 256-entry CRC table generated from a polynomial) has no data form in "
    "the file — absence here is not absence in the process",
    "a single 32-bit constant proves nothing: 0xd76aa478 is MD5 K[0] and was also used as a CRC "
    "polynomial by the reference sample, so only multi-word tables are treated as anchors",
    "a mutation that rewrites the ANCHOR too (custom AES S-box, self-invented round function) is "
    "invisible to any constant scan — that needs instruction-level structure or a runtime capture "
    "(frida_run_script with crypto_monitor, a companion tracer)",
)


def find_all(data: bytes, pattern: bytes, cap: int = 8) -> list[int]:
    """Offsets of ``pattern`` in ``data``, at most ``cap`` (a stripped .so can repeat a constant)."""
    out: list[int] = []
    idx = data.find(pattern)
    while idx >= 0 and len(out) < cap:
        out.append(idx)
        idx = data.find(pattern, idx + 1)
    return out


def find_perturbed(data: bytes, std: bytes, min_match: int, cap: int = 4) -> list[tuple[int, int]]:
    """``(offset, matched)`` for windows that agree with ``std`` in ``min_match`` or more places.

    The window's first byte must match and an exact copy does not count, as in the original.
    With at most ``len(std) - min_match`` mismatches, splitting ``std`` into one more piece than
    that leaves at least one piece intact, so only windows around an exact piece are compared.
    """
    n = len(std)
    if len(data) < n or not 0 < min_match <= n:
        return []
    pieces = n - min_match + 1
    bounds = [n * k // pieces for k in range(pieces + 1)]
    candidates: set[int] = set()
    for start, end in zip(bounds, bounds[1:], strict=False):
        chunk = std[start:end]
        idx = data.find(chunk)
        while idx >= 0:
            off = idx - start
            if 0 <= off <= len(data) - n and data[off] == std[0]:
                candidates.add(off)
            idx = data.find(chunk, idx + 1)
    out: list[tuple[int, int]] = []
    for off in sorted(candidates):
        matched = sum(1 for a, b in zip(data[off:off + n], std, strict=True) if a == b)
        if min_match <= matched < n:
            out.append((off, matched))
            if len(out) >= cap:
                break
    return out


def find_alphabets(data: bytes) -> list[dict]:
    """64-byte windows shaped like a base64 alphabet, at most 8.

    A window qualifies with 64 distinct bytes, at least 60 of them from the base64 vocabulary,
    a non-vocabulary byte (or the start of the data) before it and a non-vocabulary byte (or the
    end) after it. That rules out a vocabulary byte before the window, so a window can only start
    where a run of vocabulary bytes starts.
    """
    out: list[dict] = []
    next_free = 0
    size = len(data)
    for match in _VOCAB_RUN.finditer(data):
        i = match.start()
        if i < next_free:
            continue
        if i + 64 > size:
            break
        if i + 64 < size and data[i + 64] in _VOCAB_SET:
            continue
        window = data[i:i + 64]
        if len(window.translate(None, _VOCAB)) > 4 or len(set(window)) != 64:
            continue
        kind = "standard" if window == B64_STD else "url" if window == B64_URL else "variant"
        std = B64_URL if kind == "url" else B64_STD
        out.append({
            "offset": i,
            "kind": kind,
            "sample": window.decode("latin-1"),
            "substitutions": sum(1 for a, b in zip(window, std, strict=True) if a != b),
        })
        if len(out) >= 8:
            break
        next_free = i + 64
    return out


def scan_crypto_variants(data: bytes) -> dict:
    """``{families, alphabets, limits}`` for one image.

    Only families with an anchor present are reported: a missing anchor is not evidence that the
    algorithm is absent, so claiming anything from it would be a guess.
    """
    families: list[dict] = []
    limits: list[str] = []

    # MD5: anchor the K table, companion the IV. MD5's 16-byte init is the first 16 bytes of
    # SHA-1's 20-byte init, so an occurrence that starts a SHA-1 init is not an MD5 init.
    md5k = find_all(data, MD5_K4)
    sha1_iv_offsets = set(find_all(data, SHA1_IV))
    md5iv = [o for o in find_all(data, MD5_IV) if o not in sha1_iv_offsets]
    if md5k:
        finding: dict = {
            "family": "MD5",
            "verdict": "standard" if md5iv else "variant",
            "anchor": {"what": "MD5 round-constant table K[0..3]", "offset": md5k[0]},
            "missing": [] if md5iv else ["MD5 init A..D"],
        }
        if not md5iv:
            pert = find_perturbed(data, MD5_IV, 12)
            finding["detail"] = (
                f"a 16-byte window at {pert[0][0]:#x} matches the standard MD5 init in "
                f"{pert[0][1]}/16 bytes — the IV was rewritten in place, the round constants were not"
                if pert else "no standard MD5 init anywhere in the image")
        families.append(finding)

    # SHA-1: anchor the IV, companion the round constants (the opposite of MD5).
    sha1iv = find_all(data, SHA1_IV)
    sha1rc = find_all(data, SHA1_RC)
    if sha1iv:
        finding = {
            "family": "SHA1",
            "verdict": "standard" if sha1rc else "variant",
            "anchor": {"what": "SHA1 init A..E", "offset": sha1iv[0]},
            "missing": [] if sha1rc else ["SHA1 round constants 0x5a827999/0x6ed9eba1/0x8f1bbcdc/0xca62c1d6"],
        }
        if not sha1rc:
            pert = find_perturbed(data, SHA1_RC, 12)
            finding["detail"] = (
                f"a 16-byte window at {pert[0][0]:#x} matches the standard round constants in "
                f"{pert[0][1]}/16 bytes — the constants were rewritten, the IV was not"
                if pert else "standard round constants absent")
        families.append(finding)
    elif md5iv and not md5k:
        limits.append(
            f"a standard MD5/SHA1 init prefix sits at {md5iv[0]:#x} but neither family's structure "
            "table follows it — the 16-byte prefix is shared by both algorithms, so this is left "
            "unclassified rather than guessed")

    # SHA-256: anchor the K table, companion the init H0..H3.
    s256k = find_all(data, SHA256_K4)
    if s256k:
        s256init = find_all(data, SHA256_INIT)
        families.append({
            "family": "SHA256",
            "verdict": "standard" if s256init else "variant",
            "anchor": {"what": "SHA256 round-constant table K[0..3]", "offset": s256k[0]},
            "missing": [] if s256init else ["SHA256 init H0..H3"],
        })

    # AES: the S-box and the inverse S-box are each other's companion.
    sbox = find_all(data, AES_SBOX)
    inv = find_all(data, AES_INV_SBOX)
    if sbox or inv:
        both = bool(sbox and inv)
        finding = {
            "family": "AES",
            "verdict": "standard" if both else "variant",
            "anchor": {"what": "AES S-box" if sbox else "AES inverse S-box", "offset": (sbox or inv)[0]},
            "missing": [] if both else ["AES inverse S-box" if sbox else "AES S-box"],
        }
        if not both:
            finding["detail"] = "one table of the pair is present — the other is either unused or replaced"
        families.append(finding)

    # CRC-32: a known polynomial is a standard family, not a mutation of one.
    for pattern, what in ((CRC32_POLY, "CRC-32 polynomial 0xedb88320 (zlib/zip)"),
                          (CRC32C_POLY, "CRC-32C polynomial 0x82f63b78 (Castagnoli)")):
        hits = find_all(data, pattern)
        if hits:
            families.append({"family": "CRC32", "verdict": "standard",
                             "anchor": {"what": what, "offset": hits[0]}, "missing": []})

    tea = find_all(data, TEA_DELTA)
    if tea:
        families.append({"family": "TEA", "verdict": "standard",
                         "anchor": {"what": "TEA/XXTEA delta 0x9e3779b9 (also xxHash-style variants)",
                                    "offset": tea[0]},
                         "missing": []})

    return {"families": families, "alphabets": find_alphabets(data), "limits": limits + list(LIMITS)}
