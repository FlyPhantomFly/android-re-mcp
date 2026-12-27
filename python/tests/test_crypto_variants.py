"""native_crypto_constants variants=true: the structural crypto scan.

The pure cases are ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii),
daemon/test/crypto_variants.test.ts at a0a2077f. Their byte patterns are the real mutations from
CYRUS-STUDIO/CyReverse (md5_change_constant, sha1_change_constant, custom_base64_alphabet,
dynamic_base64_alphabet, custom_crc32_table, modified_crc32), as that file documents.
The compiled fixtures are built by fixtures/crypto-variants/build.sh.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from android_re_mcp.handlers import crypto_variants as cv
from android_re_mcp.handlers.crypto_variants import le32, scan_crypto_variants
from android_re_mcp.handlers.sosec import SoSecHandler

FIXTURES = Path(__file__).parent / "fixtures" / "crypto-variants"

MD5_K = le32(0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)
MD5_IV_STD = le32(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
# md5_change_constant: only the top byte of each IV word was rewritten
MD5_IV_VARIANT = le32(0xAA452301, 0xBBCDAB89, 0xCCBADCFE, 0xDD325476)
SHA1_IV_STD = le32(0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
SHA1_RC_STD = le32(0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6)
# sha1_change_constant: the round constants were rewritten, the IV was not
SHA1_RC_VARIANT = le32(0xAA827999, 0xBB827999, 0xCCD9EBA1, 0xDD1BBCDC, 0xEE62C1D6)
B64_CUSTOM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
B64_STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64_URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def image(*chunks: bytes | str) -> bytes:
    """deadbeef padding plus the chunks (strings NUL-terminated), so no offset is 0 by accident."""
    return bytes.fromhex("deadbeef") + b"".join(
        (c + "\0").encode("latin-1") if isinstance(c, str) else c for c in chunks)


def family(report: dict, name: str) -> dict | None:
    return next((f for f in report["families"] if f["family"] == name), None)


# ── ported ADH cases ──────────────────────────────────────────────────────

def test_standard_md5_is_standard():
    md5 = family(scan_crypto_variants(image(MD5_K, MD5_IV_STD)), "MD5")
    assert md5["verdict"] == "standard"
    assert md5["missing"] == []
    assert "round-constant table" in md5["anchor"]["what"]


def test_md5_change_constant_is_a_variant_with_the_perturbed_iv():
    md5 = family(scan_crypto_variants(image(MD5_K, MD5_IV_VARIANT)), "MD5")
    assert md5["verdict"] == "variant"
    assert md5["missing"] == ["MD5 init A..D"]
    assert "12/16 bytes" in md5["detail"]
    assert "rewritten in place" in md5["detail"]


def test_sha1_change_constant_is_anchored_on_the_iv():
    report = scan_crypto_variants(image(SHA1_IV_STD, SHA1_RC_VARIANT))
    sha1 = family(report, "SHA1")
    assert sha1["verdict"] == "variant"
    assert sha1["missing"] == ["SHA1 round constants 0x5a827999/0x6ed9eba1/0x8f1bbcdc/0xca62c1d6"]
    assert sha1["anchor"]["offset"] == 4
    # the best window starts at the mutation's second constant: 4 pad + 20 IV + 4
    assert "at 0x1c matches the standard round constants in 12/16 bytes" in sha1["detail"]
    assert family(report, "MD5") is None


def test_standard_sha1_and_the_shared_prefix_is_not_guessed():
    std = scan_crypto_variants(image(SHA1_IV_STD, SHA1_RC_STD))
    assert family(std, "SHA1")["verdict"] == "standard"
    assert family(std, "MD5") is None
    ambiguous = scan_crypto_variants(image(MD5_IV_STD))
    assert ambiguous["families"] == []
    assert any("shared by both algorithms" in line for line in ambiguous["limits"])


def test_custom_base64_alphabet_found_by_shape():
    report = scan_crypto_variants(image(B64_CUSTOM))
    assert len(report["alphabets"]) == 1
    alphabet = report["alphabets"][0]
    assert alphabet["kind"] == "variant"
    assert alphabet["sample"] == B64_CUSTOM
    assert alphabet["substitutions"] == 54  # 26 + 26 case swaps and the two tail characters


def test_standard_and_url_alphabets_are_themselves():
    std = scan_crypto_variants(image(B64_STD))
    assert std["alphabets"][0]["kind"] == "standard"
    assert std["alphabets"][0]["substitutions"] == 0
    assert scan_crypto_variants(image(B64_URL))["alphabets"][0]["kind"] == "url"


def test_dynamic_alphabet_is_stated_as_a_limit():
    report = scan_crypto_variants(image(B64_STD))
    assert report["alphabets"][0]["kind"] == "standard"
    assert any("builds at runtime" in line for line in report["limits"])


def test_crc_polynomials_are_standard_families():
    crc = family(scan_crypto_variants(image(le32(0xEDB88320))), "CRC32")
    assert crc["verdict"] == "standard"
    assert "CRC-32 polynomial" in crc["anchor"]["what"]
    # modified_crc32 uses 0x82f63b78, which is CRC-32C rather than a mutation
    assert "CRC-32C" in family(scan_crypto_variants(image(le32(0x82F63B78))), "CRC32")["anchor"]["what"]


def test_one_recycled_constant_is_not_md5():
    assert scan_crypto_variants(image(le32(0xD76AA478)))["families"] == []


def test_sha1_init_is_not_read_as_the_md5_init():
    report = scan_crypto_variants(image(MD5_K, SHA1_IV_STD))
    assert family(report, "MD5")["verdict"] == "variant"
    assert family(report, "MD5")["missing"] == ["MD5 init A..D"]
    assert family(report, "SHA1")["verdict"] == "variant"


def test_plain_text_yields_nothing():
    sentence = b"The quick brown fox jumps over the lazy dog, and then it does it again and again."
    report = scan_crypto_variants(sentence)
    assert report["alphabets"] == []
    assert report["families"] == []


def test_high_bytes_are_not_an_alphabet():
    assert scan_crypto_variants(bytes(range(0x80, 0xC0)))["alphabets"] == []


def test_every_report_states_its_limits():
    limits = scan_crypto_variants(b"")["limits"]
    assert len(limits) == 3
    assert any("static scan only" in line for line in limits)
    assert any("single 32-bit constant" in line for line in limits)
    assert any("rewrites the ANCHOR" in line for line in limits)


# ── cases of our own ──────────────────────────────────────────────────────

def test_sha256_and_aes_pairs():
    s256 = family(scan_crypto_variants(image(cv.SHA256_K4, cv.SHA256_INIT)), "SHA256")
    assert s256["verdict"] == "standard"
    lone = family(scan_crypto_variants(image(cv.SHA256_K4)), "SHA256")
    assert lone["verdict"] == "variant" and lone["missing"] == ["SHA256 init H0..H3"]
    aes = family(scan_crypto_variants(image(cv.AES_SBOX, cv.AES_INV_SBOX)), "AES")
    assert aes["verdict"] == "standard" and "detail" not in aes
    half = family(scan_crypto_variants(image(cv.AES_INV_SBOX)), "AES")
    assert half["verdict"] == "variant"
    assert half["anchor"]["what"] == "AES inverse S-box" and half["missing"] == ["AES S-box"]
    assert family(scan_crypto_variants(image(cv.TEA_DELTA)), "TEA")["verdict"] == "standard"


def test_constants_shared_with_the_plain_table_are_the_same_bytes():
    rows = {label: pattern for label, pattern, _ in SoSecHandler._CONSTANTS}
    assert cv.AES_SBOX == rows["AES s-box"]
    assert cv.AES_INV_SBOX == rows["AES inverse s-box"]
    assert cv.B64_STD == rows["Base64 (std)"]
    assert cv.B64_URL == rows["Base64 (url)"]
    assert cv.MD5_IV == rows["SHA-1/MD5 IV (LE)"]
    assert cv.TEA_DELTA == rows["TEA/XTEA delta (LE)"]
    assert cv.SHA256_INIT == rows["SHA-256 IV (LE)"]


def _naive_perturbed(data: bytes, std: bytes, min_match: int, cap: int = 4) -> list[tuple[int, int]]:
    """ADH's findPerturbed, byte by byte."""
    out = []
    for i in range(len(data) - len(std) + 1):
        if len(out) >= cap:
            break
        if data[i] != std[0]:
            continue
        matched = sum(1 for j in range(len(std)) if data[i + j] == std[j])
        if min_match <= matched < len(std):
            out.append((i, matched))
    return out


def _naive_alphabets(data: bytes) -> list[int]:
    """ADH's findAlphabets, byte by byte (offsets only)."""
    vocab = set(cv._VOCAB)
    out = []
    i = 0
    while i + 64 <= len(data) and len(out) < 8:
        if data[i] in vocab:
            window = data[i:i + 64]
            before = data[i - 1] if i > 0 else 0
            after = data[i + 64] if i + 64 < len(data) else 0
            if (len(set(window)) == 64 and sum(b in vocab for b in window) >= 60
                    and (before == 0 or before not in vocab) and after not in vocab):
                out.append(i)
                i += 64
                continue
        i += 1
    return out


@pytest.mark.parametrize("seed", range(40))
def test_fast_scans_match_the_byte_by_byte_original(seed):
    rng = random.Random(seed)
    parts = []
    for _ in range(rng.randint(5, 40)):
        pick = rng.random()
        if pick < 0.3:
            base = bytearray(rng.choice([cv.MD5_IV, cv.SHA1_RC]))
            for _ in range(rng.randint(0, 6)):
                base[rng.randrange(16)] = rng.randrange(256)
            parts.append(bytes(base))
        elif pick < 0.6:
            alphabet = bytearray(rng.sample(list(cv._VOCAB), 64))
            for _ in range(rng.randint(0, 5)):
                alphabet[rng.randrange(64)] = rng.choice([0x00, 0x20, 0x80 + rng.randrange(64)])
            parts.append(bytes(alphabet))
        else:
            parts.append(bytes(rng.choice([0, 0x20, 0x41, 0x01, 0x99, rng.randrange(256)])
                               for _ in range(rng.randint(0, 40))))
    data = b"".join(parts)
    for std in (cv.MD5_IV, cv.SHA1_RC):
        assert cv.find_perturbed(data, std, 12) == _naive_perturbed(data, std, 12)
    assert [a["offset"] for a in cv.find_alphabets(data)] == _naive_alphabets(data)


# ── the tool, on compiled fixtures ────────────────────────────────────────

def _variants(name: str) -> dict:
    result = SoSecHandler().native_crypto_constants(
        {"so_path": str(FIXTURES / f"libcrypto_{name}.so"), "variants": True})
    assert result["status"] == "ok"
    return result["output"]["variants"]


def test_variant_fixture():
    report = _variants("variant")
    md5, sha1 = family(report, "MD5"), family(report, "SHA1")
    assert md5["verdict"] == "variant" and "12/16 bytes" in md5["detail"]
    assert sha1["verdict"] == "variant" and "12/16 bytes" in sha1["detail"]
    kinds = {(a["kind"], a["substitutions"]) for a in report["alphabets"]}
    assert ("variant", 54) in kinds and ("standard", 0) in kinds
    assert any("CRC-32C" in f["anchor"]["what"] for f in report["families"])
    assert len(report["limits"]) == 3
    # the recycled 0xd76aa478 polynomial does not add a second MD5
    assert [f["family"] for f in report["families"]].count("MD5") == 1
    for f in report["families"]:
        assert f["anchor"]["va"] == f["anchor"]["offset"]  # -O0 rodata of a PIC .so maps 1:1 here
    for a in report["alphabets"]:
        assert "va" in a


def test_std_fixture_is_standard_everywhere():
    report = _variants("std")
    assert report["families"]
    assert {f["verdict"] for f in report["families"]} == {"standard"}
    assert {a["kind"] for a in report["alphabets"]} == {"standard"}


def test_without_the_flag_the_output_is_unchanged():
    path = str(FIXTURES / "libcrypto_variant.so")
    plain = SoSecHandler().native_crypto_constants({"so_path": path})["output"]
    off = SoSecHandler().native_crypto_constants({"so_path": path, "variants": False})["output"]
    on = SoSecHandler().native_crypto_constants({"so_path": path, "variants": True})["output"]
    assert "variants" not in plain and plain == off
    on.pop("variants")
    assert on == plain
