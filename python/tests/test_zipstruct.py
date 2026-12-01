"""zipstruct: stdlib zip-structure inspection (fake encryption, path
anomalies, header mismatches) — synthetic zips only, no fixtures, no jar.

The fake-encryption fixtures are built by flipping general-purpose bit 0 in
both the local and the central header of a normal zip, exactly what
APKEditor's -confuse-zip does. The stored case is provable via a known
payload magic; the deflate case via a successful raw inflate; the
real-encryption control uses random bytes so nothing may be claimed.
"""

from __future__ import annotations

import os
import struct
import zipfile

import pytest

from android_re_mcp.handlers import zipstruct


def _set_bit0_everywhere(path):
    """Set general-purpose bit 0 in every local and central header."""
    data = bytearray(path.read_bytes())
    offset = 0
    while True:
        offset = data.find(b"PK\x03\x04", offset)
        if offset == -1:
            break
        flags = struct.unpack_from("<H", data, offset + 6)[0]
        struct.pack_into("<H", data, offset + 6, flags | 0x1)
        offset += 4
    offset = 0
    while True:
        offset = data.find(b"PK\x01\x02", offset)
        if offset == -1:
            break
        flags = struct.unpack_from("<H", data, offset + 8)[0]
        struct.pack_into("<H", data, offset + 8, flags | 0x1)
        offset += 4
    path.write_bytes(bytes(data))
    return path


def _deflate_bytes(raw: bytes) -> bytes:
    import zlib

    return zlib.compressobj(9, zlib.DEFLATED, -15).compress(raw) + \
        zlib.compressobj(9, zlib.DEFLATED, -15).flush()


def _make_zip(path, entries: dict[str, bytes], method_by_name: dict[str, int] | None = None):
    method_by_name = method_by_name or {}
    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            info.compress_type = method_by_name.get(name, zipfile.ZIP_STORED)
            z.writestr(info, data)
    return path


def test_stored_fake_encryption_proven_by_magic(tmp_path):
    dex = b"dex\n035\x00" + os.urandom(64)
    path = _make_zip(tmp_path / "a.apk", {"classes.dex": dex})
    _set_bit0_everywhere(path)
    result = zipstruct.fake_encryption(path)
    assert result["count"] == 1
    assert result["entries"] == ["classes.dex"]
    assert "dex magic" in result["proofs"][0]["evidence"]
    # zipfile itself still refuses: the detector is not "zipfile failed"
    with pytest.raises(RuntimeError):
        with zipfile.ZipFile(path) as z:
            z.read("classes.dex")


def test_deflate_fake_encryption_proven_by_inflate(tmp_path):
    raw = b"AndroidManifest plain bytes" * 8
    path = _make_zip(tmp_path / "b.apk", {"AndroidManifest.xml": _deflate_bytes(raw)},
                     {"AndroidManifest.xml": zipfile.ZIP_DEFLATED})
    _set_bit0_everywhere(path)
    result = zipstruct.fake_encryption(path)
    assert result["count"] == 1
    assert result["proofs"][0]["method"] == "deflate"
    assert "decompresses without a password" in result["proofs"][0]["evidence"]


def test_real_encryption_is_not_claimed(tmp_path):
    # bit 0 set, stored, but the payload is random bytes: no magic matches,
    # so nothing may be claimed as fake
    path = _make_zip(tmp_path / "c.apk", {"secret.bin": os.urandom(256)})
    _set_bit0_everywhere(path)
    assert zipstruct.fake_encryption(path)["count"] == 0


def test_clean_zip_has_no_fake_encryption(tmp_path):
    path = _make_zip(tmp_path / "d.apk", {"classes.dex": b"dex\n035\x00" + b"\0" * 32})
    assert zipstruct.fake_encryption(path)["count"] == 0


def test_marker_paths_detected(tmp_path):
    path = _make_zip(tmp_path / "e.apk", {
        "AndroidManifest.xml": b"\x03\x00\x08\x00",
        "AndroidManifest.xml/..xml": b"junk",
        "classes.dex/\\\\.png": b"junk",
        "res/values/strings.xml": b"junk",
    })
    anomalies = zipstruct.path_anomalies(zipfile.ZipFile(path).namelist())
    codes = {a["code"]: a for a in anomalies}
    assert "APKEDITOR_MARKER_PATH" in codes
    assert codes["APKEDITOR_MARKER_PATH"]["count"] == 2
    assert "classes.dex/" in codes["APKEDITOR_MARKER_PATH"]["evidence"]


def test_path_alias_anomalies(tmp_path):
    path = _make_zip(tmp_path / "f.apk", {
        "res\\values\\strings.xml": b"junk",
        "lib/../../evil.so": b"junk",
        "res//double.txt": b"junk",
        "a/b.txt": b"x",
        "a//b.txt": b"y",  # collides with a/b.txt once separators normalize
    })
    anomalies = zipstruct.path_anomalies(zipfile.ZipFile(path).namelist())
    codes = {a["code"] for a in anomalies}
    assert "PATH_ALIAS_BACKSLASH" in codes
    assert "PATH_DOTDOT" in codes
    assert "PATH_EMPTY_COMPONENT" in codes
    assert "PATH_COLLISION" in codes


def test_case_variant_names_are_not_flagged(tmp_path):
    """Real obfuscated APKs legally carry case-variant resource names
    (res/7G.xml vs res/7g.xml) — case-variant pairs must not be anomalies."""
    path = _make_zip(tmp_path / "k.apk", {
        "res/7G.xml": b"x",
        "res/7g.xml": b"x",
        "res/Be.xml": b"x",
        "res/bE.xml": b"x",
    })
    assert zipstruct.path_anomalies(zipfile.ZipFile(path).namelist()) == []


def test_clean_names_have_no_anomalies(tmp_path):
    path = _make_zip(tmp_path / "g.apk", {
        "AndroidManifest.xml": b"\x03\x00\x08\x00",
        "classes.dex": b"dex\n035\x00",
        "res/values/strings.xml": b"junk",
        "lib/arm64-v8a/lib.so": b"\x7fELF" + b"\0" * 8,
    })
    assert zipstruct.path_anomalies(zipfile.ZipFile(path).namelist()) == []


def test_inspect_never_raises_on_a_non_zip(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"not a zip")
    result = zipstruct.inspect(plain)
    assert result["anomalies"] == []
    assert result["fake_encryption"]["count"] == 0
    assert result["errors"]


def test_apkeditor_markers_helper():
    markers = zipstruct.apkeditor_markers(["AndroidManifest.xml/..xml", "classes.dex", "res/x"])
    assert markers["protected"] is True
    assert markers["marker_paths"] == ["AndroidManifest.xml/..xml"]
    assert zipstruct.apkeditor_markers(["classes.dex"])["protected"] is False


def test_local_central_mismatch_detected(tmp_path):
    path = _make_zip(tmp_path / "h.apk", {"classes.dex": b"dex\n035\x00"})
    data = bytearray(path.read_bytes())
    # central directory only: bump the method field so it disagrees with local
    offset = data.find(b"PK\x01\x02")
    method = struct.unpack_from("<H", data, offset + 10)[0]
    struct.pack_into("<H", data, offset + 10, method + 1)
    path.write_bytes(bytes(data))
    anomalies = zipstruct.header_anomalies(path)
    assert any(a["code"] == "LOCAL_CENTRAL_MISMATCH" for a in anomalies)


# ── zip_test integration ──────────────────────────────────────────────────


def test_zip_test_reports_fake_encryption_and_keeps_ok_semantics(tmp_path, monkeypatch):
    from android_re_mcp.handlers.apkops import ApkOpsHandler

    dex = b"dex\n035\x00" + os.urandom(64)
    path = _make_zip(tmp_path / "i.apk", {"classes.dex": dex})
    _set_bit0_everywhere(path)
    out = ApkOpsHandler().zip_test({"zip_path": str(path)})
    assert out["status"] == "ok"
    o = out["output"]
    assert o["fake_encryption"]["count"] == 1
    assert o["structural_ok"] is False, "fake encryption must fail the structural check"
    # `ok` keeps its exact previous semantics: zipfile's CRC pass refuses the
    # bit-0 entry, so those entries land in `bad` — the fake-encryption
    # section is what explains WHY reading them fails is a lie
    assert o["ok"] is False
    assert "classes.dex" in o["encrypted"]
    assert "dex magic" in o["fake_encryption"]["proofs"][0]["evidence"]


def test_zip_test_clean_apk_has_no_anomalies(tmp_path):
    from android_re_mcp.handlers.apkops import ApkOpsHandler

    path = _make_zip(tmp_path / "j.apk", {
        "AndroidManifest.xml": b"\x03\x00\x08\x00",
        "classes.dex": b"dex\n035\x00" + b"\0" * 16,
        "res/values/strings.xml": b"junk",
    })
    out = ApkOpsHandler().zip_test({"zip_path": str(path)})
    o = out["output"]
    assert o["archive_anomalies"] == []
    assert o["structural_ok"] is True
    assert o["ok"] is True
    assert "fake_encryption" not in o
