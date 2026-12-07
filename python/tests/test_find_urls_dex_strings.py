"""find_urls reads the DEX string table instead of a whole-APK Androguard analysis (pass-4 F-78).

AnalyzeAPK on a real 287 MB, 20-dex game used ~10 GB and minutes; the string table carries the same
``const-string`` values at one dex's cost. These tests pin the raw reader, multidex coverage, and the
asset scan surviving a malformed dex. The old code fails the first test because it calls _analyze_apk.
"""

import zipfile

from android_re_mcp.handlers import static as static_mod
from android_re_mcp.handlers.static import StaticHandler


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | 0x80 if value else byte)
        if not value:
            return bytes(out)


def _dex(*strings: bytes) -> bytes:
    ids_at = 0x70
    data_at = ids_at + 4 * len(strings)
    offsets, blobs = [], []
    pos = data_at
    for text in strings:
        offsets.append(pos)
        blob = _uleb(len(text)) + text + b"\x00"
        blobs.append(blob)
        pos += len(blob)
    buf = bytearray(pos)
    buf[:8] = b"dex\n035\x00"
    buf[0x38:0x3C] = len(strings).to_bytes(4, "little")
    buf[0x3C:0x40] = ids_at.to_bytes(4, "little")
    for index, offset in enumerate(offsets):
        buf[ids_at + 4 * index:ids_at + 4 * index + 4] = offset.to_bytes(4, "little")
    for offset, blob in zip(offsets, blobs, strict=True):
        buf[offset:offset + len(blob)] = blob
    return bytes(buf)


def _apk(tmp_path, entries):
    path = tmp_path / "app.apk"
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def test_dex_strings_reads_the_string_table():
    dex = _dex(b"https://api.example.com/v1/login", b"hello.world")
    assert static_mod._dex_strings(dex) == ["https://api.example.com/v1/login", "hello.world"]


def test_find_urls_does_not_build_a_full_androguard_analysis(tmp_path, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("find_urls must not call _analyze_apk")

    monkeypatch.setattr(static_mod, "_analyze_apk", boom)
    apk = _apk(tmp_path, {
        "classes.dex": _dex(b"https://api.example.com/v1/login"),
        "assets/config.json": b'{"endpoint": "https://assets.example.com/config"}',
    })
    out = StaticHandler().find_urls({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    assert out["output"]["total"] == 2
    assert out["output"]["all_urls"] == ["https://api.example.com/v1/login",
                                         "https://assets.example.com/config"]


def test_every_multidex_entry_is_scanned(tmp_path):
    apk = _apk(tmp_path, {
        "classes.dex": _dex(b"https://one.example.com/a"),
        "classes2.dex": _dex(b"https://two.example.com/b"),
        "classes3.dex": _dex(b"https://three.example.com/c"),
    })
    out = StaticHandler().find_urls({"apk_path": str(apk)})
    assert out["status"] == "ok"
    assert out["output"]["total"] == 3
    assert out["output"]["from_bytecode"] == 3


def test_a_malformed_dex_does_not_lose_the_asset_scan(tmp_path):
    apk = _apk(tmp_path, {
        "classes.dex": b"not a dex",
        "assets/config.json": b'{"endpoint": "https://assets.example.com/config"}',
    })
    out = StaticHandler().find_urls({"apk_path": str(apk)})
    assert out["status"] == "ok"
    assert out["output"]["all_urls"] == ["https://assets.example.com/config"]


def test_a_bare_host_in_a_dex_string_is_still_filtered():
    dex = _dex(b"androidx.app", b"api.example.com", b"https://real.example.com/x")
    out = static_mod._dex_strings(dex)
    assert "api.example.com" in out  # the URL filter, not the reader, decides host-likeness
