"""APK entries with the zip encryption flag set are read the way Android reads them (pass-4 F-74).

Packers set general-purpose bit 0 on entries they never encrypted. Android ignores the bit; Python's zipfile refuses
the entry. On such an APK find_urls, native_strings and native_exports answered ok with nothing found and elf_checksec
said there was no .so in the APK. Every tool here must answer the same for the APK and for its flagged copy.
"""

import asyncio
import json
import struct
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import zipstruct
from android_re_mcp.handlers.apkscan import ApkZip, open_apk

FIXTURE = Path(__file__).parent / "fixtures" / "notesdemo.apk"


def _elf(text: bytes) -> bytes:
    shstr = b"\0.text\0.shstrtab\0"
    text_off = 0x1000
    shstr_off = text_off + len(text)
    sh_off = (shstr_off + len(shstr) + 7) & ~7
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, sh_off, 0, 64, 0, 0, 64, 3, 2)

    def sh(name, typ, flags, addr, off, size):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, addr, off, size, 0, 0, 1, 0)

    blob = bytearray(ehdr.ljust(text_off, b"\0")) + text + shstr
    return bytes(blob.ljust(sh_off, b"\0") + sh(0, 0, 0, 0, 0, 0) + sh(1, 1, 6, 0x1000, text_off, len(text)) + sh(7, 3, 0, 0, shstr_off, len(shstr)))


def _flag_every_entry(data: bytes) -> bytes:
    out = bytearray(data)
    for sig, at in ((b"PK\x01\x02", 8), (b"PK\x03\x04", 6)):
        i = out.find(sig)
        while i >= 0:
            struct.pack_into("<H", out, i + at, struct.unpack_from("<H", out, i + at)[0] | 1)
            i = out.find(sig, i + 4)
    return bytes(out)


@pytest.fixture
def apks(tmp_path):
    lib = _elf(b"\0".join([b"https://secret.example.com/api/v2/token", b"AES/CBC/PKCS5Padding", b"frida-gadget"]) + b"\0")
    plain = tmp_path / "plain" / "app.apk"
    plain.parent.mkdir()
    with zipfile.ZipFile(FIXTURE) as zin, zipfile.ZipFile(plain, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("lib/arm64-v8a/libnative.so", lib)
        zout.writestr(zipfile.ZipInfo("assets/config.json"), '{"endpoint": "https://assets.example.com/v1/config"}')
    flagged = tmp_path / "flagged" / "app.apk"
    flagged.parent.mkdir()
    flagged.write_bytes(_flag_every_entry(plain.read_bytes()))
    return plain, flagged


def _call(tool, apk):
    from mcp import types

    from android_re_mcp.server import create_server

    request = types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(name=tool, arguments={"apk_path": str(apk)}))
    result = asyncio.run(create_server().request_handlers[types.CallToolRequest](request)).root
    return json.loads(result.content[0].text.replace(str(apk.parent), "<dir>"))


def test_the_copy_really_is_flagged(apks):
    plain, flagged = apks
    with zipfile.ZipFile(flagged) as z, pytest.raises(RuntimeError, match="encrypted"):
        z.read("assets/config.json")
    assert zipstruct.fake_encryption(flagged)["count"] > 0  # zip_test's view of the flag is untouched


def test_apkzip_reads_a_flagged_entry_like_a_plain_one(apks):
    plain, flagged = apks
    with zipfile.ZipFile(plain) as a, open_apk(flagged) as b:
        assert isinstance(b, ApkZip)
        for info in a.infolist():
            assert b.read(info.filename) == a.read(info.filename), info.filename
            with b.open(b.getinfo(info.filename)) as fh:
                assert fh.read() == a.read(info.filename)
        assert b.getinfo("classes.dex").flag_bits & 1  # the archive's own ZipInfo is not changed


@pytest.mark.parametrize("tool", ["find_urls", "native_strings", "native_exports", "elf_checksec",
                                  "native_crypto_constants", "android_google_services", "rasp_identify"])
def test_every_reading_tool_answers_the_same_for_the_flagged_copy(apks, tool):
    plain, flagged = apks
    want = _call(tool, plain)
    assert want["status"] == "ok", want
    got = _call(tool, flagged)
    if tool == "rasp_identify":
        # APKiD (when installed) cannot read flagged entries; since pass-5 F-87 the answer says so
        # next to the same detections and tier
        got["output"].pop("apkid_scan_errors", None)
        got["output"].pop("note", None)
    assert got == want


def test_the_plain_answers_found_what_the_flagged_ones_used_to_miss(apks):
    plain, _ = apks
    assert _call("find_urls", plain)["output"]["from_assets"] == 1
    assert _call("native_strings", plain)["output"]["libs_analyzed"] == 1
