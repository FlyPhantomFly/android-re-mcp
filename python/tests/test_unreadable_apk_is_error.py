"""An APK that cannot be opened is an error, not an APK with no libraries (pass-4 F-75).

The native tools answered ok with ``libs_analyzed: 0`` for a truncated or non-zip file: the extraction open
error was logged and swallowed, so "the archive is unreadable" and "the APK ships no lib/<abi>/*.so" looked
identical. Only the second is a legitimate empty result.
"""

import asyncio
import json
import zipfile
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "notesdemo.apk"
LIB_FIXTURE = Path(__file__).parent / "fixtures" / "libjni_fixture.so"


def _call(tool, apk):
    from mcp import types

    from android_re_mcp.server import create_server

    request = types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(
        name=tool, arguments={"apk_path": str(apk)}))
    result = asyncio.run(create_server().request_handlers[types.CallToolRequest](request)).root
    return json.loads(result.content[0].text.replace(str(apk.parent), "<dir>"))


@pytest.fixture
def truncated(tmp_path):
    data = FIXTURE.read_bytes()
    path = tmp_path / "truncated.apk"
    path.write_bytes(data[:-100])  # drop the EOCD: not a readable zip, but a file that looks like an APK
    return path


@pytest.fixture
def with_lib(tmp_path):
    path = tmp_path / "withlib.apk"
    with zipfile.ZipFile(FIXTURE) as zin, zipfile.ZipFile(path, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("lib/arm64-v8a/libjni_fixture.so", LIB_FIXTURE.read_bytes())
    return path


@pytest.mark.parametrize("tool", ["native_strings", "native_exports", "elf_checksec", "native_crypto_constants"])
def test_an_unreadable_apk_is_an_error(tool, truncated):
    out = _call(tool, truncated)
    assert out["status"] == "error", out
    assert "APK extraction failed" in out["error"], out
    assert "not a zip" in out["error"] or "BadZipFile" in out["error"], out


def test_an_apk_without_libraries_still_answers_ok_with_zero():
    strings = _call("native_strings", FIXTURE)
    exports = _call("native_exports", FIXTURE)
    assert strings["status"] == "ok" and strings["output"]["libs_analyzed"] == 0
    assert exports["status"] == "ok" and exports["output"]["libs_analyzed"] == 0
    for tool in ("elf_checksec", "native_crypto_constants"):
        out = _call(tool, FIXTURE)
        assert out["status"] == "error" and "no .so files" in out["error"], out
        assert "APK extraction failed" not in out["error"]


def test_a_readable_apk_with_a_library_is_unchanged(with_lib):
    out = _call("native_strings", with_lib)
    assert out["status"] == "ok", out
    assert out["output"]["libs_analyzed"] == 1
    assert list(out["output"]["results"]) == ["libjni_fixture.so"]  # the library's own name (pass-5 F-84)
