"""A split-APK bundle or an app bundle passed as apk_path is refused with a way forward (pass-4 F-71).

Before, most APK tools opened an .xapk/.apks/.apkm, found no AndroidManifest.xml, no lib/ and no classes.dex at its
root, and answered ok with nothing in it: find_urls 0, native_strings 0 libraries, rasp_identify protection tier
"none". manifest_parse answered "'NoneType' object has no attribute 'find'".
"""

import asyncio
import json
import zipfile
from pathlib import Path

import pytest

from android_re_mcp import guard

FIXTURE = Path(__file__).parent / "fixtures" / "notesdemo.apk"


def _zip(path: Path, entries: dict) -> str:
    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return str(path)


@pytest.fixture
def apk_bytes():
    return FIXTURE.read_bytes()


@pytest.mark.parametrize("layout", [
    {"com.example.app.apk": "APK", "manifest.json": "{}", "icon.png": "x"},              # .xapk (APKPure)
    {"base.apk": "APK", "split_config.arm64_v8a.apk": "APK", "info.json": "{}"},         # .apkm (APKMirror)
    {"toc.pb": "", "splits/base-master.apk": "APK", "splits/base-arm64_v8a.apk": "APK"},  # .apks (bundletool)
])
@pytest.mark.parametrize("tool", ["find_urls", "rasp_identify", "manifest_parse", "native_strings", "adb_install"])
def test_a_split_bundle_is_refused_with_the_merge_tool_named(tmp_path, layout, tool):
    bundle = _zip(tmp_path / "app.xapk", layout)
    with pytest.raises(guard.GuardError) as exc:
        guard.validate(tool, {"apk_path": bundle})
    assert "split-APK bundle" in str(exc.value) and "apk_merge_splits" in str(exc.value)


def test_an_app_bundle_is_refused_with_bundletool_named(tmp_path):
    aab = _zip(tmp_path / "app.aab", {"base/manifest/AndroidManifest.xml": b"\x0a\x00", "base/dex/classes.dex": b"dex", "BundleConfig.pb": b""})
    with pytest.raises(guard.GuardError, match="Android App Bundle"):
        guard.validate("manifest_parse", {"apk_path": aab})


def test_an_apk_that_carries_apks_inside_is_still_an_apk(tmp_path, apk_bytes):
    """Plugin frameworks and some packers ship APKs in assets/: the root manifest decides."""
    nested = _zip(tmp_path / "host.apk", {"AndroidManifest.xml": b"\x03\x00", "assets/plugin.apk": apk_bytes})
    assert guard.validate("find_urls", {"apk_path": nested})["apk_path"] == nested
    assert guard.validate("find_urls", {"apk_path": str(FIXTURE)})


@pytest.mark.parametrize("tool", ["zip_test", "zip_extract", "zip_update"])
def test_the_zip_tools_still_take_a_bundle(tmp_path, tool):
    bundle = _zip(tmp_path / "app.xapk", {"base.apk": "APK"})
    assert guard.validate(tool, {"apk_path": bundle})


def test_a_file_that_is_not_a_zip_is_left_to_the_tool(tmp_path):
    junk = tmp_path / "junk.apk"
    junk.write_bytes(b"not a zip at all")
    assert guard.validate("find_urls", {"apk_path": str(junk)})


def test_the_server_answers_a_bundle_with_an_error_not_an_empty_ok(tmp_path, apk_bytes):
    from mcp import types

    from android_re_mcp.server import create_server

    bundle = _zip(tmp_path / "demo.xapk", {"com.example.notesdemo.apk": apk_bytes, "manifest.json": "{}"})
    server = create_server()
    request = types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(
        name="rasp_identify", arguments={"apk_path": bundle}))
    result = asyncio.run(server.request_handlers[types.CallToolRequest](request)).root
    text = result.content[0].text
    assert result.isError, text
    answer = json.loads(text)
    assert answer["status"] == "error" and answer["error"].startswith("refused: 'apk_path' is a split-APK bundle")
    assert "apk_merge_splits" in answer["error"] and "output" not in answer
