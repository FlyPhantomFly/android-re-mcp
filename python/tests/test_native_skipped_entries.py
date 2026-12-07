"""A library that is present but unreadable is named, not silently dropped (pass-4 F-77).

The per-entry cap (and a corrupt/encrypted entry) made `_extract_native_libs` skip the file and return the
rest, so `native_strings`/`native_exports` reported a smaller `libs_analyzed` with no hint. The sweep's
1.4 GB APK has 211 arm64 libraries and one 706 MB `libbs.so`: 210 were analysed and the largest vanished.
"""

import asyncio
import json
import zipfile
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "libjni_fixture.so"


def _call(tool, apk):
    from mcp import types

    from android_re_mcp.server import create_server

    request = types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(
        name=tool, arguments={"apk_path": str(apk)}))
    result = asyncio.run(create_server().request_handlers[types.CallToolRequest](request)).root
    return json.loads(result.content[0].text.replace(str(apk.parent), "<dir>"))


def _apk(tmp_path, small=True, big=True):
    path = tmp_path / "app.apk"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if small:
            zf.writestr("lib/arm64-v8a/libsmall.so", FIXTURE.read_bytes())
        if big:
            zf.writestr("lib/arm64-v8a/libbig.so", b"X" * (2 * 1024 * 1024))
    return path


@pytest.mark.parametrize("tool", ["native_strings", "native_exports"])
def test_an_over_cap_library_is_listed_as_skipped(tmp_path, monkeypatch, tool):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_ENTRY_MB", "1")
    out = _call(tool, _apk(tmp_path))
    assert out["status"] == "ok", out
    assert out["output"]["libs_analyzed"] == 1
    skipped = out["output"]["skipped"]
    assert [s["entry"] for s in skipped] == ["lib/arm64-v8a/libbig.so"]
    assert "above the 1 MB per-entry cap" in skipped[0]["reason"]
    assert "not analysed" in out["output"]["note"]


@pytest.mark.parametrize("tool", ["native_strings", "native_exports"])
def test_all_libraries_skipped_still_says_why(tmp_path, monkeypatch, tool):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_ENTRY_MB", "1")
    out = _call(tool, _apk(tmp_path, small=False))
    assert out["status"] == "ok", out
    assert out["output"]["libs_analyzed"] == 0
    assert [s["entry"] for s in out["output"]["skipped"]] == ["lib/arm64-v8a/libbig.so"]
    assert "not analysed" in out["output"]["note"]


def test_the_default_cap_analyses_both(tmp_path):
    out = _call("native_strings", _apk(tmp_path))
    assert out["status"] == "ok"
    assert out["output"]["libs_analyzed"] == 2
    assert "skipped" not in out["output"]
