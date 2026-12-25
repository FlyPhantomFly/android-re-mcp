"""Regression tests for the 2026-12-24 audit's "candidates not reproduced".

The audit read these in the code but did not demonstrate them. Each test here
demonstrates one and fails on the code as it was before its fix.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import os

import pytest

from android_re_mcp.config import tools_dir
from android_re_mcp.handlers.apkops import ApkOpsHandler

# conftest clears ANDROID_RE_MCP_TOOLS_DIR; tests that run a real pinned tool re-pin it to this
_REAL_TOOLS_DIR = str(tools_dir())


def _corrupt_entry_data(apk: Path, name: str) -> None:
    """Overwrite a deflated entry's data with bytes that do not inflate; its headers still read."""
    data = bytearray(apk.read_bytes())
    with zipfile.ZipFile(apk) as zf:
        info = zf.getinfo(name)
    name_len, extra_len = struct.unpack_from("<HH", data, info.header_offset + 26)
    start = info.header_offset + 30 + name_len + extra_len
    data[start:start + info.compress_size] = bytes((b * 7 + 13) & 0xFF for b in range(info.compress_size))
    apk.write_bytes(bytes(data))


# ── zip_extract overwrite=true must not lose the file it was replacing ────

def test_zip_extract_overwrite_keeps_the_old_file_when_the_entry_does_not_read(tmp_path):
    apk = tmp_path / "bad.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/a.bin", b"A" * 4096)
    _corrupt_entry_data(apk, "assets/a.bin")
    target = tmp_path / "out" / "assets" / "a.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"the analyst's edited copy")

    out = ApkOpsHandler().zip_extract({"apk_path": str(apk), "entries": ["assets/a.bin"],
                                       "output_dir": str(tmp_path / "out"), "overwrite": True})["output"]

    assert out["results"][0]["ok"] is False
    assert target.read_bytes() == b"the analyst's edited copy"
    assert [p.name for p in target.parent.iterdir()] == ["a.bin"], "no temporary file is left behind"


def test_zip_extract_overwrite_still_replaces_the_file_when_the_entry_reads(tmp_path):
    apk = tmp_path / "good.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/a.bin", b"new")
    target = tmp_path / "out" / "assets" / "a.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"old")

    out = ApkOpsHandler().zip_extract({"apk_path": str(apk), "entries": ["assets/a.bin"],
                                       "output_dir": str(tmp_path / "out"), "overwrite": True})["output"]

    assert out["results"][0]["ok"] is True
    assert target.read_bytes() == b"new"
    assert [p.name for p in target.parent.iterdir()] == ["a.bin"]


def test_zip_extract_writes_with_the_usual_file_mode(tmp_path):
    apk = tmp_path / "good.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("a.txt", b"x")
    ApkOpsHandler().zip_extract({"apk_path": str(apk), "entries": ["a.txt"], "output_dir": str(tmp_path / "out")})
    mask = os.umask(0o022)
    os.umask(mask)
    assert (tmp_path / "out" / "a.txt").stat().st_mode & 0o777 == 0o666 & ~mask


# ── apk_decompile must not wipe an earlier, edited decode ─────────────────

def test_apk_decompile_moves_an_earlier_decode_aside(tmp_path, monkeypatch):
    from android_re_mcp.handlers.apktoolbin import resolve_apktool
    from android_re_mcp.handlers.static import StaticHandler

    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", _REAL_TOOLS_DIR)
    if isinstance(resolve_apktool(), dict):
        pytest.skip("apktool is not installed")
    apk = tmp_path / "notesdemo.apk"
    apk.write_bytes((Path(__file__).parent / "fixtures" / "notesdemo.apk").read_bytes())
    first = StaticHandler().apk_decompile({"apk_path": str(apk), "mode": "resources_only"})
    assert first["status"] == "ok", first
    out_dir = Path(first["output"]["out_dir"])
    (out_dir / "edited.smali").write_text("the analyst's patch")

    second = StaticHandler().apk_decompile({"apk_path": str(apk), "mode": "resources_only"})

    assert second["status"] == "ok", second
    assert not (out_dir / "edited.smali").exists()
    previous = Path(second["output"]["previous_out_dir"])
    assert (previous / "edited.smali").read_text() == "the analyst's patch"


# ── smali_patch wants a directory ─────────────────────────────────────────

def test_smali_patch_refuses_a_file_for_smali_dir(tmp_path):
    from android_re_mcp.handlers.patcher import PatcherHandler

    smali = tmp_path / "B.smali"
    smali.write_text(".class Lcom/a/B;\nconst/4 v0, 0x1\n")

    result = PatcherHandler().smali_patch({"smali_dir": str(smali), "class_name": "com.a.B",
                                           "search": "0x1", "replace": "0x0"})

    assert result["status"] == "error" and result["reason"] == "not_a_directory", result
    assert smali.read_text().endswith("0x1\n")


# ── android_google_services reads a UTF-16 resource string pool ───────────

def test_google_services_finds_a_key_in_a_utf16_string_pool():
    from android_re_mcp.handlers.googleservices import GoogleServicesHandler

    apk = Path(__file__).parent / "fixtures" / "utf16pool.apk"  # aapt v1: UTF-16 pool
    scan = GoogleServicesHandler().android_google_services({"apk_path": str(apk)})["output"]["arsc_scan"]

    assert "AIzaSyA00000000000000000000000000000000" in str(scan["patterns"]["Google API Key"])
    assert "https://utf16-pool-demo.firebaseio.com" in str(scan["patterns"]["Firebase Realtime DB URL"])


# ── a DEX 041 container's every part is read, not only the first ──────────

CONTAINER_041 = Path(__file__).parent / "fixtures" / "container041.dex"  # two parts; both run on ART (f982678d)


def test_dex_strings_reads_every_part_of_a_041_container():
    from android_re_mcp.handlers.static import _dex_strings

    strings = _dex_strings(CONTAINER_041.read_bytes())

    assert "https://first-part.example.com/a" in strings
    assert "https://second-part.example.com/b" in strings


def test_find_urls_sees_the_second_part_of_a_041_container(tmp_path):
    from android_re_mcp.handlers.static import StaticHandler

    apk = tmp_path / "c.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.write(CONTAINER_041, "classes.dex")

    result = StaticHandler().find_urls({"apk_path": str(apk)})

    assert "https://second-part.example.com/b" in str(result["output"]), result


# ── apk_analyze_full names Flutter, React Native and Unity apps ───────────

# apkid's matches for talsec's FreeRASP Flutter demo (debug), abridged from its real output: no framework rule fires
_APKID_FLUTTER_DEMO = {"files": [
    {"filename": "x.apk!classes.dex", "matches": {"packer": ["dexguard"]}},
    {"filename": "x.apk!classes2.dex", "matches": {"anti_debug": ["debug.isdebuggerconnected() check"],
                                                   "compiler": ["r8"]}},
]}


@pytest.mark.parametrize(("entries", "framework"), [
    # engine files as `unzip -l` lists them in the FreeRASP Flutter and React Native demos and a Unity il2cpp game
    (["classes.dex", "lib/arm64-v8a/libflutter.so", "lib/armeabi-v7a/libflutter.so"], "Flutter"),
    (["classes.dex", "assets/index.android.bundle", "lib/arm64-v8a/libhermes.so"], "React Native"),
    (["classes.dex", "assets/bin/Data/Managed/Metadata/global-metadata.dat"], "Unity"),
])
def test_analyze_full_framework_comes_from_the_engine_files(tmp_path, entries, framework):
    from android_re_mcp.handlers.static import _apk_entry_names, _derive_framework

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        for name in entries:
            zf.writestr(name, b"")

    assert _derive_framework(_APKID_FLUTTER_DEMO, _apk_entry_names(str(apk))) == framework


def test_analyze_full_framework_of_a_plain_app_is_still_native(tmp_path):
    from android_re_mcp.handlers.static import _apk_entry_names, _derive_framework

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", b"")
        zf.writestr("lib/arm64-v8a/libsqlcipher.so", b"")

    assert _derive_framework(_APKID_FLUTTER_DEMO, _apk_entry_names(str(apk))) == "Native (Java/Kotlin)"
    assert _derive_framework({}, []) is None
