"""Library tools refuse a so_path that is not a file, and native_exports says which libraries are not ELF
(pass-6 F-96).

A directory passed as so_path made flutter_version and dart_snapshot_info raise IsADirectoryError, made
native_strings and native_exports answer ok with one "library" and nothing in it, and a file that is not
an ELF got ok with 0 exports. Found by calling every tool with directory, empty and garbage paths.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.flutter import FlutterHandler
from android_re_mcp.handlers.native import NativeHandler

ELF = Path(__file__).parent / "fixtures" / "libjni_fixture.so"


@pytest.mark.parametrize("call", [
    lambda a: NativeHandler().native_strings(a),
    lambda a: NativeHandler().native_exports(a),
    lambda a: FlutterHandler().flutter_version(a),
    lambda a: FlutterHandler().dart_snapshot_info(a),
    lambda a: FlutterHandler().blutter_extract(a),
], ids=["native_strings", "native_exports", "flutter_version", "dart_snapshot_info", "blutter_extract"])
@pytest.mark.parametrize("kind", ["directory", "missing"])
def test_a_so_path_that_is_not_a_file_is_an_error(tmp_path, call, kind):
    so_path = tmp_path if kind == "directory" else tmp_path / "missing.so"
    out = call({"so_path": str(so_path)})
    assert out["status"] == "error"
    assert "not a file" in out["error"]


def test_a_missing_so_path_is_not_silently_replaced_by_apk_path(tmp_path):
    out = FlutterHandler().flutter_version({"so_path": str(tmp_path / "missing.so"),
                                            "apk_path": str(tmp_path / "other.apk")})
    assert out["status"] == "error" and "missing.so" in out["error"]


def test_native_exports_refuses_a_file_that_is_not_an_elf(tmp_path):
    blob = tmp_path / "libnot.so"
    blob.write_bytes(b"PK\x03\x04" + b"\x00" * 60)
    out = NativeHandler().native_exports({"so_path": str(blob)})
    assert out["status"] == "error" and "not an ELF" in out["error"]


def test_native_exports_lists_apk_libraries_that_are_not_elf(tmp_path):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        z.writestr("lib/arm64-v8a/libjni_fixture.so", ELF.read_bytes())
        z.writestr("lib/arm64-v8a/libbs.so", b"PK\x03\x04" + b"\x00" * 60)
    out = NativeHandler().native_exports({"apk_path": str(apk), "abi": "arm64-v8a"})
    assert out["status"] == "ok"
    assert out["output"]["not_elf"] == ["libbs.so"]
    assert "libbs.so" not in out["output"]["exports"]
    assert out["output"]["libs_analyzed"] == 1


def test_a_real_library_still_works(tmp_path):
    out = NativeHandler().native_exports({"so_path": str(ELF)})
    assert out["status"] == "ok" and "not_elf" not in out["output"]
