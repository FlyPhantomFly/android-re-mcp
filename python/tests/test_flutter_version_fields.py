"""flutter_version reads the Dart VM's version line, and engine facts only from the engine (pass-5 F-82, F-83).

F-82: on three real engines (Flutter 3.7.12, 3.10.0 and 3.24, from LocalSend and Spotube releases) the tool reported
dart_version_string null, channel "dev" (a hit in ICU's language-code table) and version_string "127.0.0.1" or
"1.2.12" (zlib's version), while the engine carries `2.19.6 (stable) (Tue Mar 28 ...) on "android_arm64"`.
F-83: pointed at libapp.so or at a Dart FFI plugin (librhttp.so, libmetadata_god.so), it answered is_flutter true with
some unrelated 40-hex run as engine_commit, because F-76's markers ("Dart_", "dart:", "flutter/") are in those too.
"""

from android_re_mcp.handlers.flutter import FlutterHandler

HASH = b"1a65d409c7a1438a34d21b60bf30a6fd5db59314"   # Flutter 3.7.12's engine commit, in the table
LINE = b'2.19.6 (stable) (Tue Mar 28 13:41:04 2023 +0000) on "android_arm64"'


def _blob(*strings: bytes) -> bytes:
    return b"\x7fELF" + b"\x00" * 60 + b"\x00".join(strings) + b"\x00"


def _analyze(tmp_path, name: str, blob: bytes) -> dict:
    path = tmp_path / name
    path.write_bytes(blob)
    result = FlutterHandler().flutter_version({"so_path": str(path)})
    assert result["status"] == "ok", result
    return result["output"]


def test_the_engine_reports_the_dart_version_line(tmp_path):
    # the decoys that used to answer: ICU's "dev", a loopback address, zlib's version
    out = _analyze(tmp_path, "libflutter.so", _blob(b"xch", b"dev", b"gfx", b"127.0.0.1", b"1.2.12", HASH, LINE))
    assert out["library_kind"] == "flutter_engine"
    assert out["flutter_sdk_version"] == "3.7.12"
    assert out["dart_version_string"] == "2.19.6"
    assert out["channel"] == "stable"
    assert out["dart_build_date"] == "Tue Mar 28 13:41:04 2023 +0000"
    assert "version_string" not in out


def test_an_engine_without_the_line_reports_no_channel_rather_than_a_guess(tmp_path):
    out = _analyze(tmp_path, "libflutter.so", _blob(b"dev", b"127.0.0.1", HASH))
    assert out["flutter_sdk_version"] == "3.7.12"
    assert out["dart_version_string"] is None
    assert "channel" not in out and "version_string" not in out


def test_a_beta_build_and_a_prerelease_version(tmp_path):
    line = b'3.6.0-334.4.beta (beta) (Thu Dec 5 10:00:00 2024 +0000) on "android_x64"'
    out = _analyze(tmp_path, "libflutter.so", _blob(line))
    assert (out["dart_version_string"], out["channel"]) == ("3.6.0-334.4.beta", "beta")


def test_a_renamed_engine_is_found_by_its_jni_registration(tmp_path):
    out = _analyze(tmp_path, "libengine_renamed.so", _blob(b"io/flutter/embedding/engine/FlutterJNI", HASH))
    assert out["library_kind"] == "flutter_engine" and out["engine_commit"] == HASH.decode()


def test_libapp_is_the_app_snapshot_not_the_engine(tmp_path):
    blob = _blob(b"_kDartVmSnapshotData", b"_kDartIsolateSnapshotData", b"dart:core", b"package:flutter/material.dart",
                 b"e95e4a5f737059dc60dfc7ad95b3d8139515620f")
    out = _analyze(tmp_path, "libapp.so", blob)
    assert out["is_flutter"] is True
    assert out["library_kind"] == "dart_aot_snapshot"
    assert out["engine_commit"] is None and "engine_commit_candidates" not in out
    assert "libflutter.so" in out["note"] and "dart_snapshot_info" in out["note"]


def test_a_dart_ffi_plugin_is_not_the_engine(tmp_path):
    out = _analyze(tmp_path, "librhttp.so", _blob(b"Dart_PostCObject_DL", b"Dart_InitializeApiDL",
                                                    b"eeb90cda1969383f56a2637cbd3037bdf598841c"))
    assert out["is_flutter"] is False
    assert out["library_kind"] == "dart_ffi_library"
    assert out["engine_commit"] is None


def test_a_newer_libapp_snapshot_is_recognised_by_its_own_symbols(tmp_path):
    # Flutter 3.47's libapp.so exports _kDartSnapshotText/_kDartSnapshotData and no
    # _kDartVmSnapshotData; it also carries Dart_ symbols, which used to win the
    # ffi-plugin branch (pass-5 F-88, live on KitchenOwl and Vernet).
    blob = _blob(b"_kDartSnapshotText", b"_kDartSnapshotData", b"_kDartSnapshotBuildId",
                 b"Dart_InitializeApiDL", b"dart:core", b"89c39edfdfae2949f6806e4a315c0c08522238b7")
    out = _analyze(tmp_path, "libapp.so", blob)
    assert out["is_flutter"] is True
    assert out["library_kind"] == "dart_aot_snapshot"
    assert out["engine_commit"] is None and "engine_commit_candidates" not in out
