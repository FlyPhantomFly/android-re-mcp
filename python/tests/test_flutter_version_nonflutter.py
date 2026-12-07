"""flutter_version must not call every 40-hex-bearing library a Flutter build (pass-4 F-76).

A direct so_path is documented as libflutter.so, but the tool is reachable with any file. Unreal's libUE4,
Unity/il2cpp and libllvm all carry 40-hex runs (build IDs, Euler's digits, test patterns); the old handler
set is_flutter true and returned the first one as engine_commit, plus generic `master`/`0.0.0.0` strings as
channel and version. Only a file named libflutter.so or one carrying a Dart/Flutter marker may answer.
"""

import zipfile

from android_re_mcp.handlers.flutter import FlutterHandler

HASH = b"8bef613141da645e7f65c75af4b95d93520ea839"


def _blob(*strings: bytes) -> bytes:
    return b"\x7fELF" + b"\x00" * 60 + b"\x00".join(strings) + b"\x00"


def _analyze(tmp_path, name: str, blob: bytes) -> dict:
    path = tmp_path / name
    path.write_bytes(blob)
    result = FlutterHandler().flutter_version({"so_path": str(path)})
    assert result["status"] == "ok"
    return result["output"]


def test_an_unreal_library_with_a_build_id_is_not_flutter(tmp_path):
    # The exact shape seen in the A4 sweep: a 40-hex build id, Euler's digits,
    # a NUL "master" and a version-like "0.0.0.0".
    blob = _blob(HASH, b"6931471805599453094172321214581765680755", b"master", b"0.0.0.0")
    out = _analyze(tmp_path, "libUE4.so", blob)
    assert out["is_flutter"] is False
    assert out["engine_commit"] is None
    assert out["flutter_sdk_version"] is None
    assert "engine_commit_candidates" not in out
    assert "channel" not in out and "version_string" not in out
    assert "not a Flutter library" in out["note"]


def test_the_same_bytes_named_libflutter_so_keep_the_documented_answer(tmp_path):
    # The documented input is a path to libflutter.so; a caller who names it
    # that still gets the engine lookup.
    blob = _blob(HASH, b"master", b"0.0.0.0")
    out = _analyze(tmp_path, "libflutter.so", blob)
    assert out["is_flutter"] is True
    assert out["engine_commit"] == HASH.decode()
    assert out["flutter_sdk_version"] == "unknown (commit: 8bef613)"
    # a NUL-framed "master" and a dotted number are not a channel or a version, even in the engine (pass-5 F-82)
    assert "channel" not in out and "version_string" not in out


def test_a_renamed_binary_with_a_dart_marker_is_still_recognised(tmp_path):
    # the marker a real engine carries: the Dart VM's version line (pass-5 F-82)
    blob = _blob(b'3.9.2 (stable) (Tue Aug 26 09:00:00 2025 +0000) on "android_arm64"', b"ab" * 20)
    out = _analyze(tmp_path, "renamed-but-flutter.so", blob)
    assert out["is_flutter"] is True
    assert out["dart_version_string"] == "3.9.2"
    assert out["engine_commit"] == "ab" * 20


def test_an_apk_libflutter_entry_is_trusted_by_its_name(tmp_path):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libflutter.so", _blob(HASH))
    result = FlutterHandler().flutter_version({"apk_path": str(apk), "abi": "arm64-v8a"})
    assert result["status"] == "ok"
    assert result["output"]["is_flutter"] is True
    assert result["output"]["engine_commit"] == HASH.decode()
