"""blutter_extract must hand Blutter an input it can actually consume.

Blutter accepts an .apk, or a DIRECTORY containing both libapp.so and
libflutter.so. It only accepts a bare libapp.so path together with
--dart-version. The handler used to pass the .so file in every case, so a
normal call died with "Cannot find libapp file" while reporting status
"error" with no cause (reproduced live).
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import flutter

FAKE_BLUTTER = """\
import json, os, sys
open(os.environ["BLUTTER_CAPTURE"], "w").write(json.dumps(sys.argv))
out = sys.argv[2]
os.makedirs(out, exist_ok=True)
open(os.path.join(out, "ida_script.py"), "w").write("# fake\\n")
"""


@pytest.fixture
def env(monkeypatch, tmp_path):
    tools = tmp_path / "tools"
    script = tools / "blutter" / "blutter.py"
    script.parent.mkdir(parents=True)
    script.write_text(FAKE_BLUTTER)
    monkeypatch.setattr(flutter, "tools_dir", lambda: tools)
    monkeypatch.setattr(flutter, "scratch_dir", lambda *parts: tmp_path / "scratch" / Path(*parts))
    capture = tmp_path / "argv.json"
    monkeypatch.setenv("BLUTTER_CAPTURE", str(capture))
    return tmp_path, capture


def _apk(path: Path, pair: bool = True) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF-app")
        if pair:
            zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF-flutter")
    return path


def test_apk_input_becomes_a_directory_with_both_libraries(env):
    tmp, capture = env
    apk = _apk(tmp / "app.apk")
    out = tmp / "out"
    result = flutter.FlutterHandler().blutter_extract(
        {"apk_path": str(apk), "output_dir": str(out)}
    )
    assert result["status"] == "ok", result
    argv = json.loads(capture.read_text())
    indir = Path(argv[1])
    assert indir.is_dir(), f"Blutter needs a directory, got {indir}"
    assert (indir / "libapp.so").read_bytes() == b"\x7fELF-app"
    assert (indir / "libflutter.so").read_bytes() == b"\x7fELF-flutter"
    assert "--dart-version" not in argv
    assert (out / "ida_script.py").is_file()


def test_apk_without_libflutter_names_the_missing_entry(env):
    tmp, _ = env
    apk = _apk(tmp / "app.apk", pair=False)
    result = flutter.FlutterHandler().blutter_extract({"apk_path": str(apk)})
    assert result["status"] == "error"
    assert "libflutter.so" in result["error"], result


def test_apk_with_dart_version_does_not_require_libflutter(env):
    tmp, capture = env
    apk = _apk(tmp / "app.apk", pair=False)
    result = flutter.FlutterHandler().blutter_extract(
        {"apk_path": str(apk), "dart_version": "3.4.2_android_arm64"})
    assert result["status"] == "ok", result
    argv = json.loads(capture.read_text())
    assert Path(argv[1]).name == "libapp.so" and Path(argv[1]).is_file()
    assert "--dart-version" in argv


def test_bare_libapp_without_libflutter_is_refused_clearly(env):
    tmp, _ = env
    so = tmp / "libapp.so"
    so.write_bytes(b"\x7fELF-app")
    result = flutter.FlutterHandler().blutter_extract({"so_path": str(so)})
    assert result["status"] == "error"
    assert "libflutter.so" in result["error"], result


def test_sibling_libflutter_is_used_as_a_directory(env):
    tmp, capture = env
    so = tmp / "libapp.so"
    so.write_bytes(b"\x7fELF-app")
    (tmp / "libflutter.so").write_bytes(b"\x7fELF-flutter")
    result = flutter.FlutterHandler().blutter_extract({"so_path": str(so)})
    assert result["status"] == "ok", result
    argv = json.loads(capture.read_text())
    indir = Path(argv[1])
    assert indir.is_dir() and (indir / "libflutter.so").is_file()


def test_dart_version_passes_the_file_and_the_flag(env):
    tmp, capture = env
    so = tmp / "libapp.so"
    so.write_bytes(b"\x7fELF-app")
    result = flutter.FlutterHandler().blutter_extract(
        {"so_path": str(so), "dart_version": "3.4.2_android_arm64"}
    )
    assert result["status"] == "ok", result
    argv = json.loads(capture.read_text())
    assert Path(argv[1]).is_file(), argv
    assert "--dart-version" in argv
    assert argv[argv.index("--dart-version") + 1] == "3.4.2_android_arm64"
