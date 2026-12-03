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
arg = {"argv": sys.argv,
       "input_is_dir": os.path.isdir(sys.argv[1]),
       "input_files": sorted(os.listdir(sys.argv[1])) if os.path.isdir(sys.argv[1]) else None,
       "input_is_file": os.path.isfile(sys.argv[1]),
       "input_head": open(sys.argv[1], "rb").read(16).hex() if os.path.isfile(sys.argv[1]) else None}
open(os.environ["BLUTTER_CAPTURE"], "w").write(json.dumps(arg))
out = sys.argv[2]
os.makedirs(out, exist_ok=True)
open(os.path.join(out, "ida_script.py"), "w").write("# fake" + chr(10))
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
    rec = json.loads(capture.read_text())
    assert rec["input_is_dir"] is True, rec
    assert rec["input_files"] == ["libapp.so", "libflutter.so"], rec
    assert "--dart-version" not in rec["argv"]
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
    rec = json.loads(capture.read_text())
    assert rec["input_is_file"] is True and rec["input_is_dir"] is False, rec
    assert rec["input_head"].startswith("7f454c462d617070"), rec
    assert "--dart-version" in rec["argv"]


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
    rec = json.loads(capture.read_text())
    assert rec["input_is_dir"] is True and rec["input_files"] == ["libapp.so", "libflutter.so"], rec


def test_dart_version_passes_the_file_and_the_flag(env):
    tmp, capture = env
    so = tmp / "libapp.so"
    so.write_bytes(b"\x7fELF-app")
    result = flutter.FlutterHandler().blutter_extract(
        {"so_path": str(so), "dart_version": "3.4.2_android_arm64"}
    )
    assert result["status"] == "ok", result
    rec = json.loads(capture.read_text())
    assert rec["input_is_file"] is True, rec
    assert "--dart-version" in rec["argv"]
    assert rec["argv"][rec["argv"].index("--dart-version") + 1] == "3.4.2_android_arm64"


def test_staged_input_copies_are_cleaned_up(env):
    """The staged libapp/libflutter copies under scratch/ used to persist
    forever (15-30 MB per call, nothing swept them)."""
    tmp_path, _capture = env
    apk = _apk(tmp_path / "f.apk")
    out = flutter.FlutterHandler().blutter_extract({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    flutter_root = tmp_path / "scratch" / "flutter"
    leftovers = [d for d in flutter_root.iterdir() if d.is_dir()] if flutter_root.exists() else []
    assert leftovers == [], f"staged input dirs leaked: {leftovers}"
    # the OUTPUT dir survives (the caller reads the scripts from it)
    out_dir = Path(out["output"]["output_dir"])
    assert (out_dir / "ida_script.py").is_file()


def test_stale_staged_dirs_are_swept(env):
    """A crashed earlier call left its staged dir behind; the next call prunes
    it instead of letting scratch/ grow without bound."""
    tmp_path, _capture = env
    import os
    stale = tmp_path / "scratch" / "flutter" / "input-stale"
    stale.mkdir(parents=True)
    (stale / "libapp.so").write_bytes(b"\x7fELF-old")
    import time as _time
    _old = _time.time() - 7200
    os.utime(stale, (_old, _old))

    apk = _apk(tmp_path / "f.apk")
    out = flutter.FlutterHandler().blutter_extract({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    assert not stale.exists(), "the stale staged dir survived the sweep"
