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
mode = os.environ.get("FAKE_BLUTTER_MODE", "ok")
os.makedirs(out, exist_ok=True)
# the layout upstream's main.cpp writes: asm/, ida_script/addNames.py, pp.txt, objs.txt, blutter_frida.js
if mode in ("ok", "partial_fail"):
    os.makedirs(os.path.join(out, "asm"), exist_ok=True)
    open(os.path.join(out, "asm", "libapp.txt"), "w").write("asm written by this run" + chr(10))
if mode == "ok":
    os.makedirs(os.path.join(out, "ida_script"), exist_ok=True)
    open(os.path.join(out, "ida_script", "addNames.py"), "w").write("# fake" + chr(10))
    open(os.path.join(out, "pp.txt"), "w").write("pp")
    open(os.path.join(out, "objs.txt"), "w").write("objs")
    open(os.path.join(out, "blutter_frida.js"), "w").write("// frida")
if mode == "silent_stderr":
    print("Dart version: 2.18.6, Snapshot: b6d0a1f0, Target: android arm64")
    print("flags: product dedup_instructions", file=sys.stderr)
    print("exception: Precompiled runtime requires a precompiled snapshot",
          file=sys.stderr)
if mode == "fail_stderr":
    print("error: cannot parse snapshot header", file=sys.stderr)
print("fake blutter, mode " + mode)
sys.exit(1 if mode in ("fail", "partial_fail") else 3 if mode == "fail_stderr" else 0)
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
    assert (out / "ida_script" / "addNames.py").is_file()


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
    assert (out_dir / "ida_script" / "addNames.py").is_file()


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


# ── pass-2 F-27 / F-51: what ok means, and which files are reported ────────

def _stale_output(out: Path) -> None:
    """What an earlier run left in an explicit output folder."""
    (out / "asm").mkdir(parents=True)
    (out / "asm" / "libapp.txt").write_text("stale")
    (out / "pp.txt").write_text("stale")


def test_a_good_run_reports_the_files_blutter_really_writes(env):
    tmp, _ = env
    out = tmp / "out"
    result = flutter.FlutterHandler().blutter_extract({"apk_path": str(_apk(tmp / "app.apk")), "output_dir": str(out)})
    assert result["status"] == "ok", result
    files = result["output"]["files"]
    assert set(files) == {"asm_dir", "ida_script", "frida_script", "pp_txt", "objs_txt"}
    assert all(files.values()), files
    assert Path(files["ida_script"]) == out / "ida_script" / "addNames.py"
    assert Path(files["asm_dir"]) == out / "asm"
    assert "addNames.py" in result["output"]["note"]
    assert "ghidra" not in result["output"]["note"].lower()


def test_a_failed_run_over_a_stale_output_folder_is_an_error(env, monkeypatch):
    tmp, _ = env
    out = tmp / "out"
    _stale_output(out)
    monkeypatch.setenv("FAKE_BLUTTER_MODE", "fail")
    result = flutter.FlutterHandler().blutter_extract({"apk_path": str(_apk(tmp / "app.apk")), "output_dir": str(out)})
    assert result["status"] == "error"
    assert result["output"]["returncode"] == 1
    assert "exited 1" in result["error"]
    assert "fake blutter, mode fail" in result["output"]["raw_tail"]


def test_exit_zero_without_new_asm_files_is_an_error(env, monkeypatch):
    tmp, _ = env
    out = tmp / "out"
    _stale_output(out)
    monkeypatch.setenv("FAKE_BLUTTER_MODE", "silent")
    result = flutter.FlutterHandler().blutter_extract({"apk_path": str(_apk(tmp / "app.apk")), "output_dir": str(out)})
    assert result["status"] == "error"
    assert "no new files under asm/" in result["error"]
    assert result["output"]["files"]["asm_dir"] == str(out / "asm"), "what is on disk is still listed"


def test_a_rerun_that_rewrites_the_asm_files_counts_as_fresh(env):
    tmp, _ = env
    out = tmp / "out"
    _stale_output(out)
    result = flutter.FlutterHandler().blutter_extract({"apk_path": str(_apk(tmp / "app.apk")), "output_dir": str(out)})
    assert result["status"] == "ok", result
    assert (out / "asm" / "libapp.txt").read_text().startswith("asm written by this run")


def test_a_non_zero_exit_with_partial_output_is_an_error_that_keeps_the_files(env, monkeypatch):
    tmp, _ = env
    monkeypatch.setenv("FAKE_BLUTTER_MODE", "partial_fail")
    out = tmp / "out"
    result = flutter.FlutterHandler().blutter_extract({"apk_path": str(_apk(tmp / "app.apk")), "output_dir": str(out)})
    assert result["status"] == "error"
    assert result["output"]["files"]["asm_dir"] == str(out / "asm")
    assert result["output"]["files"]["pp_txt"] is None


def test_the_dart_version_flag_documents_blutters_tag_format():
    from android_re_mcp.server import TOOL_SCHEMAS

    schema = next(t for t in TOOL_SCHEMAS if t["name"] == "blutter_extract")
    assert "3.4.2_android_arm64" in schema["inputSchema"]["properties"]["dart_version"]["description"]
    assert "ghidra_script" not in schema["description"] and "pp/" not in schema["description"]
    assert "addNames.py" in schema["description"]


def test_silent_analysis_failure_carries_blutters_own_diagnostic(env, monkeypatch):
    """F-62: blutter.py exits 0 after its analysis step failed and prints the
    diagnostic to stderr (live on a Dart 2.18.6 app: 'exception: Precompiled
    runtime requires a precompiled snapshot'). The old error text — 'Blutter
    exited 0 but wrote no new files under asm/' — and the old
    `stdout or stderr` tail both dropped that line; the error must carry the
    tail of Blutter's own output the way F-60 does for Hermes."""
    tmp, capture = env
    monkeypatch.setenv("FAKE_BLUTTER_MODE", "silent_stderr")
    apk = _apk(tmp / "app.apk")
    out = flutter.FlutterHandler().blutter_extract(
        {"apk_path": str(apk), "output_dir": str(tmp / "out")})
    assert out["status"] == "error"
    assert "no new files under asm/" in out["error"]
    assert "Precompiled runtime requires a precompiled snapshot" in out["error"]
    assert "Dart version: 2.18.6" in out["error"]


def test_non_zero_exit_error_text_carries_blutters_own_output(env, monkeypatch):
    tmp, capture = env
    monkeypatch.setenv("FAKE_BLUTTER_MODE", "fail_stderr")
    apk = _apk(tmp / "app.apk")
    out = flutter.FlutterHandler().blutter_extract(
        {"apk_path": str(apk), "output_dir": str(tmp / "out")})
    assert out["status"] == "error"
    assert "exited 3" in out["error"]
    assert "cannot parse snapshot header" in out["error"]
