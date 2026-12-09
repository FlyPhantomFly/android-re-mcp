"""apk_decompile_java does not answer ok when jadx wrote nothing (pass-6 F-103).

jadx exits 0 on input it cannot read, so a file that is not an APK, dex, jar or aar came back ok with an
out_dir that was empty or did not exist. The live agent run found it on a host with jadx installed.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import android_re_mcp.handlers.static as static_mod
from android_re_mcp.handlers.static import StaticHandler


class _Proc:
    def __init__(self, rc, stdout="", stderr=""):
        self.returncode, self.stdout, self.stderr = rc, stdout, stderr


def _jadx(monkeypatch, write: bool, log: str = "", rc: int = 0):
    monkeypatch.setattr(static_mod, "_check_tool", lambda name: name == "jadx")
    monkeypatch.setattr(static_mod, "_find_cli", lambda name: "/fake/jadx" if name == "jadx" else None)

    def run(cmd, **_k):
        if write:
            out = Path(cmd[2]) / "sources" / "A.java"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text("class A {}")
        return _Proc(rc, stdout=log)

    monkeypatch.setattr(static_mod.subprocess, "run", run)


def test_rc0_with_no_output_is_an_error_carrying_jadxs_messages(tmp_path, monkeypatch):
    junk = tmp_path / "junk.apk"
    junk.write_bytes(b"not an apk" * 10)
    _jadx(monkeypatch, write=False, log="INFO  - loading ...\nERROR - Failed to load file: junk.apk\n")
    out = StaticHandler().apk_decompile_java({"apk_path": str(junk)})
    assert out["status"] == "error"
    assert "wrote no output" in out["error"] and "Failed to load file" in out["error"]


def test_a_missing_input_is_refused_before_jadx_runs(tmp_path, monkeypatch):
    _jadx(monkeypatch, write=True)
    out = StaticHandler().apk_decompile_java({"apk_path": str(tmp_path / "missing.apk")})
    assert out["status"] == "error" and "missing.apk" in out["error"]
    assert not (tmp_path / "missing_jadx").exists()


def test_files_left_by_an_earlier_run_do_not_count(tmp_path, monkeypatch):
    import os

    apk = tmp_path / "old.apk"
    apk.write_bytes(b"x")
    stale = tmp_path / "old_jadx" / "sources" / "Old.java"
    stale.parent.mkdir(parents=True)
    stale.write_text("class Old {}")
    os.utime(stale, (1_000_000, 1_000_000))
    _jadx(monkeypatch, write=False)
    assert StaticHandler().apk_decompile_java({"apk_path": str(apk)})["status"] == "error"


def test_a_run_with_jadx_errors_stays_ok_and_reports_the_count(tmp_path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"x")
    _jadx(monkeypatch, write=True, log="ERROR - finished with errors, count: 12\n")
    out = StaticHandler().apk_decompile_java({"apk_path": str(apk)})
    assert out["status"] == "ok" and out["output"]["jadx_errors"] == 12


def test_a_nonzero_jadx_exit_with_output_stays_ok_and_reports_the_count(tmp_path, monkeypatch):
    """pass-6 F-105: jadx exits 3 on a partial run that wrote the tree, not 0."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"x")
    _jadx(monkeypatch, write=True, log="ERROR - finished with errors, count: 2\n", rc=3)
    out = StaticHandler().apk_decompile_java({"apk_path": str(apk)})
    assert out["status"] == "ok" and out["output"]["jadx_errors"] == 2


def test_a_nonzero_jadx_exit_without_the_count_line_stays_an_error(tmp_path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"x")
    _jadx(monkeypatch, write=True, log="ERROR - unexpected crash\n", rc=1)
    out = StaticHandler().apk_decompile_java({"apk_path": str(apk)})
    assert out["status"] == "error"


@pytest.mark.skipif(shutil.which("jadx") is None, reason="jadx not installed")
def test_real_jadx_on_a_file_that_is_not_an_apk(tmp_path):
    junk = tmp_path / "junk.apk"
    junk.write_bytes(b"not an apk" * 10)
    out = StaticHandler().apk_decompile_java({"apk_path": str(junk)})
    assert out["status"] == "error"
