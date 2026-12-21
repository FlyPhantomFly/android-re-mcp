"""pass-2 F-33: a config.toml that exists but cannot be loaded is not the same as no config.

``_read`` swallowed FileNotFound, Permission and ValueError alike, so one stray quote in a
``[signing]`` section made the whole user config vanish and ``apk_sign`` signed with the debug
key although a release keystore was configured. The loader now tells "absent" from
"unreadable or invalid", warns once, shows up in the tool check and the startup log, and the
two tools that choose a signing key refuse to run.
"""

from __future__ import annotations

import logging
import subprocess
import zipfile

import pytest

from android_re_mcp import config as config_mod
from android_re_mcp.config import config_problem, load_config

BROKEN = '[signing]\nkeystore_path = "/home/me/release.jks"\nkeystore_password = "p@ss"word"\nkey_alias = "release"\n'
GOOD = '[signing]\nkeystore_path = "/home/me/release.jks"\nkeystore_password = "p@ssword"\nkey_alias = "release"\n'


@pytest.fixture()
def cfg(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(path))
    monkeypatch.setattr(config_mod, "_LOGGED", set())
    return path


# ── the loader ──────────────────────────────────────────────────────────────

def test_an_absent_config_is_not_a_problem(cfg):
    assert config_problem() is None
    assert load_config()["signing"]["keystore_path"] == ""  # the packaged default


def test_a_valid_config_loads_and_is_not_a_problem(cfg):
    cfg.write_text(GOOD)
    assert config_problem() is None
    assert load_config()["signing"]["keystore_path"] == "/home/me/release.jks"


def test_invalid_toml_is_a_problem_that_names_the_file_and_the_position(cfg):
    cfg.write_text(BROKEN)
    problem = config_problem()
    assert problem is not None and str(cfg) in problem
    assert "is not valid TOML" in problem and "line 3" in problem


def test_bytes_that_are_not_utf8_are_a_problem(cfg):
    cfg.write_bytes(b"\xff\xfe[signing]\n")
    assert "is not valid TOML" in (config_problem() or "")


def test_a_directory_in_the_files_place_is_a_problem(cfg):
    cfg.mkdir()
    assert "cannot be read" in (config_problem() or "")


def test_a_permission_error_is_a_problem(cfg, monkeypatch):
    cfg.write_text(GOOD)
    real_open = open

    def deny(path, *a, **k):
        if str(path) == str(cfg):
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", deny)
    assert "cannot be read (Permission denied)" in (config_problem() or "")


def test_a_broken_file_still_degrades_load_config_to_the_defaults(cfg):
    cfg.write_text(BROKEN)
    assert load_config()["signing"]["keystore_path"] == "", "the broken file's values must not leak through"


def test_the_problem_is_logged_once_per_distinct_problem(cfg, caplog):
    cfg.write_text(BROKEN)
    with caplog.at_level(logging.WARNING, logger="android_re_mcp.config"):
        for _ in range(4):
            load_config()
            config_problem()
    mine = [r for r in caplog.records if str(cfg) in r.getMessage()]
    assert len(mine) == 1, [r.getMessage() for r in mine]
    cfg.write_text("[signing\n")  # a different problem is a new warning
    with caplog.at_level(logging.WARNING, logger="android_re_mcp.config"):
        config_problem()
    assert len([r for r in caplog.records if str(cfg) in r.getMessage()]) == 2


# ── tools that choose a signing key refuse ──────────────────────────────────

def _signer_env(tmp_path, monkeypatch, cfg_text):
    """A signer jar that exists, an APK, and a subprocess that must NOT run."""
    jar = tmp_path / "uber-apk-signer.jar"
    jar.write_bytes(b"FAKE-JAR")
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(tmp_path / "config.toml"))
    (tmp_path / "config.toml").write_text(cfg_text.replace("[signing]\n", f'[signing]\njar_path = "{jar}"\n', 1))
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", "<manifest/>")

    def must_not_run(*a, **k):
        raise AssertionError(f"the signer ran with a config it could not load: {a[0] if a else k}")

    monkeypatch.setattr(subprocess, "run", must_not_run)
    return apk


def test_apk_sign_refuses_to_debug_sign_when_the_config_cannot_be_loaded(tmp_path, monkeypatch):
    from android_re_mcp.handlers.signing import SigningHandler

    monkeypatch.setattr(config_mod, "_LOGGED", set())
    apk = _signer_env(tmp_path, monkeypatch, BROKEN)
    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "error" and out["tool"] == "uber-apk-signer", out
    assert "Refusing to sign" in out["error"] and "debug key" in out["error"]
    assert str(tmp_path / "config.toml") in out["error"] and "line 4" in out["error"]
    assert "tomllib" in out["hint"]


def test_apk_rebuild_sign_inherits_the_refusal(tmp_path, monkeypatch):
    from android_re_mcp.handlers import apktoolbin
    from android_re_mcp.handlers.signing import SigningHandler

    monkeypatch.setattr(config_mod, "_LOGGED", set())
    _signer_env(tmp_path, monkeypatch, BROKEN)
    monkeypatch.setattr(apktoolbin, "resolve_apktool", lambda *a, **k: (["apktool"], "2.12.1"))
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", ""))  # apktool b "succeeds"
    (tmp_path / "smali").mkdir()
    out = SigningHandler().apk_rebuild_sign({"smali_dir": str(tmp_path / "smali")})
    assert out["status"] == "error" and "Refusing to sign" in out["error"], out


def test_inject_gadget_refuses_before_doing_any_work(tmp_path, monkeypatch):
    from android_re_mcp.handlers import apktoolbin
    from android_re_mcp.handlers.patcher import PatcherHandler

    monkeypatch.setattr(config_mod, "_LOGGED", set())
    apk = _signer_env(tmp_path, monkeypatch, BROKEN)
    monkeypatch.setattr(apktoolbin, "resolve_apktool", lambda *a, **k: (["apktool"], "2.12.1"))
    out = PatcherHandler().inject_gadget({"apk_path": str(apk)})
    assert out["status"] == "error" and out["tool"] == "inject_gadget", out
    assert "Refusing to sign" in out["error"]
    assert not (tmp_path / "app_gadget_work").exists(), "no apktool work may start"


def test_a_healthy_config_does_not_trip_the_gate(tmp_path, monkeypatch):
    from android_re_mcp.handlers.signing import signing_config_error

    monkeypatch.setattr(config_mod, "_LOGGED", set())
    _signer_env(tmp_path, monkeypatch, GOOD)
    assert signing_config_error() is None
    (tmp_path / "config.toml").unlink()
    assert signing_config_error() is None


# ── visibility ──────────────────────────────────────────────────────────────

def test_the_tool_check_reports_a_broken_config_and_only_then(cfg):
    from android_re_mcp.setup.check_tools import check_all_tools

    cfg.write_text(GOOD)
    assert "config.toml" not in check_all_tools(read_only=True)["tools"]
    cfg.write_text(BROKEN)
    report = check_all_tools(read_only=True)
    row = report["tools"]["config.toml"]
    assert row["available"] is False and row["kind"] == "config"
    assert row["path"] == str(cfg) and "is not valid TOML" in row["error"]
    assert "apk_sign" in row["used_by"]
    assert report["status"] == "degraded" and report["summary"]["missing"] >= 1


def test_server_startup_logs_a_broken_config(cfg, caplog):
    from android_re_mcp.server import create_server

    cfg.write_text(BROKEN)
    with caplog.at_level(logging.WARNING):
        create_server()
    assert any(str(cfg) in r.getMessage() and "is not valid TOML" in r.getMessage() for r in caplog.records)
