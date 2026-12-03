"""Hostile-but-schema-valid input: oversized paths, glob characters, non-ASCII text.

Reproduced live before the fixes (reports/evidence-patchfix/fixesv2-repro.txt):
the guard passed a 300-character component through and the handler's first
exists() raised a raw OSError; apk_build_check missed the .bak backups next to
a name containing brackets; memory_write reported characters while the size
cap counts bytes, and a 300-character package name escaped as a raw OSError
from mkdir.
"""

from __future__ import annotations

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers.apkops import ApkOpsHandler
from android_re_mcp.handlers.memory import MemoryHandler


# ── guard: paths the filesystem cannot hold ──────────────────────────────


@pytest.mark.parametrize(
    "value",
    ["x" * 256, "/tmp/" + "x" * 300, "/" + "/".join(["d" * 100] * 50)],
)
def test_guard_refuses_paths_past_the_filesystem_limits(value):
    with pytest.raises(guard.GuardError, match="too long"):
        guard.check_path(value, "apk_path", "apk_analyze_full")


def test_guard_accepts_a_name_at_the_component_limit(tmp_path):
    guard.check_path(str(tmp_path / ("x" * 255)), "apk_path", "apk_analyze_full")


def test_validate_turns_an_oversized_path_into_a_refusal_not_an_exception():
    with pytest.raises(guard.GuardError):
        guard.validate("manifest_parse", {"apk_path": "x" * 3000})


def test_path_length_boundary_is_4095_not_4096():
    """PATH_MAX includes the NUL: a 4096-byte path is already too long."""
    parts = ["a" * 255] * 15 + ["a" * 254]
    path_4095 = "/" + "/".join(parts)
    assert len(path_4095) == 4095
    guard.check_path(path_4095, "apk_path", "apk_analyze_full")
    with pytest.raises(guard.GuardError, match="too long"):
        guard.check_path(path_4095 + "a", "apk_path", "apk_analyze_full")


def test_protected_home_is_matched_through_a_symlink(isolated_env, tmp_path):
    real = tmp_path / "real-ssh"
    real.mkdir()
    (real / "id_ed25519").write_text("key")
    (isolated_env / ".ssh").symlink_to(real, target_is_directory=True)
    with pytest.raises(guard.GuardError, match="protected location"):
        guard.check_path(str(isolated_env / ".ssh" / "id_ed25519"),
                         "local", "adb_push")


def test_relocated_user_config_is_protected(isolated_env, tmp_path, monkeypatch):
    """XDG/ANDROID_RE_MCP_CONFIG moves signing passwords and the ProxyPin
    token; the guard must protect the file the server actually reads."""
    config = tmp_path / "xdg" / "android-re-mcp" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text('[signing]\nkeystore_password = "secret"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(config))
    with pytest.raises(guard.GuardError, match="user config"):
        guard.check_path(str(config), "local", "adb_push")


def test_pem_path_refuses_a_leading_dash_and_oversized_value(tmp_path):
    with pytest.raises(guard.GuardError, match="must not start"):
        guard.validate("mitm_install_ca", {"pem_path": "-noverify"})
    with pytest.raises(guard.GuardError, match="too long"):
        guard.validate("mitm_install_ca", {"pem_path": "/" + "a" * 4100})


# ── apk_build_check: backup detection must treat the file name literally ──


def test_build_check_finds_backups_next_to_a_name_with_brackets(tmp_path):
    apk = tmp_path / "app[1].apk"
    apk.write_bytes(b"not a real apk")
    (tmp_path / "app[1].apk.bak").write_bytes(b"x")
    out = ApkOpsHandler().apk_build_check({"apk_path": str(apk)})["output"]
    assert any(w["code"] == "PENDING_EDITS" for w in out["warnings"])


def test_build_check_survives_a_name_ending_in_a_star(tmp_path):
    apk = tmp_path / "star*"
    apk.write_bytes(b"not a real apk")
    # no raw exception may escape either way; the missed-backup half is the
    # reproducible bug (glob.escape), this half guards the rewrite
    result = ApkOpsHandler().apk_build_check({"apk_path": str(apk)})
    assert result["status"] in {"ok", "error"}


# ── memory tools ─────────────────────────────────────────────────────────


def test_memory_write_reports_bytes_not_characters():
    out = MemoryHandler().memory_write({"package": "com.example.app", "content": "ünï✓"})
    assert out["output"]["bytes_written"] == len("ünï✓".encode("utf-8"))
    assert out["output"]["bytes_written"] > len("ünï✓")


def test_memory_rejects_a_package_name_too_long_to_be_a_folder():
    out = MemoryHandler().memory_read({"package": "a" * 300})
    assert out["status"] == "error", out
    assert "package" in out["error"]
