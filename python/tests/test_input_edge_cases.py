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
    with pytest.raises(ValueError, match="package"):
        MemoryHandler().memory_read({"package": "a" * 300})
