"""Round-10 upgrade path: a stale pinned jar is reported missing, not ready.

`install_all_missing_tools` (used by `--setup`) only installs tools whose
`available` is False. Before round 10 the dexfile-cli check returned True
whenever the jar path existed, so a machine with the old 0.2.2 jar would
never pick up a new pin — `--setup` said "found". `_check_java_jar` now
compares the installed jar's sha256 with the pin.
"""

from __future__ import annotations

import hashlib

import pytest

from android_re_mcp.setup import check_tools as ct


@pytest.fixture
def fake_java(monkeypatch):
    monkeypatch.setattr(ct.shutil, "which", lambda cmd: "/fake/java" if cmd == "java" else None)
    monkeypatch.setattr(ct, "_probe_java_version", lambda java: (17, 0))


def _jar(tmp_path, data: bytes):
    jar = tmp_path / "dexfile-cli.jar"
    jar.write_bytes(data)
    return jar, hashlib.sha256(data).hexdigest()


def test_matching_pin_reports_available(tmp_path, fake_java):
    jar, sha = _jar(tmp_path, b"PK\x03\x04 pinned bytes")
    status = ct._check_java_jar("dexfile-cli", str(jar), min_java=(17, 0), pin_sha=sha)
    assert status.available is True, status
    assert status.path == str(jar)


def test_stale_jar_is_reported_and_reinstall_hinted(tmp_path, fake_java):
    jar, _ = _jar(tmp_path, b"PK\x03\x04 old 0.2.2 bytes")
    status = ct._check_java_jar("dexfile-cli", str(jar), min_java=(17, 0),
                                pin_sha="ab" * 32)
    assert status.available is False, status
    assert "stale" in (status.error or "")
    assert "setup" in (status.install_hint or "").lower() or "install_tool" in (
        status.install_hint or "").lower()


def test_no_pin_keeps_the_existence_check(tmp_path, fake_java):
    jar, _ = _jar(tmp_path, b"any bytes")
    status = ct._check_java_jar("dexfile-cli", str(jar), min_java=(17, 0))
    assert status.available is True


def test_the_signer_pin_is_readable_and_applied(tmp_path, fake_java):
    sha = ct._signer_pin_sha()
    assert isinstance(sha, str) and len(sha) == 64
    jar, _ = _jar(tmp_path, b"not the pinned signer")
    status = ct._check_java_jar("uber-apk-signer", str(jar), pin_sha=sha,
                                hint="install_tool uber-apk-signer")
    assert status.available is False and "stale" in (status.error or "")
    assert "dexfile-cli" not in (status.install_hint or "")


def test_the_real_pin_is_readable_and_applied(fake_java, tmp_path):
    """The dexfile-cli entry passes the actual pin sha (not None)."""
    sha = ct._dexfile_pin_sha()
    assert isinstance(sha, str) and len(sha) == 64
    jar, _ = _jar(tmp_path, b"not the pinned jar")
    status = ct._check_java_jar("dexfile-cli", str(jar), min_java=(17, 0), pin_sha=sha)
    assert status.available is False and "stale" in (status.error or "")
