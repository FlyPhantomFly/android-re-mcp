"""B3: the java-version probe behind check_tools' _check_java_jar.

dexfile-cli is compiled to Java 17 bytecode (class major 61) — an older
JVM dies with UnsupportedClassVersionError on every invocation, which
reads as a broken tool. The probe parses `java -version` (17.0.x and the
legacy 1.8.0_x scheme), skips JAVA_TOOL_OPTIONS banner noise, fails OPEN
on unparseable output (an odd JVM vendor must not break availability),
and keeps the java-not-found branch distinct.
"""

from __future__ import annotations

import pytest

from android_re_mcp.setup import check_tools as ct


@pytest.fixture
def java_env(monkeypatch, tmp_path):
    """Pin `shutil.which("java")` and fake `java -version` output."""
    jar = tmp_path / "dexfile-cli.jar"
    jar.write_bytes(b"PK\x03\x04")  # exists, content irrelevant here
    monkeypatch.setattr(ct.shutil, "which", lambda cmd: "/fake/java" if cmd == "java" else None)
    return jar


def fake_version(monkeypatch, stderr: str, returncode: int = 0):
    def run(argv, **kwargs):
        class P:
            pass

        P.returncode = returncode
        P.stdout = ""
        P.stderr = stderr
        return P()

    monkeypatch.setattr(ct.subprocess, "run", run)


def test_new_scheme_version_parsed(java_env, monkeypatch):
    fake_version(monkeypatch, 'openjdk version "17.0.5" 2024-10-15\n')
    status = ct._check_java_jar("dexfile-cli", str(java_env), min_java=(17, 0))
    assert status.available is True
    assert status.java_version == "17.0"
    assert status.version is None, "no artifact version is known for a bare jar check"


def test_legacy_scheme_parsed(java_env, monkeypatch):
    fake_version(monkeypatch, 'java version "1.8.0_392"\n')
    status = ct._check_java_jar("dexfile-cli", str(java_env), min_java=(17, 0))
    assert status.available is False
    # 1.8.0_x is normalized to the effective version: Java 8
    assert "8.0" in (status.error or "") and "too old" in (status.error or "")
    assert "17" in (status.error or ""), "the error names the required version"


def test_java_tool_options_noise_skipped(java_env, monkeypatch):
    stderr = ("Picked up JAVA_TOOL_OPTIONS: -Xmx2g\n"
              'openjdk version "21.0.1" 2024-10-15\n'
              "OpenJDK Runtime Environment Temurin-21.0.1+12\n")
    fake_version(monkeypatch, stderr)
    status = ct._check_java_jar("dexfile-cli", str(java_env), min_java=(17, 0))
    assert status.available is True
    assert status.java_version == "21.0", "the banner line after the noise is the real version"


def test_unparseable_fails_open(java_env, monkeypatch):
    fake_version(monkeypatch, "some entirely nonstandard vm banner\n")
    status = ct._check_java_jar("dexfile-cli", str(java_env), min_java=(17, 0))
    assert status.available is True, "an odd JVM banner must not break availability"
    assert "unknown" in (status.java_version or "")


def test_java_not_found_branch_distinct(java_env, monkeypatch):
    monkeypatch.setattr(ct.shutil, "which", lambda cmd: None)
    status = ct._check_java_jar("dexfile-cli", str(java_env), min_java=(17, 0))
    assert status.available is False
    assert status.error == "java not found on PATH — required to run the jar", \
        "the not-found branch must stay distinct from the too-old branch"


def test_jar_missing_still_reports_jar_error(java_env, monkeypatch):
    fake_version(monkeypatch, 'openjdk version "17.0.5" 2024-10-15\n')
    status = ct._check_java_jar("dexfile-cli", "/nonexistent/dexfile-cli.jar", min_java=(17, 0))
    assert status.available is False
    assert "JAR not found" in (status.error or "")


def test_known_artifact_version_is_not_replaced_by_the_jvm_version(java_env, monkeypatch):
    """apktool's row used to say "21.0" (the JVM) instead of 2.12.1."""
    fake_version(monkeypatch, 'openjdk version "21.0.13.1" 2026-11-17\n')
    status = ct._check_java_jar(
        "apktool", str(java_env), min_java=(8, 0), tool_version="2.12.1"
    )
    assert status.available is True
    assert status.version == "2.12.1"
    assert status.java_version == "21.0"
    payload = status.to_dict()
    assert payload["version"] == "2.12.1" and payload["java_version"] == "21.0"
