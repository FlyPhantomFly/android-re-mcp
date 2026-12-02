"""apktoolbin: the pinned-apktool invocation resolver.

The pin must govern invocation, not just the download: the handlers run
`java -jar <pinned jar>` and never consult a system `apktool` on PATH (a
host with a different apktool earlier on PATH would otherwise get silent
version drift — 3.0.3 breaks the build path). No real jar, java or
network is needed: the version probe is faked at the subprocess boundary.
"""

from __future__ import annotations

import shutil

import pytest

from android_re_mcp.handlers import apktoolbin


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    jar = tmp_path / "tools" / "apktool.jar"
    jar.parent.mkdir(parents=True, exist_ok=True)
    jar.write_bytes(b"PK fake jar")
    monkeypatch.setattr(apktoolbin, "tools_dir", lambda: tmp_path / "tools")
    return jar


@pytest.fixture
def fake_java(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/java" if name == "java" else None)
    return "/usr/bin/java"


def test_resolves_to_java_minus_jar_with_version(fake_tools, fake_java, monkeypatch):
    def fake_run(cmd, **kwargs):
        assert cmd[:3] == ["/usr/bin/java", "-jar", str(fake_tools)]
        assert cmd[3] == "--version"
        return type("P", (), {"returncode": 0, "stdout": "2.12.1\n", "stderr": ""})

    monkeypatch.setattr(apktoolbin.subprocess, "run", fake_run)
    prefix, version = apktoolbin.resolve_apktool()
    assert prefix == ["/usr/bin/java", "-jar", str(fake_tools)]
    assert version == "2.12.1"


def test_version_probe_failure_is_tolerated(fake_tools, fake_java, monkeypatch):
    """The sha256 pin is the authority on identity; a failed --version probe
    (odd vendors, wrapped output) never blocks a working jar."""
    monkeypatch.setattr(apktoolbin.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    prefix, version = apktoolbin.resolve_apktool()
    assert prefix == ["/usr/bin/java", "-jar", str(fake_tools)]
    assert version == ""


def test_missing_jar_is_a_missing_tool_with_the_remedy(tmp_path, monkeypatch):
    monkeypatch.setattr(apktoolbin, "tools_dir", lambda: tmp_path / "empty-tools")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/java" if name == "java" else None)
    result = apktoolbin.resolve_apktool("apk_decompile")
    assert result["status"] == "missing_tool"
    assert result["tool"] == "apk_decompile"
    assert "apktool.jar not found" in result["error"]
    assert "--setup" in result["hint"]


def test_missing_java_is_a_missing_tool(fake_tools, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    result = apktoolbin.resolve_apktool()
    assert result["status"] == "missing_tool"
    assert "java not found" in result["error"]


def test_config_override_wins(tmp_path, fake_tools, fake_java, monkeypatch):
    other = tmp_path / "custom" / "my-apktool.jar"
    other.parent.mkdir(parents=True)
    other.write_bytes(b"PK custom jar")
    config = tmp_path / "config.toml"
    config.write_text(f'[apktool]\njar_path = "{other}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(config))

    prefix, _version = apktoolbin.resolve_apktool()
    assert prefix == ["/usr/bin/java", "-jar", str(other)], \
        "an operator-supplied jar overrides the pinned default"


def test_system_apktool_on_path_is_ignored(fake_tools, fake_java, monkeypatch, tmp_path):
    """A host with another apktool earlier on PATH must not change what runs:
    the resolver goes to the pinned jar directly."""
    decoy = tmp_path / "decoy-apktool"
    decoy.write_text("#!/bin/sh\nexit 1\n")
    decoy.chmod(0o755)
    monkeypatch.setattr(
        shutil, "which",
        lambda name: "/usr/bin/java" if name == "java"
        else (str(decoy) if name == "apktool" else None))
    prefix, version = apktoolbin.resolve_apktool()
    assert prefix == ["/usr/bin/java", "-jar", str(fake_tools)], \
        "PATH apktool is never consulted; the pinned jar runs"
    assert version == ""
    assert prefix == ["/usr/bin/java", "-jar", str(fake_tools)], \
        "PATH apktool is never consulted; the pinned jar runs"
    assert version == ""
