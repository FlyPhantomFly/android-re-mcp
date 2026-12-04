"""pass-2 F-31: --setup and --setup --plan see tools that live in the tools folder.

``ensure_tools_on_path()`` ran only on the server-start path, after the --plan and --setup branches had already
returned, so a jadx extracted to ``<tools>/jadx/bin`` looked missing: the plan said "install" and every ``--setup``
downloaded and replaced it (the same for platform-tools, scrcpy and il2cppdumper).
"""

from __future__ import annotations

import os

import pytest

from android_re_mcp import __main__ as entry
from android_re_mcp.setup import install_tool as installer


@pytest.fixture
def tools(tmp_path, monkeypatch):
    folder = tmp_path / "tools"
    jadx = folder / "jadx" / "bin" / "jadx"
    jadx.parent.mkdir(parents=True)
    jadx.write_text("#!/bin/sh\necho 1.5.6\n")
    jadx.chmod(0o755)
    bare = tmp_path / "bare"
    bare.mkdir()
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(folder))
    monkeypatch.setattr(installer, "_PLAN_ONLY", False)  # main() sets it for --plan and never clears it
    monkeypatch.setenv("PATH", str(bare))  # nothing but an empty directory: only the tools folder can provide jadx
    return folder


def _run(monkeypatch, *argv) -> int:
    monkeypatch.setattr("sys.argv", ["android-re-mcp", *argv])
    with pytest.raises(SystemExit) as exc:
        entry.main()
    return exc.value.code


def _jadx_line(out: str) -> str:
    return next(line for line in out.splitlines() if " jadx:" in line)


def test_the_plan_sees_a_jadx_that_is_in_the_tools_folder(tools, monkeypatch, capsys):
    assert _run(monkeypatch, "--setup", "--plan") == 0
    line = _jadx_line(capsys.readouterr().out)
    assert "[=]" in line and "already available" in line, line


def test_setup_does_not_reinstall_a_tool_the_tools_folder_already_has(tools, monkeypatch, capsys):
    installed = []
    monkeypatch.setattr(installer, "install_tool", lambda name: installed.append(name) or {"status": "ok"})
    assert _run(monkeypatch, "--setup") == 0
    assert "jadx" not in installed
    assert "[+] Found: jadx (ready)" in capsys.readouterr().out


def test_a_tool_that_is_really_missing_is_still_planned(tools, monkeypatch, capsys):
    (tools / "jadx" / "bin" / "jadx").unlink()
    assert _run(monkeypatch, "--setup", "--plan") == 0
    line = _jadx_line(capsys.readouterr().out)
    assert "[-]" in line and "install" in line, line


def test_server_start_still_puts_the_tools_folder_on_path(tools, monkeypatch):
    import android_re_mcp.server as server_module

    class Started(Exception):
        pass

    def stop():
        raise Started

    monkeypatch.setattr("sys.argv", ["android-re-mcp"])
    monkeypatch.setattr(server_module, "create_server", stop)
    with pytest.raises(Started):
        entry.main()
    assert str(tools / "jadx" / "bin") in os.environ["PATH"].split(os.pathsep)
