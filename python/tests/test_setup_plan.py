"""--setup --plan: the read-only setup plan shares one code path with --setup.

build_setup_plan() must describe what applying would do WITHOUT doing it:
no download, no pip, no filesystem write beyond check_all_tools' own
read-only version probes. --setup --plan renders and exits; a real --setup
prints the same plan and applies.
"""

from __future__ import annotations

import pytest

from android_re_mcp.setup import install_tool as installer


@pytest.fixture(autouse=True)
def plan_only_guard(monkeypatch):
    """Never let a plan build mutate: any install attempt fails the test."""
    monkeypatch.setattr(installer, "install_tool",
                        lambda name: (_ for _ in ()).throw(
                            AssertionError(f"install_tool({name!r}) called during planning")))
    monkeypatch.setattr(installer, "_fetch",
                        lambda url: (_ for _ in ()).throw(
                            AssertionError(f"network fetch attempted during planning: {url}")))
    yield


@pytest.fixture
def empty_tools(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path / "tools"))
    return tmp_path / "tools"


@pytest.fixture
def clean_check(monkeypatch):
    """A canned check_all_tools: nothing available, deterministically.

    The host's PATH leaks real tools into live checks (apktool on PATH is
    'available' even with an empty tools dir), so the clean-environment
    behavior is pinned against canned results instead."""
    from android_re_mcp.setup import check_tools

    keys = {installer._SETUP_CHECK_KEYS.get(t, t) for t in installer.core_setup_tools()}
    canned = {"tools": {t: {"available": False, "version": None} for t in keys}}
    monkeypatch.setattr(check_tools, "check_all_tools",
                        lambda read_only=False: canned)
    return canned


CLEAN_JARS = ("apktool", "jadx", "uber-apk-signer", "dexfile-cli", "apkeditor",
              "il2cppdumper")
CLEAN_MANUAL = ("adb", "scrcpy")
CLEAN_PIP = ("frida", "frida-tools", "objection", "androguard", "apkid",
             "apkleaks", "quark-engine", "mitmproxy")


def test_plan_covers_every_core_tool_with_actions(empty_tools, clean_check):
    plan = installer.build_setup_plan()
    assert plan["mode"] == "android-re-mcp-setup-plan"
    assert plan["tools_dir"] == str(empty_tools)
    steps = {s["tool"]: s for s in plan["steps"]}
    assert set(steps) == set(installer.core_setup_tools())
    # a clean environment: binary-installer tools are slated as installs with
    # their pinned source; pip tools as pip installs
    for tool in CLEAN_JARS:
        assert steps[tool]["action"] == "install", steps[tool]
        assert tool in plan["would_install"]
    for tool in CLEAN_MANUAL:
        assert steps[tool]["action"] == "manual", steps[tool]
        assert "sudo apt" in steps[tool]["detail"] or "package manager" in steps[tool]["detail"]
    for tool in CLEAN_PIP:
        assert steps[tool]["action"] == "pip install", steps[tool]
        assert tool in plan["would_install"]
    assert plan["already_ready"] == []
    for step in plan["steps"]:
        assert step["detail"]


def test_plan_jar_steps_carry_the_pin(empty_tools, clean_check):
    plan = installer.build_setup_plan()
    steps = {s["tool"]: s for s in plan["steps"]}
    dex = steps["dexfile-cli"]
    assert "dexfile-cli.jar" in dex["target"]
    assert len(dex["pin_sha256"]) == 64, "pinned downloads carry the full hash"
    assert dex["detail"].startswith("download https://")
    assert dex["pin_sha256"] in installer.render_setup_plan(
        installer.build_setup_plan())


def test_scrcpy_pin_uses_the_shared_version():
    url, digest = installer._PINNED["scrcpy-win.zip"]
    version = installer._SCRCPY_VERSION
    assert url == ("https://github.com/Genymobile/scrcpy/releases/download/"
                   f"v{version}/scrcpy-win64-v{version}.zip")
    assert len(digest) == 64


def test_il2cppdumper_pin_uses_the_shared_version():
    url, digest = installer._PINNED["il2cppdumper.zip"]
    version = installer._IL2CPP_DUMPER_VERSION
    assert url == ("https://github.com/c01ns/Il2CppDumper/releases/download/"
                   f"v{version}/Il2CppDumper-net8.0.zip")
    assert digest == "4c47399ab14ca7260418bd272b9b94af36dbaf4fee34a60bdf05bbd4fe6e7364"


def test_plan_performs_no_filesystem_or_network_mutation(empty_tools, clean_check, monkeypatch):
    tools_dir = empty_tools
    tools_dir.mkdir(parents=True, exist_ok=True)
    before = sorted(str(p) for p in tools_dir.rglob("*"))

    plan = installer.build_setup_plan()
    render = installer.render_setup_plan(plan)
    assert "would install" in render
    after = sorted(str(p) for p in tools_dir.rglob("*"))
    assert before == after, "planning must not write anything"


def test_every_core_tool_has_a_real_checker_row():
    """A typo in _SETUP_CHECK_KEYS makes an installed tool look missing."""
    from android_re_mcp.setup.check_tools import check_all_tools

    tools = check_all_tools(read_only=True)["tools"]
    missing = sorted({installer._SETUP_CHECK_KEYS.get(t, t)
                      for t in installer.core_setup_tools()} - set(tools))
    assert not missing, f"core_setup_tools names with no checker row: {missing}"


def test_check_tools_honors_config_jar_override(tmp_path, monkeypatch):
    """A working [apktool]/[apkeditor] jar_path must not read as missing."""
    from android_re_mcp.setup import check_tools
    from android_re_mcp.setup.check_tools import check_all_tools

    # A jar row also needs java on PATH; stand one in so the override is what this test measures on a
    # host without a JDK (read-only mode runs nothing).
    real_find_cli = check_tools.find_cli
    monkeypatch.setattr(check_tools, "find_cli",
                        lambda name: "/nonexistent/bin/java" if name == "java" else real_find_cli(name))
    jar = tmp_path / "custom-apktool.jar"
    jar.write_bytes(b"not the pinned bytes")
    editor = tmp_path / "custom-apkeditor.jar"
    editor.write_bytes(b"not the pinned bytes")
    config = tmp_path / "config.toml"
    config.write_text(f'[apktool]\njar_path = "{jar}"\n'
                      f'[apkeditor]\njar_path = "{editor}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path / "empty-tools"))
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(config))
    tools = check_all_tools(read_only=True)["tools"]
    assert tools["apktool"]["available"] is True, tools["apktool"]
    assert tools["apktool"]["path"] == str(jar)
    assert tools["apkeditor"]["available"] is True, tools["apkeditor"]
    assert tools["apkeditor"]["path"] == str(editor)


def test_read_only_checker_never_executes_a_tool(monkeypatch):
    """--setup --plan must not run --version probes (they can write/network)."""
    from android_re_mcp.setup import check_tools

    def boom(*args, **kwargs):  # noqa: ANN001
        raise AssertionError(f"subprocess.run called in read-only mode: {args}")

    monkeypatch.setattr(check_tools.subprocess, "run", boom)
    result = check_tools.check_all_tools(read_only=True)
    assert result["tools"]["apktool"]["java_version"] is None


def test_plan_only_setup_renders_but_never_applies(empty_tools, clean_check, monkeypatch, capsys):
    """--setup --plan: the same code path renders the plan and stops."""
    calls = []
    monkeypatch.setattr(installer, "install_tool",
                        lambda name: calls.append(name) or {"status": "error"})
    monkeypatch.setattr(installer, "_PLAN_ONLY", True)
    installer.install_all_missing_tools()
    out = capsys.readouterr().out
    assert "Setup plan (read-only)" in out
    assert "Plan only: nothing was installed" in out
    assert calls == [], "plan mode must not reach install_tool"


def test_real_setup_prints_the_same_plan_then_applies(empty_tools, clean_check,
                                                      monkeypatch, capsys):
    """The apply path prints the plan header, then installs the missing set."""
    calls = []

    def fake_install(name):
        calls.append(name)
        return {"status": "ok", "message": f"{name} fake-installed"}

    monkeypatch.setattr(installer, "install_tool", fake_install)
    monkeypatch.setattr(installer, "_PLAN_ONLY", False)
    installer.install_all_missing_tools()
    out = capsys.readouterr().out
    assert "Setup plan: what this run will do" in out
    assert "Plan only:" not in out
    # every not-ready core tool went through install_tool exactly once
    assert sorted(calls) == sorted(installer.core_setup_tools())
    assert calls == calls[:1] + calls[1:]  # order == plan order
    plan = installer.build_setup_plan()
    assert calls == plan["would_install"]


def test_plan_cli_exits_zero_and_never_applies(empty_tools, clean_check, monkeypatch, capsys):
    """--setup --plan through the CLI: exit 0, plan printed, nothing applied."""
    from android_re_mcp import __main__ as entry

    monkeypatch.setattr("sys.argv", ["android-re-mcp", "--setup", "--plan"])
    monkeypatch.setattr(installer, "install_tool",
                        lambda name: (_ for _ in ()).throw(
                            AssertionError("install_tool must not run in plan mode")))
    with pytest.raises(SystemExit) as exc:
        entry.main()
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "Setup plan (read-only)" in out
    assert "Plan only: nothing was installed" in out


def test_plan_cli_reports_planning_errors_nonzero(empty_tools, monkeypatch, capsys):
    """A planning failure exits nonzero with the error; it never applies."""
    from android_re_mcp import __main__ as entry

    monkeypatch.setattr("sys.argv", ["android-re-mcp", "--setup", "--plan"])
    monkeypatch.setattr(installer, "build_setup_plan",
                        lambda read_only=False: (_ for _ in ()).throw(
                            RuntimeError("version probe exploded")))
    with pytest.raises(SystemExit) as exc:
        entry.main()
    assert exc.value.code == 2
    assert "version probe exploded" in capsys.readouterr().err
