"""Regression tests for the 2026-12-26 full-repo code review and audit.

Each test here pins one verified finding (or a contract a fix relies on).
"""

from __future__ import annotations

import json
import os
import time

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import runtime as runtime_mod
from android_re_mcp.handlers.device import DeviceHandler


# ── logcat filter option injection (adb_logcat_start, runtime_monitor) ─────────

@pytest.mark.parametrize("bad_filter", [
    "*:V -c",
    "-d",
    "*:V -f /sdcard/logcat.txt",
    "MyTag:I --clear",
])
def test_adb_logcat_start_refuses_logcat_option_injection(monkeypatch, bad_filter):
    with pytest.raises(guard.GuardError):
        guard.validate("adb_logcat_start", {"filter": bad_filter})

    spawned = []

    def fake_popen(cmd, **kw):
        spawned.append(cmd)
        raise AssertionError("Popen must not run for an option-injecting filter")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod.subprocess, "Popen", fake_popen)
    out = DeviceHandler().adb_logcat_start({"filter": bad_filter})
    assert out["status"] == "error", out
    assert spawned == []


def test_runtime_monitor_refuses_logcat_option_injection(monkeypatch):
    with pytest.raises(guard.GuardError):
        guard.validate("runtime_monitor", {"package": "com.example.app", "logcat_filter": "*:V -c"})

    captures = []
    monkeypatch.setattr(runtime_mod, "_collect_device_state", lambda serial=None: {"available": True})
    monkeypatch.setattr(runtime_mod, "_LogcatCapture",
                        lambda *a, **k: captures.append((a, k)) or pytest.fail("logcat capture must not start"))
    out = runtime_mod.RuntimeMonitorHandler().runtime_monitor({
        "package": "com.example.app", "script_name": "intent_monitor", "logcat_filter": "*:V -c",
    })
    assert out["status"] == "error", out
    assert captures == []
    assert "logcat_filter" in out["error"] or out.get("reason") == "invalid_argument", out


def test_adb_logcat_start_still_accepts_filter_specs(monkeypatch):
    captured = {}

    class _Proc:
        stdout = __import__("io").StringIO("")
        returncode = 0

        def poll(self):
            return None

        def terminate(self):
            pass

        def wait(self, timeout=None):
            return 0

    def fake_popen(cmd, **kw):
        captured["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
    monkeypatch.setattr(device_mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(device_mod.subprocess, "Popen", fake_popen)
    h = DeviceHandler()
    out = h.adb_logcat_start({"filter": "ActivityManager:I MyApp:D *:S"})
    assert out["status"] == "ok", out
    assert captured["cmd"][captured["cmd"].index("logcat") + 1:] == ["ActivityManager:I", "MyApp:D", "*:S"]
    h.adb_logcat_stop({})


# ── adb_logcat_stop must return lines still in the pipe and never mix queues ────

def test_adb_logcat_stop_drains_pipe_before_returning(monkeypatch):
    """Pipe still holds lines when the child exits: stop must let the reader
    drain them to EOF before clearing state and emptying the queue."""
    import threading

    pipe = type("PipeSignal", (), {"released": threading.Event()})()

    # Yield 200 more lines lazily after the pause.
    class _SlowPipe:
        def __init__(self):
            self.index = 0

        def __iter__(self):
            return self

        def __next__(self):
            if self.index == 0:
                self.index = 1
                return "INIT_READY\n"
            if self.index == 1:
                pipe.released.wait(timeout=2)
                time.sleep(0.15)  # thread wakeup delay after EOF becomes readable
            if self.index > 200:
                raise StopIteration
            line = f"FLUSHED_{self.index}\n"
            self.index += 1
            return line

    class _Proc:
        returncode = None
        stdout = _SlowPipe()

        def poll(self):
            return self.returncode

        def terminate(self):
            self.returncode = 0
            pipe.released.set()

        def kill(self):
            self.returncode = -9
            pipe.released.set()

        def wait(self, timeout=None):
            pipe.released.set()
            self.returncode = 0
            return 0

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
    monkeypatch.setattr(device_mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(device_mod.subprocess, "Popen", lambda cmd, **kw: _Proc())
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "1000")

    h = DeviceHandler()
    assert h.adb_logcat_start({})["status"] == "ok"
    # Let the reader consume the first line and block on the remaining bytes.
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline and h._logcat_queue.empty():
        time.sleep(0.01)
    stopped = h.adb_logcat_stop({})
    remaining = stopped["output"]["remaining_lines"]
    assert "INIT_READY" in remaining
    flushed = [line for line in remaining if line.startswith("FLUSHED_")]
    assert len(flushed) == 200, f"stop lost {200 - len(flushed)} lines still in the pipe"


# ── background shell job pruning by finish time ────────────────────────────────

def test_shell_prune_keeps_recently_finished_long_job():
    h = DeviceHandler()
    # 8 short jobs started after job 1, finished before job 1; job 1 started first,
    # finished last.
    for i in range(8):
        h._shell_jobs[i + 2] = {
            "started": 1000 + i, "finished_at": 1010 + i, "state": "exited", "lock": __import__("threading").Lock(),
        }
    h._shell_jobs[1] = {
        "started": 10, "finished_at": 2000, "state": "exited", "lock": __import__("threading").Lock(),
    }
    h._shell_prune_finished()
    assert 1 in h._shell_jobs, "the job that just finished was evicted before it could be read"
    assert len(h._shell_jobs) == h._SHELL_MAX_FINISHED


def test_adb_logcat_read_refuses_negative_lines():
    with pytest.raises(guard.GuardError):
        guard.validate("adb_logcat_read", {"lines": -5})


# ── adb_send_intent extras NUL values ──────────────────────────────────────────

@pytest.mark.parametrize("extras", [
    {"k": "has\x00nul"},
    {"k": ["ok", "has\x00nul"]},
])
def test_adb_send_intent_refuses_nul_in_extra_values(monkeypatch, extras):
    args = {"type": "activity", "action": "android.intent.action.VIEW", "extras": extras}
    with pytest.raises(guard.GuardError):
        guard.validate("adb_send_intent", args)
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb", lambda *a, **k: (_ for _ in ()).throw(AssertionError("adb called")))
    out = DeviceHandler().adb_send_intent(args)
    assert out["status"] == "error" and out["reason"] == "invalid_argument", out


# ── Batch 2: guard, paths, clitools, check_tools, setup/install_tool ─────────

def test_etc_write_ban_covers_in_place_writes_but_not_push_reads(tmp_path, monkeypatch):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "hostname").write_text("host\n")
    monkeypatch.setattr(guard, "_ETC_ROOT", str(etc))
    monkeypatch.delenv("ANDROID_RE_MCP_ALLOWED_DIRS", raising=False)

    # Reading from /etc is fine, including adb_push's `local` source file.
    guard.validate("adb_push", {"local": str(etc / "hostname"), "remote": "/sdcard/x"})
    guard.validate("zip_test", {"zip_path": str(etc / "z.apk")})

    for tool, args in (
        ("zip_update", {"zip_path": str(etc / "z.apk"), "ops": []}),
        ("dex_swap", {"apk_path": str(etc / "a.apk"), "dex_path": str(tmp_path / "c.dex")}),
        ("dex_patch", {"dex_path": str(etc / "c.dex"), "ops": []}),
        ("smali_patch", {"smali_dir": str(etc / "smali")}),
        ("native_patch_string", {"so_path": str(etc / "libx.so"), "expected_text": "a", "replacement_text": "b"}),
    ):
        with pytest.raises(guard.GuardError, match="/etc"):
            guard.validate(tool, args)


def test_ui_batch_steps_validate_closed_schema_up_front(monkeypatch):
    from mcp_calls import call_tool
    from android_re_mcp import server as server_mod

    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "all")
    for bad_step in (
        {"tool": "ui_tap_selector", "args": {"text": "OK", "dryrun": True}},
        {"tool": "ui_text", "args": {"text": "hi", "cleer": True}},
        {"tool": "delay", "args": {"milliseconds": 1, "milliseconsd": 999}},
        {"tool": "delay", "args": {"milliseconds": 1}, "unexpected": 1},
    ):
        with pytest.raises(guard.GuardError):
            guard.validate("ui_batch", {"steps": [bad_step]})

    # End-to-end: a bad second step must stop the batch before step 0 taps.
    taps = []
    monkeypatch.setattr(device_mod.DeviceHandler, "_input",
                        lambda self, *a, **k: taps.append(a) or {"status": "ok"})
    result = call_tool(server_mod.create_server(), "ui_batch", {
        "steps": [
            {"tool": "ui_tap", "args": {"x": 10, "y": 20}},
            {"tool": "ui_tap_selector", "args": {"text": "OK", "dryrun": True}},
        ],
    })
    assert result.is_error is True
    body = json.loads(result.content[0].text)
    assert body.get("reason") == "guard_refused", body
    assert taps == [], f"step 0 executed before bad step 1 was refused: {taps}"


def test_ui_scroll_to_direction_checked_by_guard(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")
    with pytest.raises(guard.GuardError, match="direction"):
        guard.validate("ui_scroll_to", {"text": "Next", "direction": "sideways"})
    with pytest.raises(guard.GuardError, match="direction"):
        guard.validate("ui_scroll_to", {"text": "Next"})
    guard.validate("ui_scroll_to", {"text": "Next", "direction": "up"})


def test_install_tool_disabled_reason_names_disable_tools(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOW_INSTALL", "1")
    monkeypatch.setenv("ANDROID_RE_MCP_DISABLE_TOOLS", "install_tool")
    with pytest.raises(guard.GuardError, match="ANDROID_RE_MCP_DISABLE_TOOLS"):
        guard.validate("install_tool", {})


def test_ensure_tools_on_path_empty_path_has_no_leading_colon(tmp_path, monkeypatch):
    from android_re_mcp.paths import ensure_tools_on_path

    (tmp_path / "jadx" / "bin").mkdir(parents=True)
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path))
    monkeypatch.setenv("PATH", "")
    ensure_tools_on_path()
    entries = os.environ["PATH"].split(os.pathsep)
    assert "" not in entries, f"empty PATH component puts CWD on PATH: {entries}"


def test_adb_resolution_relative_override_returns_absolute_path(tmp_path, monkeypatch):
    from android_re_mcp.clitools import adb_resolution

    exe = tmp_path / "reladb"
    exe.write_text("#!/bin/sh\necho adb\n")
    exe.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANDROID_RE_MCP_ADB_PATH", "reladb")
    path, source = adb_resolution()
    assert source == "override"
    assert path is not None and os.path.isabs(path), path


def test_il2cpp_dumper_skips_nonexecutable_plain_and_returns_absolute_argv(tmp_path, monkeypatch):
    from android_re_mcp.clitools import resolve_il2cpp_dumper

    tools = tmp_path / "tools"
    ddir = tools / "il2cppdumper"
    ddir.mkdir(parents=True)
    plain = ddir / "Il2CppDumper"
    plain.write_text("not executable")
    plain.chmod(0o644)
    dll = ddir / "Il2CppDumper.dll"
    dll.write_bytes(b"MZ")
    dotnet_dir = tmp_path / "bin"
    dotnet_dir.mkdir()
    dotnet = dotnet_dir / "dotnet"
    dotnet.write_text("#!/bin/sh\nexit 0\n")
    dotnet.chmod(0o755)

    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tools))
    monkeypatch.setenv("PATH", str(dotnet_dir))
    plan = resolve_il2cpp_dumper(windows=False)
    assert plan.argv and plan.argv[0] == str(dotnet) and plan.argv[1] == str(dll), plan

    # Relative tools_dir must still yield absolute dll paths (il2cpp_dump runs with cwd=out_dir).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", "tools")
    plan2 = resolve_il2cpp_dumper(windows=False)
    assert plan2.argv and os.path.isabs(plan2.argv[1]), plan2


def test_check_binary_nonzero_exit_and_oserror_report_unavailable(tmp_path, monkeypatch):
    from android_re_mcp.setup import check_tools as ct

    bad = tmp_path / "badbin"
    bad.write_text("#!/bin/sh\necho 'error while loading shared libraries' >&2\nexit 127\n")
    bad.chmod(0o755)
    monkeypatch.setattr("android_re_mcp.clitools.find_cli", lambda name: str(bad))
    row = ct._check_binary("badbin", "--version")
    assert row.available is False, row
    assert "127" in (row.error or "") or "shared libraries" in (row.error or ""), row

    def raise_oserror(*a, **k):
        raise OSError("Exec format error")

    monkeypatch.setattr(ct.subprocess, "run", raise_oserror)
    row2 = ct._check_binary("badbin", "--version")
    assert row2.available is False, row2


def test_check_tools_objection_and_r2_probes():
    from android_re_mcp.setup import check_tools as ct

    rows = ct.check_all_tools(read_only=False)["tools"]
    if not rows["objection"]["available"]:
        pytest.skip("objection CLI not installed")
    if not rows["r2"]["available"]:
        pytest.skip("radare2 not installed")
    assert rows["objection"]["available"] is True
    assert "Checking for a newer version" not in (rows["objection"]["version"] or "")
    assert rows["r2"]["version"] and rows["r2"]["version"].startswith("radare2"), rows["r2"]


def test_check_tools_r2_uses_dash_v(tmp_path, monkeypatch):
    from android_re_mcp.setup import check_tools as ct

    r2 = tmp_path / "r2"
    r2.write_text('#!/bin/sh\nif [ "$1" = "-v" ]; then echo "radare2 5.9.8 0 @ linux"; else echo "Usage: r2"; fi\n')
    r2.chmod(0o755)
    monkeypatch.setattr("android_re_mcp.clitools.find_cli", lambda name: str(r2) if name == "r2" else None)
    row = ct._check_binary("r2", "-v")
    assert row.version.startswith("radare2"), row


def test_adb_tool_row_uses_adb_resolution(tmp_path, monkeypatch):
    from android_re_mcp.setup import check_tools as ct

    path_dir = tmp_path / "pathbin"
    path_dir.mkdir()
    path_adb = path_dir / "adb"
    path_adb.write_text("#!/bin/sh\necho 'Android Debug Bridge version 1.0.41'\n")
    path_adb.chmod(0o755)
    monkeypatch.setenv("PATH", str(path_dir))

    # Bad override: handlers fail (AdbResolutionError); check_tools must agree.
    monkeypatch.setenv("ANDROID_RE_MCP_ADB_PATH", str(tmp_path / "missing-adb"))
    rows = ct.check_all_tools(read_only=False)["tools"]
    assert rows["adb"]["available"] is False, rows["adb"]

    # SDK-only adb (no override, no PATH adb): handlers find it, check_tools must too.
    monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH")
    sdk_adb = tmp_path / "sdk" / "platform-tools" / "adb"
    sdk_adb.parent.mkdir(parents=True)
    sdk_adb.write_text("#!/bin/sh\necho 'Android Debug Bridge version 1.0.42'\n")
    sdk_adb.chmod(0o755)
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "sdk"))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(tmp_path / "sdk"))
    monkeypatch.setattr("android_re_mcp.clitools.find_cli",
                        lambda name: str(path_adb) if name == "adb" and False else None)
    # Keep PATH with only our dir (no real adb), and Android SDK root pointing at our sdk.
    rows2 = ct.check_all_tools(read_only=False)["tools"]
    assert rows2["adb"]["available"] is True, rows2["adb"]
    assert rows2["adb"]["path"] == str(sdk_adb), rows2["adb"]


def test_check_tools_jar_is_file_pin_symlink_and_module_oserror(tmp_path, monkeypatch):
    import hashlib
    from android_re_mcp.setup import check_tools as ct

    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    jar = tools_dir / "apktool.jar"
    jar.write_bytes(b"stale-jar-bytes")
    alias = tmp_path / "alias-apktool.jar"
    alias.symlink_to(jar)
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[apktool]\njar_path = "{alias}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tools_dir))
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(cfg))
    monkeypatch.setattr(ct, "_apktool_pin_sha", lambda: hashlib.sha256(b"real-pinned-bytes").hexdigest())
    monkeypatch.setattr(ct, "find_cli",
                        lambda name: "/usr/bin/java" if name == "java" else None)
    monkeypatch.setattr(ct, "_probe_java_version", lambda p: (17, 0))
    rows = ct.check_all_tools(read_only=True)["tools"]
    assert rows["apktool"]["available"] is False, "symlink alias of stale default jar skipped pin check"

    # Directories must not count as jar or keystore files.
    d = tmp_path / "dir.jar"
    d.mkdir()
    st = ct._check_java_jar("x", str(d))
    assert st.available is False
    assert ct._check_file("f", [str(d)]).available is False

    def raise_oserror(name):
        raise OSError("libfoo.so: cannot open shared object file")

    monkeypatch.setattr(ct.importlib, "import_module", raise_oserror)
    mrow = ct._check_python_module("brokenmod", probe=True)
    assert mrow.available is False and "libfoo.so" in (mrow.error or "")


def test_check_tools_mitmproxy_python_row_and_used_by():
    from android_re_mcp.setup import check_tools as ct
    from android_re_mcp.setup import install_tool as it

    rows = ct.check_all_tools(read_only=True)["tools"]
    assert "mitmproxy" in rows and rows["mitmproxy"]["kind"] == "python"
    assert it._SETUP_CHECK_KEYS["mitmproxy"] == "mitmproxy"
    assert "resource_read" in rows["androguard"]["used_by"]
    assert "apk_build_check" in rows["dexfile-cli"]["used_by"]
    assert "apk_build_check" in rows["java"]["used_by"]


def test_setup_cli_exits_nonzero_when_installs_fail(tmp_path, monkeypatch, capsys):
    from android_re_mcp import __main__ as entry
    from android_re_mcp.setup import install_tool as installer

    steps = [
        {"tool": "readytool", "action": "none", "detail": "ready"},
        {"tool": "manualtool", "action": "manual", "detail": "install by hand"},
        {"tool": "failtool", "action": "install", "detail": "download x"},
    ]
    monkeypatch.setattr(installer, "build_setup_plan",
                        lambda read_only=False: {"steps": steps, "tools_dir": str(tmp_path),
                                                 "mode": "android-re-mcp-setup-plan",
                                                 "would_install": ["manualtool", "failtool"],
                                                 "already_ready": ["readytool"]})
    monkeypatch.setattr(installer, "_PLAN_ONLY", False)
    monkeypatch.setattr(installer, "install_tool",
                        lambda name: ({"status": "manual_required", "instructions": "by hand"}
                                      if name == "manualtool" else
                                      {"status": "error", "error": "network down"}))
    monkeypatch.setattr("sys.argv", ["android-re-mcp", "--setup"])
    with pytest.raises(SystemExit) as exc:
        entry.main()
    assert exc.value.code != 0, "setup exited 0 despite failed installs"
    out = capsys.readouterr().out
    assert "Setup complete!" not in out
    assert "network down" in out
    manual_line = next(ln for ln in out.splitlines() if "manualtool" in ln and "Missing" in ln or "manualtool" in ln and "Manual" in ln)
    assert "installing..." not in manual_line, manual_line


def test_download_zip_scrcpy_root_flatten_and_no_temp_leftovers(tmp_path, monkeypatch):
    import zipfile
    from android_re_mcp.setup import install_tool as installer

    archive = tmp_path / "scrcpy.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("scrcpy-win64-5.1/scrcpy.exe", b"exe")
        zf.writestr("scrcpy-win64-5.1/libavcodec.dll", b"dll")

    def fake_download(key, dest):
        dest.write_bytes(archive.read_bytes())

    monkeypatch.setattr(installer, "_download", fake_download)
    dest = tmp_path / "scrcpy"
    installer._download_zip("scrcpy-win.zip", dest, strip_single_root=True)
    assert (dest / "scrcpy.exe").is_file()
    assert (dest / "libavcodec.dll").is_file()
    assert not (dest / "scrcpy-win64-5.1").exists()
    assert not [p for p in tmp_path.iterdir() if p.name not in ("scrcpy", "scrcpy.zip", "home")]

    # Failed download preserves existing install and cleans all temp dirs.
    def fail_download(key, target):
        raise installer.DownloadError("boom")

    monkeypatch.setattr(installer, "_download", fail_download)
    with pytest.raises(installer.DownloadError):
        installer._download_zip("scrcpy-win.zip", dest, strip_single_root=True)
    assert (dest / "scrcpy.exe").read_bytes() == b"exe"
    assert not [p for p in tmp_path.iterdir() if p.name not in ("scrcpy", "scrcpy.zip", "home")]
