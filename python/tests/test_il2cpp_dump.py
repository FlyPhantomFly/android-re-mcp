"""pass-2 F-27, F-28, F-36: il2cpp_dump picks exact inputs, runs the dumper the way it
really runs, and trusts only a dump.cs that this run wrote.

* F-36: the metadata and library entries were found by substring, so
  ``assets/global-metadata.dat.bak`` or ``assets/lib/<abi>/libil2cpp.so`` could be dumped
  in place of the real files.
* F-28: the pinned Il2CppDumper release is a managed ``Il2CppDumper.dll`` plus a native
  Windows apphost; the handler ran ``dotnet Il2CppDumper.exe`` on every OS.
* F-27: success meant "dump.cs exists", and the default output folder was shared by every
  APK in a directory, so a failed run reported the previous APK's dump.

A fake dumper and a fake ``dotnet`` stand in for the real programs: both write
``dump.cs`` as ``<metadata bytes>|<library bytes>``, which shows which inputs they received.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import types
import warnings
import zipfile
from pathlib import Path

import pytest

from android_re_mcp import clitools
from android_re_mcp.handlers import native
from android_re_mcp.handlers.native import NativeHandler
from android_re_mcp.setup import check_tools

CANON = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
LIB = "lib/arm64-v8a/libil2cpp.so"

FAKE = """\
#!PYTHON
import json, os, sys
so, meta, out = sys.argv[-3:]
mode = os.environ.get("FAKE_MODE", "ok")
cap = os.environ.get("FAKE_CAPTURE")
if cap:
    with open(cap, "w") as fh:
        json.dump({"argv": sys.argv[1:], "cwd": os.getcwd(), "stdin": sys.stdin.read(),
                   "roll": os.environ.get("DOTNET_ROLL_FORWARD")}, fh)
if mode in ("ok", "ok_rc1"):
    with open(os.path.join(out, "dump.cs"), "w") as fh:
        fh.write(open(meta, "rb").read().decode() + "|" + open(so, "rb").read().decode())
    with open(os.path.join(out, "script.json"), "w") as fh:
        fh.write("{}")
print("fake dumper, mode " + mode)
sys.exit(1 if mode in ("ok_rc1", "fail_rc1") else 0)
""".replace("PYTHON", sys.executable)


def _executable(path: Path, text: str = FAKE) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _apk(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    """A zip with *entries* in the given order (a name may repeat)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about the deliberate duplicate names
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
            for name, data in entries:
                zf.writestr(name, data)
    return path


def _unity(path: Path, tag: str = "x") -> Path:
    return _apk(path, [(CANON, f"META-{tag}".encode()), (LIB, f"SO-{tag}".encode())])


@pytest.fixture
def env(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tools))
    capture = tmp_path / "capture.json"
    monkeypatch.setenv("FAKE_CAPTURE", str(capture))
    monkeypatch.setenv("FAKE_MODE", "ok")
    monkeypatch.delenv("DOTNET_ROLL_FORWARD", raising=False)
    found: dict[str, str] = {}
    monkeypatch.setattr(clitools, "find_cli", lambda name: found.get(name))
    monkeypatch.setattr(check_tools, "find_cli", lambda name: found.get(name))
    dumper_dir = tools / "il2cppdumper"
    dumper_dir.mkdir(parents=True)
    return types.SimpleNamespace(tmp=tmp_path, dumper_dir=dumper_dir, capture=capture, found=found)


def _plain_dumper(env) -> Path:
    return _executable(env.dumper_dir / "Il2CppDumper")


def _dll_install(env, with_dotnet: bool = True) -> Path:
    """What the pinned zip really contains: the managed dll and the Windows apphost."""
    dll = env.dumper_dir / "Il2CppDumper.dll"
    dll.write_bytes(b"MZ-managed")
    (env.dumper_dir / "Il2CppDumper.exe").write_bytes(b"MZ-apphost")
    if with_dotnet:
        env.found["dotnet"] = str(_executable(env.tmp / "bin" / "dotnet"))
    return dll


def _run(apk: Path, **kwargs) -> dict:
    return NativeHandler().il2cpp_dump({"apk_path": str(apk), **kwargs})


def _dump(result: dict) -> str:
    return Path(result["output"]["dump_cs"]).read_text()


# ── F-36: exact entries ────────────────────────────────────────────────────

def test_exact_entries_beat_decoys_listed_first(env):
    _plain_dumper(env)
    apk = _apk(env.tmp / "game.apk", [
        ("assets/global-metadata.dat.bak", b"DECOY-META"),
        ("assets/lib/arm64-v8a/libil2cpp.so", b"DECOY-SO"),
        (CANON, b"REAL-META"),
        (LIB, b"REAL-SO"),
    ])
    result = _run(apk)
    assert result["status"] == "ok", result
    assert _dump(result) == "REAL-META|REAL-SO"


def test_lookalike_names_are_not_extra_candidates(env):
    _plain_dumper(env)
    apk = _apk(env.tmp / "game.apk", [
        ("assets/global-metadata.dat.bak", b"DECOY-1"),
        ("assets/not-global-metadata.dat", b"DECOY-2"),
        ("assets/x/global-metadata.dat", b"REAL-META"),
        (LIB, b"REAL-SO"),
    ])
    result = _run(apk)
    assert result["status"] == "ok", result
    assert _dump(result) == "REAL-META|REAL-SO"


def test_a_lone_metadata_file_outside_the_unity_folder_is_accepted(env):
    _plain_dumper(env)
    apk = _apk(env.tmp / "game.apk", [("assets/global-metadata.dat", b"ONLY-META"), (LIB, b"SO")])
    result = _run(apk)
    assert result["status"] == "ok", result
    assert _dump(result) == "ONLY-META|SO"


def test_several_metadata_files_and_no_canonical_one_is_ambiguous(env):
    _plain_dumper(env)
    apk = _apk(env.tmp / "game.apk", [("a/global-metadata.dat", b"A"), ("b/global-metadata.dat", b"B"), (LIB, b"SO")])
    result = _run(apk)
    assert result["status"] == "error"
    assert "several global-metadata.dat entries" in result["error"]
    assert "a/global-metadata.dat" in result["error"]
    assert not env.capture.exists(), "the dumper must not run on a guess"


def test_the_canonical_metadata_wins_over_other_exact_names(env):
    _plain_dumper(env)
    apk = _apk(env.tmp / "game.apk", [("old/global-metadata.dat", b"OLD"), (CANON, b"CANON"), (LIB, b"SO")])
    assert _dump(_run(apk)) == "CANON|SO"


@pytest.mark.parametrize("duplicated", [CANON, LIB])
def test_an_entry_listed_twice_is_ambiguous(env, duplicated):
    _plain_dumper(env)
    entries = [(CANON, b"META"), (LIB, b"SO"), (duplicated, b"SECOND")]
    result = _run(_apk(env.tmp / "game.apk", entries))
    assert result["status"] == "error"
    assert f"'{duplicated}' is listed 2 times" in result["error"]
    assert not env.capture.exists()


def test_missing_inputs_are_named(env):
    _plain_dumper(env)
    no_meta = _run(_apk(env.tmp / "a.apk", [(LIB, b"SO")]))
    assert no_meta["status"] == "error" and "global-metadata.dat not found" in no_meta["error"]
    no_lib = _run(_apk(env.tmp / "b.apk", [(CANON, b"META"), ("lib/x86/libil2cpp.so", b"SO")]))
    assert no_lib["status"] == "error" and "libil2cpp.so for abi=arm64-v8a not found" in no_lib["error"]
    other_abi = _run(_apk(env.tmp / "c.apk", [(CANON, b"META"), ("lib/x86/libil2cpp.so", b"X86")]), abi="x86")
    assert other_abi["status"] == "ok" and _dump(other_abi) == "META|X86"


def test_an_unreadable_entry_says_why(env, monkeypatch):
    _plain_dumper(env)
    apk = _unity(env.tmp / "corrupt.apk")
    raw = bytearray(apk.read_bytes())
    at = raw.find(b"META-x")
    raw[at + 3] ^= 0xFF  # stored entry, so the CRC no longer matches
    apk.write_bytes(bytes(raw))
    corrupt = _run(apk)
    assert corrupt["status"] == "error"
    assert f"'{CANON}' is unreadable (corrupt entry" in corrupt["error"]

    monkeypatch.setenv("ANDROID_RE_MCP_MAX_ENTRY_MB", "1")
    big = _apk(env.tmp / "big.apk", [(CANON, b"M" * (2 * 1024 * 1024)), (LIB, b"SO")])
    capped = _run(big)
    assert capped["status"] == "error"
    assert f"'{CANON}' is above the 1 MB per-entry cap" in capped["error"]
    assert not env.capture.exists()


# ── F-28: how the dumper is started ────────────────────────────────────────

def test_the_managed_dll_runs_under_dotnet_with_roll_forward_and_closed_stdin(env):
    dll = _dll_install(env)
    result = _run(_unity(env.tmp / "game.apk"))
    assert result["status"] == "ok", result
    seen = json.loads(env.capture.read_text())
    assert seen["argv"][0] == str(dll), "dotnet must be given the managed dll, never the apphost"
    assert [Path(a).name for a in seen["argv"][1:3]] == ["libil2cpp_arm64-v8a.so", "global-metadata.dat"]
    assert seen["roll"] == "Major"
    assert seen["stdin"] == "", "stdin must be closed so a key-press prompt cannot block"
    assert _dump(result) == "META-x|SO-x"


def test_a_roll_forward_choice_made_by_the_user_is_kept(env, monkeypatch):
    _dll_install(env)
    monkeypatch.setenv("DOTNET_ROLL_FORWARD", "LatestMinor")
    assert _run(_unity(env.tmp / "game.apk"))["status"] == "ok"
    assert json.loads(env.capture.read_text())["roll"] == "LatestMinor"


def test_a_missing_dotnet_is_reported_with_a_hint(env):
    _dll_install(env, with_dotnet=False)
    result = _run(_unity(env.tmp / "game.apk"))
    assert result["status"] == "missing_tool"
    assert result["tool"] == "dotnet"
    assert ".NET" in result["hint"] and "DOTNET_ROLL_FORWARD" in result["hint"]
    assert not env.capture.exists()


def test_an_extensionless_dumper_is_run_directly_without_dotnet(env):
    _plain_dumper(env)
    result = _run(_unity(env.tmp / "game.apk"))
    assert result["status"] == "ok", result
    assert len(json.loads(env.capture.read_text())["argv"]) == 3  # so, metadata, folder: no dll in front


def test_a_dumper_on_path_is_found(env, tmp_path):
    env.found["Il2CppDumper"] = str(_executable(tmp_path / "pathbin" / "Il2CppDumper"))
    assert _run(_unity(env.tmp / "game.apk"))["status"] == "ok"


def test_the_apphost_alone_is_not_run_through_dotnet(env):
    (env.dumper_dir / "Il2CppDumper.exe").write_bytes(b"MZ-apphost")
    env.found["dotnet"] = str(_executable(env.tmp / "bin" / "dotnet"))
    command, problem = native._il2cpp_dumper_command(windows=False)
    assert command is None
    assert problem["status"] == "missing_tool"
    assert "Il2CppDumper.dll is missing" in problem["error"]


def test_windows_runs_the_apphost_and_other_systems_run_the_dll(env):
    dll = _dll_install(env)
    exe = env.dumper_dir / "Il2CppDumper.exe"
    assert native._il2cpp_dumper_command(windows=True) == ([str(exe)], None)
    assert native._il2cpp_dumper_command(windows=False) == ([env.found["dotnet"], str(dll)], None)


def test_nothing_installed_says_how_to_install(env):
    result = _run(_unity(env.tmp / "game.apk"))
    assert result["status"] == "missing_tool"
    assert result["tool"] == "il2cpp_dump"
    assert "Il2CppDumper-net8" in result["hint"]


# ── F-27: only this run's dump.cs counts ───────────────────────────────────

def test_the_default_folder_is_per_apk(env):
    _plain_dumper(env)
    first = _run(_unity(env.tmp / "base.apk", "a"))
    other = env.tmp / "elsewhere"
    other.mkdir()
    second = _run(_unity(other / "base.apk", "b"))  # same file name, another folder
    third = _run(_unity(env.tmp / "split.apk", "c"))  # another name, the first folder
    folders = {first["output"]["output_dir"], second["output"]["output_dir"], third["output"]["output_dir"]}
    assert len(folders) == 3
    assert Path(first["output"]["output_dir"]).parent == (env.tmp / "il2cpp_out").resolve()
    assert (_dump(first), _dump(second), _dump(third)) == ("META-a|SO-a", "META-b|SO-b", "META-c|SO-c")


def test_a_failed_run_never_reports_another_apks_dump(env, monkeypatch):
    _plain_dumper(env)
    assert _run(_unity(env.tmp / "first.apk", "a"))["status"] == "ok"
    monkeypatch.setenv("FAKE_MODE", "fail_rc0")
    result = _run(_unity(env.tmp / "second.apk", "b"))
    assert result["status"] == "error"
    assert result["output"]["dump_cs"] is None
    assert "without writing a new dump.cs" in result["error"]


def test_a_stale_dump_in_an_explicit_folder_is_not_success(env, monkeypatch):
    _plain_dumper(env)
    out = env.tmp / "chosen"
    out.mkdir()
    (out / "dump.cs").write_text("STALE-DUMP-FROM-AN-EARLIER-RUN")
    monkeypatch.setenv("FAKE_MODE", "fail_rc0")
    failed = _run(_unity(env.tmp / "game.apk"), output_dir=str(out))
    assert failed["status"] == "error"
    assert failed["output"]["dump_cs"] is None
    assert "earlier run" in failed["error"]
    monkeypatch.setenv("FAKE_MODE", "ok")
    fresh = _run(_unity(env.tmp / "game.apk"), output_dir=str(out))
    assert fresh["status"] == "ok"
    assert _dump(fresh) == "META-x|SO-x"


def test_a_second_run_over_the_same_apk_is_fine(env):
    _plain_dumper(env)
    apk = _unity(env.tmp / "game.apk")
    assert _run(apk)["status"] == "ok"
    again = _run(apk)
    assert again["status"] == "ok"
    assert _dump(again) == "META-x|SO-x"


def test_a_non_zero_exit_after_a_fresh_dump_is_ok_with_a_warning(env, monkeypatch):
    _plain_dumper(env)
    monkeypatch.setenv("FAKE_MODE", "ok_rc1")  # a key-press prompt failing on closed stdin
    result = _run(_unity(env.tmp / "game.apk"))
    assert result["status"] == "ok"
    assert result["output"]["returncode"] == 1
    assert "dump itself is fresh" in result["output"]["warning"]
    assert result["output"]["script_json"] is not None


def test_a_zero_exit_without_a_dump_is_an_error_with_the_dumpers_words(env, monkeypatch):
    _plain_dumper(env)
    monkeypatch.setenv("FAKE_MODE", "fail_rc0")
    result = _run(_unity(env.tmp / "game.apk"))
    assert result["status"] == "error"
    assert result["output"]["returncode"] == 0
    assert "fake dumper, mode fail_rc0" in result["output"]["raw"]
    monkeypatch.setenv("FAKE_MODE", "fail_rc1")
    assert _run(_unity(env.tmp / "other.apk"))["status"] == "error"


def test_a_relative_output_dir_is_resolved_before_the_dumper_changes_directory(env, monkeypatch):
    _plain_dumper(env)
    apk = _unity(env.tmp / "game.apk")
    monkeypatch.chdir(env.tmp)
    result = _run(apk, output_dir="rel/out")
    assert result["status"] == "ok", result
    assert result["output"]["output_dir"] == str((env.tmp / "rel" / "out").resolve())
    assert _dump(result) == "META-x|SO-x"
    assert os.path.isabs(json.loads(env.capture.read_text())["argv"][0])


# ── check_tools: the inventory reports what il2cpp_dump will run ───────────

def _fake_dotnet(env, runtimes: str, marker: bool = False) -> Path:
    """A dotnet whose ``--list-runtimes`` prints *runtimes*; with *marker* it also records being run."""
    body = f"import sys\nif sys.argv[1:] == ['--list-runtimes']:\n    sys.stdout.write({runtimes!r})\n"
    if marker:
        body += f"open({str(env.tmp / 'dotnet-ran')!r}, 'w').write('ran')\n"
    path = _executable(env.tmp / "dotnetbin" / "dotnet", f"#!{sys.executable}\n{body}")
    env.found["dotnet"] = str(path)
    return path


def test_the_inventory_counts_the_zip_layout_as_installed_without_running_it(env):
    dll = _dll_install(env, with_dotnet=False)  # Il2CppDumper.dll + Il2CppDumper.exe, no plain binary
    row = check_tools._check_il2cpp_dumper()
    assert row.available and row.path == str(dll)
    assert row.used_by == ["il2cpp_dump"]
    assert not env.capture.exists()


def test_the_inventory_finds_a_plain_dumper(env):
    plain = _plain_dumper(env)
    row = check_tools._check_il2cpp_dumper()
    assert row.available and row.path == str(plain)
    assert not env.capture.exists(), "the dumper must never be executed to be inventoried"


def test_the_apphost_alone_is_reported_with_its_reason(env):
    (env.dumper_dir / "Il2CppDumper.exe").write_bytes(b"MZ-apphost")
    row = check_tools._check_il2cpp_dumper()
    if os.name == "nt":  # the apphost is the right thing to run there
        assert row.available
    else:
        assert not row.available
        assert "Il2CppDumper.dll is missing" in row.error


def test_a_missing_dumper_is_reported_with_the_install_hint(env):
    row = check_tools._check_il2cpp_dumper()
    assert not row.available
    assert "--setup" in row.install_hint and "il2cppdumper" in row.install_hint


@pytest.mark.parametrize("listing, available, shown", [
    ("Microsoft.NETCore.App 6.0.36 [/usr/lib/dotnet/shared/Microsoft.NETCore.App]\n"
     "Microsoft.AspNetCore.App 8.0.2 [/usr/lib/dotnet/shared/Microsoft.AspNetCore.App]\n",
     False, "Microsoft.NETCore.App 6.0.36"),
    ("Microsoft.NETCore.App 6.0.36 [/a]\nMicrosoft.NETCore.App 8.0.11 [/b]\n", True, "Microsoft.NETCore.App 8.0.11"),
    ("Microsoft.NETCore.App 10.0.0-preview.1.25080.5 [/a]\n", True, "Microsoft.NETCore.App 10.0.0"),
    ("Microsoft.NETCore.App 3.1.32 [/a]\n", False, "Microsoft.NETCore.App 3.1.32"),
    ("Microsoft.AspNetCore.App 8.0.2 [/a]\n", False, "no Microsoft.NETCore.App runtime"),
    ("", False, "no Microsoft.NETCore.App runtime"),
])
def test_the_dotnet_row_reads_the_runtime_list(env, listing, available, shown):
    _fake_dotnet(env, listing)
    row = check_tools._check_dotnet(used_by=["il2cpp_dump"], probe=True)
    assert row.available is available
    if available:
        assert row.version == shown
    else:
        assert shown in row.error and "8.0 or newer" in row.error
        assert ".NET runtime" in row.install_hint


def test_a_missing_dotnet_row_carries_the_hint(env):
    row = check_tools._check_dotnet(used_by=["il2cpp_dump"], probe=True)
    assert not row.available and "not found" in row.error
    assert "dotnet.microsoft.com" in row.install_hint


def test_plan_mode_resolves_dotnet_without_running_it(env):
    _fake_dotnet(env, "Microsoft.NETCore.App 8.0.1 [/a]\n", marker=True)
    row = check_tools._check_dotnet(probe=False)
    assert row.available and row.version is None
    assert not (env.tmp / "dotnet-ran").exists()


def test_the_inventory_lists_both_rows_and_java_no_longer_claims_il2cpp_dump(env):
    _dll_install(env, with_dotnet=False)
    _fake_dotnet(env, "Microsoft.NETCore.App 8.0.1 [/a]\n", marker=True)
    tools = check_tools.check_all_tools(read_only=True)["tools"]
    assert tools["Il2CppDumper"]["available"] is True
    assert tools["dotnet"]["used_by"] == ["il2cpp_dump"]
    assert "il2cpp_dump" not in tools["java"]["used_by"]
    assert not (env.tmp / "dotnet-ran").exists(), "read-only mode must not execute dotnet"
