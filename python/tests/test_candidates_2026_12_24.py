"""Regression tests for the 2026-12-24 audit's "candidates not reproduced".

The audit read these in the code but did not demonstrate them. Each test here
demonstrates one and fails on the code as it was before its fix.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import os

import pytest

from android_re_mcp.config import tools_dir
from android_re_mcp.handlers.apkops import ApkOpsHandler

# conftest clears ANDROID_RE_MCP_TOOLS_DIR; tests that run a real pinned tool re-pin it to this
_REAL_TOOLS_DIR = str(tools_dir())


def _corrupt_entry_data(apk: Path, name: str) -> None:
    """Overwrite a deflated entry's data with bytes that do not inflate; its headers still read."""
    data = bytearray(apk.read_bytes())
    with zipfile.ZipFile(apk) as zf:
        info = zf.getinfo(name)
    name_len, extra_len = struct.unpack_from("<HH", data, info.header_offset + 26)
    start = info.header_offset + 30 + name_len + extra_len
    data[start:start + info.compress_size] = bytes((b * 7 + 13) & 0xFF for b in range(info.compress_size))
    apk.write_bytes(bytes(data))


# ── zip_extract overwrite=true must not lose the file it was replacing ────

def test_zip_extract_overwrite_keeps_the_old_file_when_the_entry_does_not_read(tmp_path):
    apk = tmp_path / "bad.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/a.bin", b"A" * 4096)
    _corrupt_entry_data(apk, "assets/a.bin")
    target = tmp_path / "out" / "assets" / "a.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"the analyst's edited copy")

    out = ApkOpsHandler().zip_extract({"apk_path": str(apk), "entries": ["assets/a.bin"],
                                       "output_dir": str(tmp_path / "out"), "overwrite": True})["output"]

    assert out["results"][0]["ok"] is False
    assert target.read_bytes() == b"the analyst's edited copy"
    assert [p.name for p in target.parent.iterdir()] == ["a.bin"], "no temporary file is left behind"


def test_zip_extract_overwrite_still_replaces_the_file_when_the_entry_reads(tmp_path):
    apk = tmp_path / "good.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/a.bin", b"new")
    target = tmp_path / "out" / "assets" / "a.bin"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"old")

    out = ApkOpsHandler().zip_extract({"apk_path": str(apk), "entries": ["assets/a.bin"],
                                       "output_dir": str(tmp_path / "out"), "overwrite": True})["output"]

    assert out["results"][0]["ok"] is True
    assert target.read_bytes() == b"new"
    assert [p.name for p in target.parent.iterdir()] == ["a.bin"]


def test_zip_extract_writes_with_the_usual_file_mode(tmp_path):
    apk = tmp_path / "good.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("a.txt", b"x")
    ApkOpsHandler().zip_extract({"apk_path": str(apk), "entries": ["a.txt"], "output_dir": str(tmp_path / "out")})
    mask = os.umask(0o022)
    os.umask(mask)
    assert (tmp_path / "out" / "a.txt").stat().st_mode & 0o777 == 0o666 & ~mask


# ── apk_decompile must not wipe an earlier, edited decode ─────────────────

def test_apk_decompile_moves_an_earlier_decode_aside(tmp_path, monkeypatch):
    from android_re_mcp.handlers.apktoolbin import resolve_apktool
    from android_re_mcp.handlers.static import StaticHandler

    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", _REAL_TOOLS_DIR)
    if isinstance(resolve_apktool(), dict):
        pytest.skip("apktool is not installed")
    apk = tmp_path / "notesdemo.apk"
    apk.write_bytes((Path(__file__).parent / "fixtures" / "notesdemo.apk").read_bytes())
    first = StaticHandler().apk_decompile({"apk_path": str(apk), "mode": "resources_only"})
    assert first["status"] == "ok", first
    out_dir = Path(first["output"]["out_dir"])
    (out_dir / "edited.smali").write_text("the analyst's patch")

    second = StaticHandler().apk_decompile({"apk_path": str(apk), "mode": "resources_only"})

    assert second["status"] == "ok", second
    assert not (out_dir / "edited.smali").exists()
    previous = Path(second["output"]["previous_out_dir"])
    assert (previous / "edited.smali").read_text() == "the analyst's patch"


# ── smali_patch wants a directory ─────────────────────────────────────────

def test_smali_patch_refuses_a_file_for_smali_dir(tmp_path):
    from android_re_mcp.handlers.patcher import PatcherHandler

    smali = tmp_path / "B.smali"
    smali.write_text(".class Lcom/a/B;\nconst/4 v0, 0x1\n")

    result = PatcherHandler().smali_patch({"smali_dir": str(smali), "class_name": "com.a.B",
                                           "search": "0x1", "replace": "0x0"})

    assert result["status"] == "error" and result["reason"] == "not_a_directory", result
    assert smali.read_text().endswith("0x1\n")


# ── android_google_services reads a UTF-16 resource string pool ───────────

def test_google_services_finds_a_key_in_a_utf16_string_pool():
    from android_re_mcp.handlers.googleservices import GoogleServicesHandler

    apk = Path(__file__).parent / "fixtures" / "utf16pool.apk"  # aapt v1: UTF-16 pool
    scan = GoogleServicesHandler().android_google_services({"apk_path": str(apk)})["output"]["arsc_scan"]

    assert "AIzaSyA00000000000000000000000000000000" in str(scan["patterns"]["Google API Key"])
    assert "https://utf16-pool-demo.firebaseio.com" in str(scan["patterns"]["Firebase Realtime DB URL"])


# ── a DEX 041 container's every part is read, not only the first ──────────

CONTAINER_041 = Path(__file__).parent / "fixtures" / "container041.dex"  # two parts; both run on ART (f982678d)


def test_dex_strings_reads_every_part_of_a_041_container():
    from android_re_mcp.handlers.static import _dex_strings

    strings = _dex_strings(CONTAINER_041.read_bytes())

    assert "https://first-part.example.com/a" in strings
    assert "https://second-part.example.com/b" in strings


def test_find_urls_sees_the_second_part_of_a_041_container(tmp_path):
    from android_re_mcp.handlers.static import StaticHandler

    apk = tmp_path / "c.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.write(CONTAINER_041, "classes.dex")

    result = StaticHandler().find_urls({"apk_path": str(apk)})

    assert "https://second-part.example.com/b" in str(result["output"]), result


# ── apk_analyze_full names Flutter, React Native and Unity apps ───────────

# apkid's matches for talsec's FreeRASP Flutter demo (debug), abridged from its real output: no framework rule fires
_APKID_FLUTTER_DEMO = {"files": [
    {"filename": "x.apk!classes.dex", "matches": {"packer": ["dexguard"]}},
    {"filename": "x.apk!classes2.dex", "matches": {"anti_debug": ["debug.isdebuggerconnected() check"],
                                                   "compiler": ["r8"]}},
]}


@pytest.mark.parametrize(("entries", "framework"), [
    # engine files as `unzip -l` lists them in the FreeRASP Flutter and React Native demos and a Unity il2cpp game
    (["classes.dex", "lib/arm64-v8a/libflutter.so", "lib/armeabi-v7a/libflutter.so"], "Flutter"),
    (["classes.dex", "assets/index.android.bundle", "lib/arm64-v8a/libhermes.so"], "React Native"),
    (["classes.dex", "assets/bin/Data/Managed/Metadata/global-metadata.dat"], "Unity"),
])
def test_analyze_full_framework_comes_from_the_engine_files(tmp_path, entries, framework):
    from android_re_mcp.handlers.static import _apk_entry_names, _derive_framework

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        for name in entries:
            zf.writestr(name, b"")

    assert _derive_framework(_APKID_FLUTTER_DEMO, _apk_entry_names(str(apk))) == framework


def test_analyze_full_framework_of_a_plain_app_is_still_native(tmp_path):
    from android_re_mcp.handlers.static import _apk_entry_names, _derive_framework

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", b"")
        zf.writestr("lib/arm64-v8a/libsqlcipher.so", b"")

    assert _derive_framework(_APKID_FLUTTER_DEMO, _apk_entry_names(str(apk))) == "Native (Java/Kotlin)"
    assert _derive_framework({}, []) is None
    assert _derive_framework({}, ["classes.dex"]) is None  # no apkid and no engine file: unknown, not "native"


# ── code review of 1.20.1: zip_update's duplicate scan was quadratic ──────

def test_zip_update_on_a_20000_entry_zip_does_not_take_quadratic_time(tmp_path):
    import time

    big = tmp_path / "big.zip"
    with zipfile.ZipFile(big, "w") as zf:
        for i in range(20000):
            zf.writestr(f"assets/f{i}.txt", b"x")
    start = time.monotonic()
    result = ApkOpsHandler().zip_update({"zip_path": str(big), "output_apk": str(tmp_path / "out.zip"),
                                         "ops": [{"op": "delete", "entry_path": "assets/f1.txt"}]})
    elapsed = time.monotonic() - start
    assert result["status"] == "ok" and result["output"]["results"] == [
        {"op": "delete", "entry": "assets/f1.txt", "ok": True}], result
    assert elapsed < 10, f"{elapsed:.1f} s (26 s with the per-entry rescan)"


# ── code review of 1.20.1: a control whose only check raised is not "partial" ──

def test_vuln_sweep_a_control_whose_only_check_raised_is_not_assessed(monkeypatch):
    from android_re_mcp.handlers import sweep as sweep_mod

    def boom(_self, _ctx):
        raise ValueError("boom")

    # MASVS-RESILIENCE-4's checks: manifest_debuggable and (since GAP-1) test_only
    monkeypatch.setattr(sweep_mod.SweepHandler, "_eval_manifest_debuggable", boom)
    monkeypatch.setattr(sweep_mod.SweepHandler, "_eval_test_only", boom)
    apk = Path(__file__).parent / "fixtures" / "exported_components.apk"

    out = sweep_mod.SweepHandler().vuln_sweep({"apk_path": str(apk)})["output"]

    assert out["checks"]["manifest_debuggable"]["state"] == "error"
    assert out["coverage"]["MASVS-RESILIENCE-4"]["state"] == "not_assessed", out["coverage"]["MASVS-RESILIENCE-4"]


# ── two findings must not share a title: elided titles and masked secrets ──

def test_two_long_urls_that_differ_past_the_cut_stay_two_findings():
    from android_re_mcp.handlers import sweep as sweep_mod

    handler = sweep_mod.SweepHandler()
    ctx = {"package": "com.example", "apk_path": "/tmp/x.apk", "sha256": "0" * 64}
    base = "http://example.com/" + "a" * 400
    first, second = (handler._finding(ctx, title=f"Cleartext URL {base}?q={q}", masvs=["MASVS-NETWORK-1"])
                     for q in (1, 2))

    assert len(first["title"]) <= 300 and len(second["title"]) <= 300
    assert first["fingerprint"] != second["fingerprint"]


def test_two_secrets_with_the_same_ends_get_different_masks():
    from android_re_mcp.handlers.sweep import _mask

    one, two = "AIzaSyB1111111111111111111111111111111ab", "AIzaSyB2222222222222222222222222222222ab"
    assert _mask(one) != _mask(two)
    assert "1111" not in _mask(one) and _mask(one).startswith("AIza...ab")
    assert _mask("short1") != _mask("short2") and "short" not in _mask("short1")


# ── code review of 1.20.1: a group's property while the group is off is dropped, not refused ──

def test_a_disabled_groups_property_is_still_dropped_not_refused():
    from android_re_mcp import guard
    from android_re_mcp import server as server_mod

    assert "device-extra" not in guard.enabled_groups()
    assert server_mod._schema_problem("adb_ui_dump", {"format": "json"}) is None
    assert server_mod._schema_problem("scrcpy_screenshot", {"annotate": True}) is None
    # a misspelled name is still refused
    assert server_mod._schema_problem("adb_ui_dump", {"formatt": "json"}) is not None


# ── code review of 1.20.1: ui_text's partial count is in the caller's characters ──

def _failing_on_call(n):
    calls: list[tuple] = []

    def fake_input(*tokens, serial=None, tool=""):
        calls.append(tokens)
        if len(calls) < n:
            return {"status": "ok", "tool": tool, "output": {}}
        return {"status": "error", "tool": tool, "error": "boom", "reason": "adb_input_failed"}
    return fake_input


@pytest.mark.parametrize(("text", "fail_on", "typed"), [
    ("a b c\nd e", 2, 5),   # 'a%sb%sc' typed, then ENTER fails: five of the caller's characters, not seven
    ("ab\r\ncd", 3, 4),     # 'ab', ENTER for CRLF, then 'cd' fails: a, b and the CRLF pair
    ("éa\nb", 2, 2),        # dead-key 'é' is mark + base in the plan, one character to the caller
])
def test_ui_text_partial_count_is_in_the_callers_characters(monkeypatch, text, fail_on, typed):
    from android_re_mcp.handlers import device as device_mod

    handler = device_mod.DeviceHandler()
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    handler._input = _failing_on_call(fail_on)

    result = handler.ui_text({"text": text})

    assert result["reason"] == "partial_text", result
    assert result["output"]["typed_chars"] == typed, result
    assert "ADBKeyboard" not in result["error"] and "input text typed" in result["error"]


def test_ui_text_async_partial_count_is_in_the_callers_characters(monkeypatch):
    import asyncio

    from android_re_mcp.handlers import device as device_mod

    handler = device_mod.DeviceHandler()
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    sync_fake = _failing_on_call(2)

    async def fake_input(*tokens, serial=None, tool=""):
        return sync_fake(*tokens, serial=serial, tool=tool)

    handler._input_unlocked_async = fake_input
    result = asyncio.run(handler.ui_text_async({"text": "a b c\nd e"}))

    assert result["reason"] == "partial_text", result
    assert result["output"]["typed_chars"] == 5


# ── two server processes on one data folder must not lose each other's findings ──

def _add_findings(home: str, worker: int, count: int) -> None:
    os.environ["ANDROID_RE_MCP_HOME"] = home
    from android_re_mcp.handlers.findings import FindingsHandler

    handler = FindingsHandler()
    for index in range(count):
        result = handler.findings_add({"package": "com.example.race", "title": f"finding {worker}-{index}"})
        assert result["status"] == "ok", result


@pytest.mark.skipif(os.name == "nt", reason="uses fork")
def test_findings_added_from_four_processes_are_all_kept(tmp_path):
    import json
    import multiprocessing

    home = tmp_path / "data"
    context = multiprocessing.get_context("fork")
    workers = [context.Process(target=_add_findings, args=(str(home), w, 25)) for w in range(4)]
    for process in workers:
        process.start()
    for process in workers:
        process.join(60)
    assert all(process.exitcode == 0 for process in workers)

    store = next(home.rglob("findings.json"))
    assert len(json.loads(store.read_text())["findings"]) == 100  # 27 to 51 with a thread lock only


# ── inject_gadget: an <activity-alias> launcher, and the app's own ABI ────

GADGET_ARM64_APK = Path(__file__).parent / "fixtures" / "gadget_arm64.apk"  # launcher on an <activity-alias>
GADGET_V7A_APK = Path(__file__).parent / "fixtures" / "gadget_v7a.apk"      # 32-bit-only: lib/armeabi-v7a only


def test_inject_gadget_finds_the_target_of_an_activity_alias_launcher(tmp_path, monkeypatch):
    import shutil
    import subprocess

    from android_re_mcp.handlers.apktoolbin import resolve_apktool
    from android_re_mcp.handlers.patcher import PatcherHandler

    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", _REAL_TOOLS_DIR)
    resolved = resolve_apktool()
    if isinstance(resolved, dict) or shutil.which("java") is None:
        pytest.skip("apktool is not installed")
    work = tmp_path / "work"
    subprocess.run([*resolved[0], "d", "-f", "-o", str(work), str(GADGET_ARM64_APK)], check=True,
                   capture_output=True, stdin=subprocess.DEVNULL)

    target = PatcherHandler()._gadget_target_smali(work)

    assert target is not None and target.name == "Main.smali", target


def test_inject_gadget_picks_the_abi_the_app_already_runs_as(monkeypatch, tmp_path):
    from android_re_mcp.handlers import apktoolbin
    from android_re_mcp.handlers.patcher import PatcherHandler

    asked: list[str] = []
    monkeypatch.setattr(apktoolbin, "resolve_apktool", lambda tool="apktool": (["java", "-jar", "apktool.jar"], "2"))
    monkeypatch.setattr(PatcherHandler, "_find_gadget", lambda self, path, abi: asked.append(abi))
    apk = tmp_path / "app.apk"
    apk.write_bytes(GADGET_V7A_APK.read_bytes())

    result = PatcherHandler().inject_gadget({"apk_path": str(apk)})

    assert asked == ["armeabi-v7a"], asked  # arm64-v8a would make the app 64-bit and lose its own libraries
    assert result["status"] == "missing_tool" and "armeabi-v7a" in result["error"]


def test_inject_gadget_warns_when_the_abi_argument_is_not_the_apps(tmp_path, monkeypatch):
    import shutil

    from android_re_mcp.handlers.apktoolbin import resolve_apktool
    from android_re_mcp.handlers.patcher import PatcherHandler

    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", _REAL_TOOLS_DIR)
    if isinstance(resolve_apktool(), dict) or shutil.which("java") is None:
        pytest.skip("apktool is not installed")
    if PatcherHandler()._find_gadget("", "arm64-v8a") is None:
        pytest.skip("no arm64 frida-gadget in the tools folder")
    apk = tmp_path / "app.apk"
    apk.write_bytes(GADGET_V7A_APK.read_bytes())

    result = PatcherHandler().inject_gadget({"apk_path": str(apk), "abi": "arm64-v8a"})

    assert result["status"] == "ok", result
    assert result["output"]["abi"] == "arm64-v8a"
    assert any("armeabi-v7a" in warning for warning in result["output"]["warnings"]), result["output"]


# ── rasp_bypass templates keep the memory they hand to a hooked call ──────

def test_rasp_templates_never_pass_an_unretained_allocation_to_a_call():
    """`args[0] = Memory.allocUtf8String(...)` leaves the only reference in a temporary Frida may collect."""
    import re

    from android_re_mcp.handlers import rasp

    bare = re.compile(r"args\[\d+\]\s*=\s*Memory\.alloc")
    offenders = [(vendor, name) for vendor, per in rasp._BYPASS_SCRIPTS.items()
                 for name, script in per.items() if bare.search(script)]
    assert offenders == []
