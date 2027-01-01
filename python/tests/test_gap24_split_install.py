"""GAP-24: split-APK round trip: adb_install apk_paths, apk_sign apk_paths, adb_uninstall, split-aware inject_gadget.

adb output comes from emulator-5554 (fixtures/split_install, see split_install_PROVENANCE.md); the split
delivery is fixtures/splitdemo.apks (build_splitdemo.sh).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers.patcher import PatcherHandler, gadget_storage
from android_re_mcp.handlers.signing import SigningHandler
from android_re_mcp.paths import tools_dir as _tools_dir_fn
from test_signing import _apk, _fake_java, _signing_env

FIX = Path(__file__).parent / "fixtures" / "split_install"
BUNDLE = Path(__file__).parent / "fixtures" / "splitdemo.apks"

_REAL_TOOLS = _tools_dir_fn()
_APKSIGNER = next(iter(sorted(Path.home().glob("Android/Sdk/build-tools/*/apksigner"), reverse=True)), None)
_SIGNER_JAR = _REAL_TOOLS / "signing" / "uber-apk-signer.jar"
_APKTOOL_JAR = _REAL_TOOLS / "apktool.jar"
_REAL_TOOLS_OK = _SIGNER_JAR.is_file() and _APKTOOL_JAR.is_file() and shutil.which("java") is not None


def _text(name: str) -> str:
    path = FIX / name
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def _proc(name: str, rc: int) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["adb"], rc, _text(f"{name}.stdout"), _text(f"{name}.stderr"))


# ── adb_install ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("name, rc, installed, reason", [
    ("install_multiple_ok", 0, True, None),
    ("install_missing_split", 1, False, "INSTALL_FAILED_MISSING_SPLIT"),
    ("install_incompatible", 1, False, "INSTALL_FAILED_UPDATE_INCOMPATIBLE"),
    ("install_no_certificates", 1, False, "INSTALL_PARSE_FAILED_NO_CERTIFICATES"),
    ("install_stat_failed", 1, False, "file_not_found"),
])
def test_install_output_is_parsed_from_both_streams(name, rc, installed, reason):
    result = device_mod.parse_install_result(_proc(name, rc))
    assert result["installed"] is installed
    assert result.get("reason") == reason


def test_missing_split_failure_is_on_stderr_only():
    # the real run printed the Failure line on stderr; stdout carried only "Performing Streamed Install"
    assert "Failure" not in _text("install_missing_split.stdout")
    assert "INSTALL_FAILED_MISSING_SPLIT" in _text("install_missing_split.stderr")


@pytest.fixture
def fake_adb(monkeypatch):
    calls: list[tuple] = []
    answers: dict = {}

    def adb(*args, serial=None, timeout=120):
        calls.append(args)
        for key, value in answers.items():
            if args[:len(key)] == key:
                return value
        return subprocess.CompletedProcess(["adb"], 0, _text("install_multiple_ok.stdout"), "")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb", adb)
    return calls, answers


def test_apk_paths_use_install_multiple_with_the_flags(fake_adb):
    calls, _ = fake_adb
    out = device_mod.DeviceHandler().adb_install({
        "apk_paths": ["/x/base.apk", "/x/split_config.arm64_v8a.apk"], "downgrade": True, "grant_all": True})
    assert out["status"] == "ok", out
    assert calls == [("install-multiple", "-r", "-t", "-d", "-g", "/x/base.apk", "/x/split_config.arm64_v8a.apk")]
    assert out["output"]["apk_paths"] == ["/x/base.apk", "/x/split_config.arm64_v8a.apk"]


def test_single_install_keeps_its_default_flags(fake_adb):
    calls, _ = fake_adb
    out = device_mod.DeviceHandler().adb_install({"apk_path": "/x/a.apk"})
    assert out["status"] == "ok" and calls == [("install", "-r", "-t", "/x/a.apk")]
    device_mod.DeviceHandler().adb_install({"apk_path": "/x/a.apk", "replace": False, "allow_test": False})
    assert calls[-1] == ("install", "/x/a.apk")


def test_failed_install_returns_the_code_as_reason(fake_adb):
    calls, answers = fake_adb
    answers[("install-multiple",)] = _proc("install_incompatible", 1)
    out = device_mod.DeviceHandler().adb_install({"apk_paths": ["/x/base.apk", "/x/s.apk"]})
    assert out["status"] == "error" and out["reason"] == "INSTALL_FAILED_UPDATE_INCOMPATIBLE", out
    assert "adb_uninstall" in out["hint"]
    assert out["output"]["installed"] is False


def test_install_refuses_both_and_neither(fake_adb):
    calls, _ = fake_adb
    handler = device_mod.DeviceHandler()
    assert handler.adb_install({})["reason"] == "bad_arguments"
    assert handler.adb_install({"apk_path": "/x/a.apk", "apk_paths": ["/x/b.apk"]})["reason"] == "bad_arguments"
    assert calls == []
    for bad in ({}, {"apk_path": "/tmp/a.apk", "apk_paths": ["/tmp/b.apk"]}, {"apk_paths": []}):
        with pytest.raises(guard.GuardError):
            guard.validate("adb_install", bad)


# ── adb_uninstall ────────────────────────────────────────────────────────

@pytest.fixture
def uninstall_env(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "all")
    calls: list[tuple] = []
    state = {"installed": True, "system": False, "kept": False}

    def adb(*args, serial=None, timeout=120):
        calls.append(args)
        if args[:3] == ("shell", "pm", "path"):
            return (subprocess.CompletedProcess(["adb"], 0, _text("pm_path_after.stdout"), "") if state["installed"]
                    else subprocess.CompletedProcess(["adb"], 1, "", ""))
        if args[:5] == ("shell", "pm", "list", "packages", "-u"):
            listed = state["installed"] or state["kept"]
            return subprocess.CompletedProcess(["adb"], 0, _text("list_uninstalled.stdout") if listed else "", "")
        if args[:5] == ("shell", "pm", "list", "packages", "-s"):
            if not state["system"]:
                return subprocess.CompletedProcess(["adb"], 0, "", "")
            exact = args[-1] == "com.android.settings"
            return subprocess.CompletedProcess(["adb"], 0, _text("list_system.stdout" if exact
                                                                 else "list_system_prefix.stdout"), "")
        if args[:4] == ("shell", "cmd", "package", "uninstall"):
            if not (state["installed"] or state["kept"]):
                return subprocess.CompletedProcess(["adb"], 1, _text("cmd_uninstall_unknown.stdout"), "")
            state["kept"] = "-k" in args
            state["installed"] = False
            return subprocess.CompletedProcess(["adb"], 0, _text("cmd_uninstall_keep.stdout"), "")
        raise AssertionError(args)

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb", adb)
    return calls, state


def test_keep_data_goes_through_cmd_package_not_adb_uninstall(uninstall_env):
    # `adb uninstall -k` only prints advice and exits 1 on API 36 (captured); cmd package uninstall -k works
    calls, state = uninstall_env
    out = device_mod.DeviceHandler().adb_uninstall({"package": "com.example.splitdemo", "keep_data": True})
    assert out["status"] == "ok", out
    assert ("shell", "cmd", "package", "uninstall", "-k", "com.example.splitdemo") in calls
    assert not any(c[0] == "uninstall" for c in calls)
    assert out["output"]["kept_data"] is True and "pm list packages -u" in out["output"]["note"]
    # the kept-data package can still be fully removed
    again = device_mod.DeviceHandler().adb_uninstall({"package": "com.example.splitdemo"})
    assert again["status"] == "ok" and again["output"]["was_data_only"] is True
    gone = device_mod.DeviceHandler().adb_uninstall({"package": "com.example.splitdemo"})
    assert gone["status"] == "error" and gone["reason"] == "not_installed"


def test_system_package_needs_an_explicit_user(uninstall_env):
    calls, state = uninstall_env
    state["system"] = True
    out = device_mod.DeviceHandler().adb_uninstall({"package": "com.android.settings"})
    assert out["status"] == "error" and out["reason"] == "system_package", out
    assert not any(c[:4] == ("shell", "cmd", "package", "uninstall") for c in calls)
    ok = device_mod.DeviceHandler().adb_uninstall({"package": "com.android.settings", "user": 0})
    assert ok["status"] == "ok" and ("shell", "cmd", "package", "uninstall", "--user", "0",
                                     "com.android.settings") in calls


def test_system_check_matches_the_whole_name(uninstall_env):
    # `pm list packages -s com.android.setting` lists com.android.settings (a substring filter, captured)
    calls, state = uninstall_env
    state["system"] = True
    out = device_mod.DeviceHandler().adb_uninstall({"package": "com.android.setting"})
    assert out["status"] == "ok", out


def test_uninstall_failure_code_is_the_reason(monkeypatch):
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)

    def adb(*args, serial=None, timeout=120):
        if args[:3] == ("shell", "pm", "path"):
            return subprocess.CompletedProcess(["adb"], 0, _text("pm_path_after.stdout"), "")
        if args[:5] == ("shell", "pm", "list", "packages", "-s"):
            return subprocess.CompletedProcess(["adb"], 0, "", "")
        return subprocess.CompletedProcess(["adb"], 1, _text("cmd_uninstall_unknown.stdout"), "")

    monkeypatch.setattr(device_mod, "_adb", adb)
    out = device_mod.DeviceHandler().adb_uninstall({"package": "com.example.splitdemo"})
    assert out["status"] == "error" and out["reason"] == "DELETE_FAILED_INTERNAL_ERROR", out


def test_uninstall_guard(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "all")
    for bad in ({}, {"package": "bad;pkg"}, {"package": "com.x", "user": -1}, {"package": "com.x", "keep_data": "y"}):
        with pytest.raises(guard.GuardError):
            guard.validate("adb_uninstall", bad)
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "")
    with pytest.raises(guard.GuardError):
        guard.validate("adb_uninstall", {"package": "com.x"})  # device-extra is off


# ── apk_sign apk_paths ───────────────────────────────────────────────────

def test_sign_set_resigns_every_part_with_one_config(tmp_path, monkeypatch):
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "ok")
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    base, split = _apk(tmp_path, "base.apk"), _apk(tmp_path, "split_config.arm64_v8a.apk")
    out = SigningHandler().apk_sign({"apk_paths": [str(base), str(split)]})
    assert out["status"] == "ok", out
    assert [Path(p).name for p in out["output"]["signed_paths"]] == [
        "base-aligned-debugSigned.apk", "split_config.arm64_v8a-aligned-debugSigned.apk"]
    argv = (tmp_path / "argv.log").read_text().splitlines()
    assert argv.count("--allowResign") == 2 and argv.count("myalias") == 2
    assert out["output"]["install"] == {"tool": "adb_install", "apk_paths": out["output"]["signed_paths"]}


def test_sign_set_fails_as_a_whole_and_names_the_file(tmp_path, monkeypatch):
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "fail")
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    base, split = _apk(tmp_path, "base.apk"), _apk(tmp_path, "split.apk")
    out = SigningHandler().apk_sign({"apk_paths": [str(base), str(split)]})
    assert out["status"] == "error" and out["error"].startswith(str(base)), out
    assert out["output"]["failed"] == str(base)
    missing = SigningHandler().apk_sign({"apk_paths": [str(base), str(tmp_path / "nope.apk")]})
    assert missing["reason"] == "file_not_found"


def test_single_apk_sign_does_not_resign(tmp_path, monkeypatch):
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "ok")
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    assert SigningHandler().apk_sign({"apk_path": str(_apk(tmp_path))})["status"] == "ok"
    assert "--allowResign" not in (tmp_path / "argv.log").read_text()


# ── inject_gadget on a split delivery ────────────────────────────────────

def test_the_fixture_is_a_device_layout_split_set(tmp_path):
    parts = PatcherHandler._split_parts(BUNDLE, tmp_path / "parts")
    assert [p.name for p in parts] == ["base.apk", "split_config.arm64_v8a.apk", "split_config.x86_64.apk"]
    manifests = {p.name: PatcherHandler._part_manifest(p) for p in parts}
    assert manifests["base.apk"]["split"] is None
    assert manifests["split_config.arm64_v8a.apk"]["split"] == "config.arm64_v8a"
    assert {m["extract_native_libs"] for m in manifests.values()} == {"false"}
    one = tmp_path / "one.zip"
    with zipfile.ZipFile(one, "w") as z:
        z.write(parts[0], "base.apk")
    handler = PatcherHandler()
    assert handler._inject_split(one, {}, ["java"])["reason"] == "not_a_bundle"


def test_internet_is_added_only_for_socket_configs(tmp_path):
    work = tmp_path / "decoded"
    work.mkdir()
    (work / "AndroidManifest.xml").write_text(_text("splitdemo_base_decoded_manifest.xml"), encoding="utf-8")
    script_cfg = '{"interaction":{"type":"script","path":"/data/local/tmp/x.js"}}'
    assert PatcherHandler._ensure_internet(work, script_cfg) is False
    listen = '{"interaction":{"type":"listen","address":"127.0.0.1","port":27042}}'
    assert PatcherHandler._ensure_internet(work, listen) is True
    text = (work / "AndroidManifest.xml").read_text(encoding="utf-8")
    assert text.count('android:name="android.permission.INTERNET"') == 1
    assert PatcherHandler._ensure_internet(work, listen) is False  # already there


def test_extract_native_libs_false_keeps_so_stored(tmp_path):
    work = tmp_path / "decoded"
    work.mkdir()
    (work / "AndroidManifest.xml").write_text(_text("splitdemo_base_decoded_manifest.xml"), encoding="utf-8")
    (work / "apktool.yml").write_text(_text("splitdemo_base_apktool.yml"), encoding="utf-8")
    assert PatcherHandler._keep_libs_stored(work) is True
    lines = (work / "apktool.yml").read_text(encoding="utf-8").splitlines()
    at = lines.index("doNotCompress:")
    assert set(lines[at + 1:at + 4]) == {"- so", "- arsc", "- dex"}
    (work / "AndroidManifest.xml").write_text(
        _text("splitdemo_base_decoded_manifest.xml").replace('android:extractNativeLibs="false" ', ""),
        encoding="utf-8")
    assert PatcherHandler._keep_libs_stored(work) is False


@pytest.mark.skipif(not _REAL_TOOLS_OK, reason="apktool.jar, uber-apk-signer.jar or java not available")
def test_real_split_inject_puts_the_gadget_in_the_abi_split(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", os.environ["PATH"])
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[signing]\njar_path = "{_SIGNER_JAR}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(cfg))
    import android_re_mcp.handlers.apktoolbin as apktoolbin

    monkeypatch.setattr(apktoolbin, "resolve_apktool",
                        lambda *a, **k: ([shutil.which("java"), "-jar", str(_APKTOOL_JAR)], "2.12.1"))
    gadget = tmp_path / "frida-gadget-test-android-arm64.so"
    gadget.write_bytes(b"\x7fELF" + bytes(8192))
    bundle = tmp_path / "splitdemo.apks"
    shutil.copy2(BUNDLE, bundle)
    out = PatcherHandler().inject_gadget({"apk_path": str(bundle), "gadget_path": str(gadget)})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["abi"] == "arm64-v8a" and o["gadget_in"] == "split_config.arm64_v8a.apk"
    assert o["added_permission"] == "android.permission.INTERNET"
    assert o["extract_native_libs"] is False
    assert o["gadget_storage"]["stored"] and o["gadget_storage"]["page_aligned"], o["gadget_storage"]
    out_dir = Path(o["output_dir"])
    assert sorted(p.name for p in out_dir.glob("*.apk")) == [
        "base.apk", "split_config.arm64_v8a.apk", "split_config.x86_64.apk"]
    with zipfile.ZipFile(out_dir / "base.apk") as z:
        assert not any(n.startswith("lib/") for n in z.namelist())
    with zipfile.ZipFile(out_dir / "split_config.x86_64.apk") as z:
        assert "lib/x86_64/libgadget.so" not in z.namelist()
    assert gadget_storage(out_dir / "split_config.arm64_v8a.apk", "arm64-v8a") == o["gadget_storage"]
    if _APKSIGNER is not None:  # one signer for every part
        certs = set()
        for part in out_dir.glob("*.apk"):
            printed = subprocess.run([str(_APKSIGNER), "verify", "--print-certs", str(part)], capture_output=True,
                                     text=True, check=True).stdout
            certs |= {line for line in printed.splitlines() if "certificate SHA-256 digest" in line}
        assert len(certs) == 1, certs


def test_bundles_reach_inject_gadget_but_no_other_apk_tool():
    guard.validate("inject_gadget", {"apk_path": str(BUNDLE)})
    with pytest.raises(guard.GuardError, match="split-APK bundle"):
        guard.validate("apk_analyze_full", {"apk_path": str(BUNDLE)})
