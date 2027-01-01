"""Regression tests for the second review of 2026-12-21.

One test per defect; each fails when its fix is reverted.
"""

import importlib.util
import json
import shutil
import sys
import types
import xml.etree.ElementTree as ET
import zipfile

import pytest

from android_re_mcp.handlers import apiextractor, apkops, device, dex, dynamic, network, patcher, rasp, signing, static, sweep

ANDROID = "http://schemas.android.com/apk/res/android"


def _zip(path, entries):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return path


# ── static ───────────────────────────────────────────────────────────────


def _apkid(path, matches):
    return {"apkid_version": "3.0.0", "files": [{"filename": path, "matches": matches}], "rules_sha256": "0"}


def test_the_apk_path_does_not_decide_the_framework_or_protection_tier():
    plain = _apkid("/work/unity_community/r8-packer/app.apk!classes.dex", {"compiler": ["dexlib 2.x"]})
    assert static._derive_framework(plain) == "Native (Java/Kotlin)"
    assert static._derive_protection_tier(plain) == "none"
    protected = _apkid("app.apk!classes.dex", {"protector": ["DexProtector"]})
    assert static._derive_protection_tier(protected) == "standard"
    assert static._derive_protection_tier(_apkid("app.apk", {"obfuscator": ["DexGuard"]})) == "enterprise"


@pytest.mark.skipif(shutil.which("rg") is None, reason="ripgrep not installed")
def test_search_strings_reads_ignored_and_hidden_files(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".gitignore").write_text("smali/\n")
    (tmp_path / "smali").mkdir()
    (tmp_path / "smali" / "a.smali").write_text("const-string v0, \"needle\"\n")
    (tmp_path / ".hidden").write_text("needle\n")
    out = static.StaticHandler().search_strings({"path": str(tmp_path), "pattern": "needle"})
    assert out["status"] == "ok", out
    assert out["output"]["total"] == 2, out


class _ManifestApk:
    """An APK with one intent-filtered activity and a minSdk but no targetSdk."""

    xml = (f'<manifest xmlns:android="{ANDROID}"><application>'
           '<activity android:name=".Main"><intent-filter/></activity></application></manifest>')
    min_sdk, target_sdk = "33", None

    def __init__(self, path=None):
        pass

    def get_android_manifest_xml(self):
        return ET.fromstring(self.xml)

    def get_package(self):
        return "com.example"

    def get_min_sdk_version(self):
        return self.min_sdk

    def get_target_sdk_version(self):
        return self.target_sdk

    def get_files(self):
        return []


def test_a_missing_target_sdk_means_the_min_sdk(monkeypatch, tmp_path):
    assert static._component_entries(_ManifestApk())[0]["exported"] is False
    monkeypatch.setattr(static, "_load_androguard", lambda: (_ManifestApk,))
    out = sweep._manifest_extras(str(_zip(tmp_path / "a.apk", {"x": "y"})))
    assert out["status"] == "ok", out
    assert out["output"]["components"][0]["exported"] is False


def test_the_application_permission_protects_components(monkeypatch, tmp_path):
    class Guarded(_ManifestApk):
        # GAP-19: the inherited permission must be signature-level to protect; an undefined one would not.
        xml = (f'<manifest xmlns:android="{ANDROID}">'
               '<permission android:name="com.example.P" android:protectionLevel="signature"/>'
               '<application android:permission="com.example.P">'
               '<service android:name=".S" android:exported="true"/></application></manifest>')

    monkeypatch.setattr(static, "_load_androguard", lambda: (Guarded,))
    out = sweep._manifest_extras(str(_zip(tmp_path / "a.apk", {"x": "y"})))
    component = out["output"]["components"][0]
    assert component["protected"] is True and component["permissions"] == ["com.example.P"], component
    assert component["permission_guards"][0]["guard"] == "strong", component


def _cleartext_findings(nsc_xml, target_sdk):
    summary = sweep._nsc_summary(ET.fromstring(nsc_xml))
    handler = sweep.SweepHandler.__new__(sweep.SweepHandler)
    handler._stage_ok = lambda ctx, name: True
    handler._finding = lambda ctx, **kw: kw
    handler._evidence = lambda *a, **k: {}
    ctx = {"outputs": {
        "manifest": {"target_sdk": target_sdk, "min_sdk": 21},
        "manifest_extras": {"attrs": {}, "nsc_declared": True, "nsc_parsed": True,
                            "network_security_config": summary},
    }}
    return handler._eval_cleartext_traffic(ctx)["findings"]


def test_a_network_config_without_a_cleartext_rule_keeps_the_platform_default():
    silent = "<network-security-config><base-config/></network-security-config>"
    assert len(_cleartext_findings(silent, 27)) == 1
    assert len(_cleartext_findings("<network-security-config/>", 27)) == 1
    assert _cleartext_findings(silent, 28) == []
    off = '<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>'
    assert _cleartext_findings(off, 27) == []


# ── rasp, dex, patcher, signing, api extractor ───────────────────────────


def test_rasp_library_names_match_only_native_libraries(tmp_path, monkeypatch):
    monkeypatch.setattr(rasp, "find_cli", lambda name: None)
    apk = _zip(tmp_path / "a.apk", {"res/drawable/ic_guard.png": b"png", "assets/zshield.json": b"{}"})
    out = rasp.RaspHandler().rasp_identify({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    assert out["output"]["detected"] == [], out


def test_a_dex_is_matched_by_size_only_when_one_entry_has_that_size(tmp_path):
    apk = _zip(tmp_path / "a.apk", {"classes.dex": b"AAAA", "classes2.dex": b"BBBB"})
    (tmp_path / "patched.dex").write_bytes(b"CCCC")
    assert dex.DexHandler._find_dex_entry(apk, str(tmp_path / "patched.dex")) == ""
    apk = _zip(tmp_path / "b.apk", {"classes.dex": b"AAAA", "classes2.dex": b"BB"})
    (tmp_path / "other.dex").write_bytes(b"CC")
    assert dex.DexHandler._find_dex_entry(apk, str(tmp_path / "other.dex")) == "classes2.dex"


def test_a_gadget_path_that_does_not_exist_is_an_error(tmp_path, monkeypatch):
    from android_re_mcp.handlers import apktoolbin

    monkeypatch.setattr(apktoolbin, "resolve_apktool", lambda *a, **k: (["false"], "2.12.1"))
    apk = _zip(tmp_path / "a.apk", {"AndroidManifest.xml": "<manifest/>"})
    out = patcher.PatcherHandler().inject_gadget({"apk_path": str(apk), "gadget_path": str(tmp_path / "no.so")})
    assert out["status"] == "error", out
    assert "no.so" in out["error"], out


def test_rebuild_sign_needs_a_smali_folder(tmp_path, monkeypatch):
    from android_re_mcp.handlers import apktoolbin

    monkeypatch.setattr(apktoolbin, "resolve_apktool", lambda *a, **k: (["false"], "2.12.1"))
    out = signing.SigningHandler().apk_rebuild_sign({"smali_dir": str(tmp_path / "missing")})
    assert out["status"] == "error", out
    assert "is not a folder" in out["error"], out


def test_retrofit_http_annotation_reports_its_method_and_path(tmp_path):
    (tmp_path / "Api.smali").write_text(
        ".class public interface abstract Lcom/example/Api;\n"
        ".method public abstract remove()V\n"
        "    .annotation runtime Lretrofit2/http/HTTP;\n"
        "        hasBody = true\n"
        "        method = \"DELETE\"\n"
        "        path = \"v1/items\"\n"
        "    .end annotation\n"
        ".end method\n")
    out = apiextractor.ApiExtractorHandler().android_api_extractor({"smali_dir": str(tmp_path)})
    assert out["status"] == "ok", out
    text = json.dumps(out)
    assert "v1/items" in text and "DELETE" in text and "hasBody" not in text, text


# ── frida ────────────────────────────────────────────────────────────────


class _Script:
    def __init__(self, messages, logs=()):
        self.messages, self.logs = messages, logs
        self.on_message = self.log = None

    def set_log_handler(self, handler):
        self.log = handler

    def on(self, _kind, fn):
        self.on_message = fn

    def load(self):
        for line in self.logs:
            self.log("info", line)
        for message in self.messages:
            self.on_message(message, None)

    def unload(self):
        pass

    exports_sync = types.SimpleNamespace(run=lambda source: None)


def _ssl(monkeypatch, script):
    session = types.SimpleNamespace(create_script=lambda src: script, on=lambda *a: None)
    monkeypatch.setitem(sys.modules, "frida", types.ModuleType("frida"))
    monkeypatch.setattr(dynamic, "_get_frida_device", lambda timeout=10: object())
    monkeypatch.setattr(dynamic, "attach_with_pid_fallback", lambda device_, package: session)
    monkeypatch.setattr(network.time, "sleep", lambda s: None)
    return network.NetworkHandler().ssl_kill_switch({"package": "com.example"})


NO_EXPORT = "[SSL-KS] no native SSL_CTX_set_verify export in this process (yet)"
NO_BRIDGE = "[SSL-KS] no Java runtime in this process: only native-layer pinning is bypassed"


def test_ssl_kill_switch_without_any_hook_is_an_error(monkeypatch):
    out = _ssl(monkeypatch, _Script([], logs=[NO_EXPORT, NO_BRIDGE]))
    assert out["status"] == "error" and out["reason"] == "no_hook_installed", out


def test_ssl_kill_switch_reports_a_script_error(monkeypatch):
    error = {"type": "error", "description": "Error: unable to use Java"}
    out = _ssl(monkeypatch, _Script([error], logs=[NO_EXPORT]))
    assert out["status"] == "error" and "unable to use Java" in out["error"], out


def test_memdump_reports_a_script_error(tmp_path):
    script = _Script([{"type": "error", "description": "TypeError: not a function"}])
    handler = dynamic.DynamicHandler()
    handler._frida_session = types.SimpleNamespace(create_script=lambda src: script)
    out = handler.frida_memdump({"output_dir": str(tmp_path / "dumps")})
    assert out["status"] == "error" and "not a function" in out["error"], out


# ── device ───────────────────────────────────────────────────────────────


@pytest.mark.skipif(sys.platform == "win32", reason="shell script fake")
def test_scrcpy_that_exits_at_once_is_an_error(tmp_path, monkeypatch):
    fake = tmp_path / "scrcpy"
    fake.write_text("#!/bin/sh\necho \"scrcpy: unrecognized option '$1'\" >&2\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setattr(device, "find_cli", lambda name: str(fake))
    out = device.DeviceHandler().scrcpy_start({"no_display": True})
    assert out["status"] == "error", out
    assert "unrecognized option" in out["error"], out


def test_hermes_bundle_path_that_does_not_exist_is_named(tmp_path):
    apk = _zip(tmp_path / "a.apk", {"assets/index.android.bundle": "var a = 1;"})
    out = device.DeviceHandler().hermes_decode(
        {"apk_path": str(apk), "bundle_path": str(tmp_path / "typo.hbc")})
    assert out["status"] == "error" and "typo.hbc" in out["error"], out


# ── network ──────────────────────────────────────────────────────────────


@pytest.mark.skipif(importlib.util.find_spec("mitmproxy") is None, reason="mitmproxy not installed")
def test_har_entries_without_a_body_have_no_post_data(tmp_path):
    from mitmproxy import http, io as mio
    from mitmproxy.test.tflow import tflow

    flow = tflow()
    flow.request.content = b""
    flow.response = http.Response.make(200, b"ok")
    capture = tmp_path / "flows.mitm"
    with open(capture, "wb") as fh:
        mio.FlowWriter(fh).add(flow)
    target = tmp_path / "out.har"
    out = network.NetworkHandler().mitm_export_har({"capture_path": str(capture), "output_path": str(target)})
    assert out["status"] == "ok", out
    request = json.loads(target.read_text())["log"]["entries"][0]["request"]
    assert "postData" not in request, request



# ── Java bridge for plain scripts (frida 17 has no `Java` global) ────────


class _Bridge:
    def __init__(self, source, fail=False):
        self.source, self.fail, self.calls = source, fail, []
        self.exports_sync = types.SimpleNamespace(run=self._run)

    def _run(self, source):
        self.calls.append(("run", source))
        if self.fail:
            raise RuntimeError("Error: boom")

    def set_log_handler(self, handler):
        pass

    def on(self, *a):
        pass

    def load(self):
        self.calls.append(("load",))

    def unload(self):
        self.calls.append(("unload",))


def _inject(source, fail=False):
    made = []

    def create_script(src):
        made.append(_Bridge(src, fail))
        return made[-1]

    handler = dynamic.DynamicHandler()
    handler._frida_session = types.SimpleNamespace(create_script=create_script)
    return handler.frida_inject({"script": source}), made


def test_rasp_bypass_scripts_that_use_java_get_the_bridge():
    scripts = [s for family in rasp._BYPASS_SCRIPTS.values() for s in family.values()]
    used = [s for s in scripts if "Java." in s]
    assert used
    for source in used:
        out, made = _inject(source)
        assert out["status"] == "ok", out
        assert "frida-java-bridge" in made[0].source, "the bridge bundle was not loaded"
        assert made[0].calls == [("load",), ("run", source)]


@pytest.mark.parametrize("source", [
    "Interceptor.attach(ptr(0), {});",
    "send('MyJava.thing');",
    "// node_modules/frida-java-bridge/index.js\nJava.perform(f);",
    "\U0001F4E6\n123 /agent.js\nJava.perform(f);",
])
def test_scripts_that_need_no_bridge_load_as_written(source):
    out, made = _inject(source)
    assert out["status"] == "ok", out
    assert made[0].source == source and made[0].calls == [("load",)]


def test_a_script_that_names_the_bridge_in_a_comment_still_gets_it():
    # Seen on f982678d: a hand-written hook whose first-line comment said
    # "converted by frida-java-bridge" loaded bare and failed with
    # "'Java' is not defined".
    source = "// An Object[] argument converted by frida-java-bridge\nJava.perform(f);"
    out, made = _inject(source)
    assert out["status"] == "ok", out
    assert made[0].calls == [("load",), ("run", source)]


def test_a_bridged_script_error_fails_the_call_and_unloads():
    out, made = _inject("Java.perform(f); throw new Error('boom');", fail=True)
    assert out["status"] == "error" and "boom" in out["error"], out
    assert made[0].calls[-1] == ("unload",)


def test_root_bypasses_match_su_as_a_file_name_only():
    from pathlib import Path
    package = Path(rasp.__file__).resolve().parent.parent
    scripts = [s for family in rasp._BYPASS_SCRIPTS.values() for s in family.values()]
    scripts += [(package / p).read_text(encoding="utf-8") for p in (
        "knowledge/bypass-root.md", "frida_scripts/src/root_detection_bypass.js",
        "frida_scripts/root_detection_bypass.js")]
    for source in scripts:
        # "su" anywhere blocks paths like .../super_config.json; indexOf("su") ===
        # length - 2 is also true for every one-character path.
        assert 'indexOf("su")' not in source


# ── fake zip encryption: the pure-Python editors read it as Android does ──


def _fake_encrypted(path, entries):
    """A zip whose headers carry the encryption flag over plain data."""
    _zip(path, entries)
    data = bytearray(path.read_bytes())
    for signature, flags_at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = data.find(signature)
        while at >= 0:
            data[at + flags_at] |= 1
            at = data.find(signature, at + 4)
    path.write_bytes(data)
    return path


def test_zip_update_edits_a_fake_encrypted_apk(tmp_path):
    apk = _fake_encrypted(tmp_path / "a.apk", {"classes.dex": "dex" * 50, "a.txt": "hi"})
    out = apkops.ApkOpsHandler().zip_update({
        "zip_path": str(apk), "output_apk": str(tmp_path / "o.apk"),
        "ops": [{"op": "replace", "entry_path": "a.txt", "content": "yo"}]})
    assert out["status"] == "ok", out
    with zipfile.ZipFile(tmp_path / "o.apk") as z:
        assert z.read("classes.dex") == b"dex" * 50 and z.read("a.txt") == b"yo"


def test_dex_swap_writes_into_a_fake_encrypted_apk(tmp_path):
    apk = _fake_encrypted(tmp_path / "a.apk", {"classes.dex": "old", "a.txt": "hi"})
    new = tmp_path / "classes.dex"
    new.write_bytes(b"dex\n035\x00new dex")
    out = dex.DexHandler().dex_swap(
        {"apk_path": str(apk), "dex_path": str(new), "output_apk": str(tmp_path / "o.apk")})
    assert out["status"] == "ok", out
    with zipfile.ZipFile(tmp_path / "o.apk") as z:
        assert z.read("classes.dex") == b"dex\n035\x00new dex" and z.read("a.txt") == b"hi"
