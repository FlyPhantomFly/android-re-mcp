"""GAP-1: vuln_sweep's code-level checks and the code_checks stage they read.

The fixtures are real builds (tests/fixtures/code_checks/build_code_check_fixtures.sh; provenance in
code_checks/PROVENANCE.md). The checks need a dexfile-cli jar with ``hierarchy`` and ``xrefs --args``,
which no release has yet, so every jar run these tests make was recorded from the dexfile-cli master
build into code_checks/jar_output.json and is replayed by default. With a capable jar at
ANDROID_RE_MCP_TEST_DEXFILE_JAR (or in the tools dir) the runs are real and each must equal its
recording; CODE_CHECKS_RECORD=1 rewrites the recording from that jar. Nothing here skips.
"""
from __future__ import annotations

import json
import os
import shutil
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import codechecks
from android_re_mcp.handlers.dex import DexHandler, jar_capabilities
from android_re_mcp.handlers.static import StaticHandler
from android_re_mcp.handlers.sweep import SweepHandler, _manifest_extras
from android_re_mcp.paths import tools_dir as _tools_dir_fn

FIXTURES = Path(__file__).parent / "fixtures" / "code_checks"
_REAL_JAR = Path(os.environ.get("ANDROID_RE_MCP_TEST_DEXFILE_JAR") or _tools_dir_fn() / "dexfile-cli.jar")
CAPABLE = {"hierarchy", "args"} <= jar_capabilities(_REAL_JAR) and shutil.which("java") is not None
RECORDING = FIXTURES / "jar_output.json"
RECORD = os.environ.get("CODE_CHECKS_RECORD") == "1"


def _key(cli: list[str]) -> str:
    """A jar run's argv with the input reduced to its file name."""
    return json.dumps([Path(a).name if i == 1 else a for i, a in enumerate(cli)])


def _portable(result: dict) -> dict:
    """The result without this machine's fixture directory in it."""
    return json.loads(json.dumps(result).replace(str(FIXTURES) + os.sep, ""))


@pytest.fixture
def capable_jar(tmp_path, monkeypatch):
    """dexfile-cli runs: replayed from the recording, or real and compared with it (or recorded)."""
    recorded = json.loads(RECORDING.read_text(encoding="utf-8")) if RECORDING.is_file() else {"runs": {}}
    if CAPABLE:
        tools = tmp_path / "tools"
        tools.mkdir()
        shutil.copy(_REAL_JAR, tools / "dexfile-cli.jar")
        monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tools))
        real_run = DexHandler._run

        def live(self, tool, cli):
            result = _portable(real_run(self, tool, cli))
            if RECORD:
                recorded["runs"][_key(cli)] = json.loads(json.dumps(result))  # handlers edit results in place
                RECORDING.write_text(json.dumps(recorded, indent=1, sort_keys=True) + "\n", encoding="utf-8")
            else:
                assert result == recorded["runs"].get(_key(cli)), f"the jar's answer to {_key(cli)} left the recording"
            return result
        monkeypatch.setattr(DexHandler, "_run", live)
        return "live"
    from android_re_mcp.handlers import dex as dex_mod

    def replay(self, tool, cli):
        key = _key(cli)
        assert key in recorded["runs"], f"no recorded run for {key}: re-record with CODE_CHECKS_RECORD=1"
        return json.loads(json.dumps(recorded["runs"][key]))  # handlers edit results in place
    monkeypatch.setattr(DexHandler, "_run", replay)
    monkeypatch.setattr(DexHandler, "_require", lambda self, tool: ("dexfile-cli.jar", "java"))
    monkeypatch.setattr(DexHandler, "_require_whole_apk", lambda self, *args, **kwargs: None)
    monkeypatch.setattr(dex_mod, "jar_capabilities", lambda jar=None: {"hierarchy", "args"})
    monkeypatch.setattr(codechecks, "jar_capabilities", lambda jar=None: {"hierarchy", "args"})
    return "replay"


def _fake_jar(path: Path, classes: list[str]) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("io/github/flyphantomfly/dexfilecli/build.properties", "version=0.10.1\n")
        for name in classes:
            z.writestr(name, b"")
    return path


# ── infrastructure ─────────────────────────────────────────────────────────

def test_jar_capabilities_come_from_the_jar_class_list(tmp_path):
    base = "io/github/flyphantomfly/dexfilecli/"
    assert jar_capabilities(_fake_jar(tmp_path / "old.jar", [base + "Main.class"])) == set()
    assert jar_capabilities(_fake_jar(tmp_path / "new.jar", [base + "HierarchyCommand.class",
                                                              base + "ArgsScan.class"])) == {"hierarchy", "args"}
    assert jar_capabilities(tmp_path / "absent.jar") == set()


def test_dex_xrefs_args_needs_class_and_method_and_refuses_field_or_string():
    dex = DexHandler()
    apk = str(FIXTURES / "infra.apk")
    assert "class_name and method" in dex.dex_xrefs({"apk_path": apk, "args": True, "class_name": "a.B"})["error"]
    assert "field or string" in dex.dex_xrefs({"apk_path": apk, "args": True, "class_name": "a.B", "method": "m",
                                               "field": "f"})["error"]


def test_dex_xrefs_args_on_a_jar_without_it_is_missing_tool(tmp_path, monkeypatch):
    if shutil.which("java") is None:
        pytest.skip("needs java on PATH")
    tools = tmp_path / "tools"
    tools.mkdir()
    _fake_jar(tools / "dexfile-cli.jar", ["io/github/flyphantomfly/dexfilecli/Main.class"])
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tools))
    result = DexHandler().dex_xrefs({"apk_path": str(FIXTURES / "infra.apk"), "args": True,
                                     "class_name": "android.webkit.WebSettings", "method": "setJavaScriptEnabled"})
    assert result["status"] == "missing_tool"
    assert "xrefs --args" in result["error"]


def test_dex_xrefs_args_reports_the_constant_and_the_parameter(capable_jar):
    result = DexHandler().dex_xrefs({"apk_path": str(FIXTURES / "infra.apk"), "args": True,
                                     "class_name": "android.webkit.WebSettings", "method": "setJavaScriptEnabled"})
    assert result["status"] == "ok", result
    calls = {c["class"]: c for c in result["result"]["calls"]}
    assert calls["t.infra.Web"]["args"][1]["values"] == [{"kind": "int", "value": 1, "hex": "0x1"}]
    assert calls["t.infra.Other"]["args"][1]["values"] == [{"kind": "unresolved", "reason": "parameter"}]


def test_collect_runs_xrefs_once_and_args_only_for_methods_it_found(capable_jar, monkeypatch):
    monkeypatch.setattr(codechecks, "NEEDS", {})
    codechecks.need("probe", classes=("android.webkit.WebSettings",),
                    args=(("android.webkit.WebSettings", "setJavaScriptEnabled"),
                          ("android.webkit.WebSettings", "setAllowFileAccess")))
    result = codechecks.collect(str(FIXTURES / "infra.apk"))
    assert result["status"] == "ok", result
    out = result["output"]
    assert [r["run"] for r in out["runs"]] == ["xrefs classes", "args android.webkit.WebSettings.setJavaScriptEnabled"]
    assert {s["class"] for s in codechecks.sites(out, "android.webkit.WebSettings", "setJavaScriptEnabled")} == \
        {"t.infra.Web", "t.infra.Other"}
    assert len(out["args"]["android.webkit.WebSettings.setJavaScriptEnabled"]) == 2
    assert out["capabilities"] == {"hierarchy": True, "args": True}


def _ctx(tier: str, stage: dict | None, output: dict | None) -> dict:
    return {"tier": tier, "stages": {"code_checks": stage} if stage else {},
            "outputs": {"code_checks": output} if output is not None else {}}


def test_a_deep_check_without_the_stage_or_the_capability_is_not_assessed():
    sweep = SweepHandler(static=object(), apkops=object(), rasp=object(), googleservices=object())
    _, fast = sweep._code_output(_ctx("fast", None, None))
    assert fast["state"] == "not_assessed" and "tier=fast" in fast["reason"]
    _, missing = sweep._code_output(_ctx("deep", {"status": "missing_tool", "error": "no jar"}, None))
    assert missing["state"] == "not_assessed" and "code_checks=missing_tool" in missing["reason"]
    old = {"capabilities": {"hierarchy": False, "args": False}}
    _, no_args = sweep._code_output(_ctx("deep", {"status": "ok"}, old), needs=("args",))
    assert no_args["state"] == "not_assessed" and "xrefs --args" in no_args["reason"]
    new = {"capabilities": {"hierarchy": True, "args": True}}
    output, none = sweep._code_output(_ctx("deep", {"status": "ok"}, new), needs=("args", "hierarchy"))
    assert output is new and none is None


# ── the checks, each on its own fixture ───────────────────────────────────

def _sweep() -> SweepHandler:
    return SweepHandler(static=object(), apkops=object(), rasp=object(), googleservices=object())


def _check(check: str, apk: str, **ctx_extra) -> dict:
    """One check on one fixture, through the real stage and the sweep's evaluator."""
    path = str(FIXTURES / apk)
    stage = codechecks.collect(path)
    assert stage["status"] == "ok", stage
    manifest = StaticHandler().manifest_parse({"apk_path": path, "include_surface": True})
    assert manifest["status"] == "ok", manifest
    extras = _manifest_extras(path)
    assert extras["status"] == "ok", extras
    ctx = {"tier": "deep",
           "stages": {"code_checks": {"status": "ok"}, "manifest": {"status": "ok"}, "manifest_extras": {"status": "ok"}},
           "outputs": {"code_checks": stage["output"], "manifest": manifest["output"], "manifest_extras": extras["output"]},
           "package": "t.fixture", "apk_path": path, "sha256": "0" * 64, **ctx_extra}
    result = getattr(_sweep(), "_eval_" + check)(ctx)
    assert result["state"] == "checked", result
    return result


def _titles(result: dict) -> list[str]:
    return sorted(f["title"] for f in result["findings"])


def _locations(result: dict, fragment: str) -> list[str]:
    finding = next(f for f in result["findings"] if fragment in f["title"])
    return sorted(e["location"] for e in finding["evidence"])


def test_webview_config_flags_constant_true_settings_only(capable_jar):
    result = _check("webview_config", "webview_config.apk")
    titles = _titles(result)
    for method in ("setJavaScriptEnabled", "setAllowFileAccess", "setAllowUniversalAccessFromFileURLs",
                   "setWebContentsDebuggingEnabled"):
        assert any(f"({method}(true))" in t for t in titles), (method, titles)
    assert not any("setAllowFileAccessFromFileURLs" in t for t in titles), "false is not a finding"
    assert _locations(result, "setJavaScriptEnabled") == ["t.web.Setup->open(Landroid/webkit/WebView;Ljava/lang/Object;)V (classes.dex)"]


def test_webview_config_reports_a_non_constant_value_as_not_constant(capable_jar):
    result = _check("webview_config", "webview_config.apk")
    assert {"api": "android.webkit.WebSettings.setJavaScriptEnabled",
            "at": "t.web.Passed->apply(Landroid/webkit/WebSettings;Z)V (classes.dex)",
            "note": "value not constant"} in result["details"]["not_constant"]


def test_webview_config_flags_the_javascript_bridge(capable_jar):
    result = _check("webview_config", "webview_config.apk")
    assert _locations(result, "addJavascriptInterface") == [
        "t.web.Setup->open(Landroid/webkit/WebView;Ljava/lang/Object;)V (classes.dex)"]


def test_webview_config_flags_only_the_ssl_override_that_proceeds(capable_jar):
    result = _check("webview_config", "webview_config.apk")
    assert _locations(result, "onReceivedSslError calls proceed") == [
        "t.web.TrustingClient->onReceivedSslError(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;"
        "Landroid/net/http/SslError;)V"]
    assert result["details"]["ssl_error_overrides"] == 2


def test_trust_all_tls_flags_empty_trust_managers_including_extended_ones(capable_jar):
    result = _check("trust_all_tls", "trust_all_tls.apk")
    assert _locations(result, "Trust manager accepts") == [
        "t.tls.ExtTrust->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/net/Socket;)V",
        "t.tls.TrustAll->checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V"]
    assert result["details"]["trust_manager_overrides"] == 4, "TrustAll, RejectAll, Pinned and ExtTrust"


def test_trust_all_tls_flags_a_verifier_that_returns_true_only(capable_jar):
    result = _check("trust_all_tls", "trust_all_tls.apk")
    assert _locations(result, "Hostname verifier accepts") == [
        "t.tls.AnyHost->verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z"]


def test_trust_all_tls_flags_the_apache_accept_all_verifiers(capable_jar):
    result = _check("trust_all_tls", "trust_all_tls.apk")
    assert _locations(result, "Apache HTTP accept-all") == [
        "t.tls.Legacy->allowAll()Ljava/lang/Object; (classes.dex)",
        "t.tls.Legacy->noop()Ljava/lang/Object; (classes.dex)",
        "t.tls.Legacy->noop()Ljava/lang/Object; (classes.dex)"]


def _evidence(result: dict, fragment: str) -> list[tuple[str, str]]:
    finding = next(f for f in result["findings"] if fragment in f["title"])
    return sorted((e["location"].split("->")[0], e["snippet"]) for e in finding["evidence"])


def test_cipher_problem_reads_the_transformation():
    assert codechecks.cipher_problem("AES/ECB/PKCS5Padding")[0] == "ecb"
    assert codechecks.cipher_problem("AES")[0] == "ecb", "no mode means the provider default, ECB"
    assert codechecks.cipher_problem("DESede/CBC/PKCS5Padding")[0] == "weak"
    assert codechecks.cipher_problem("RC4")[0] == "weak"
    assert codechecks.cipher_problem("AES/GCM/NoPadding") is None
    assert codechecks.cipher_problem("RSA/ECB/OAEPWithSHA-256AndMGF1Padding") is None, "ECB is a no-op name for RSA"


def test_crypto_misuse_flags_ecb_and_legacy_ciphers_only(capable_jar):
    result = _check("crypto_misuse", "crypto_misuse.apk")
    ecb = _evidence(result, "ECB mode")
    assert [why.split('"')[1] for _, why in ecb] == ["AES", "AES/ECB/PKCS5Padding"]
    assert [why for _, why in _evidence(result, "legacy cipher")] == [
        "DES is a broken or legacy cipher", "RC4 is a broken or legacy cipher"]
    assert result["details"]["not_constant"] == [
        {"api": "javax.crypto.Cipher.getInstance", "at": "t.cry.Modes->all(Ljava/lang/String;)V (classes.dex)",
         "note": "value not constant"}]


def test_crypto_misuse_flags_the_constant_key_and_iv_not_the_random_one(capable_jar):
    result = _check("crypto_misuse", "crypto_misuse.apk")
    assert _evidence(result, "Hardcoded encryption key") == [("t.cry.Keys", "7365637265746b657931323334353637")]
    assert _evidence(result, "Static IV") == [("t.cry.Keys", "000102030405060708090a0b0c0d0e0f")]


def test_crypto_misuse_flags_md5_not_sha256(capable_jar):
    result = _check("crypto_misuse", "crypto_misuse.apk")
    assert _evidence(result, "Weak hash") == [("t.cry.Hashes", "MD5")]


def test_crypto_misuse_flags_random_only_next_to_crypto(capable_jar):
    result = _check("crypto_misuse", "crypto_misuse.apk")
    assert _evidence(result, "java.util.Random") == [("t.cry.WeakRandom", "new java.util.Random()")]


def test_pending_intent_flags_mutable_implicit_intents_only(capable_jar):
    result = _check("pending_intent", "pending_intent.apk")
    assert _evidence(result, "Mutable PendingIntent") == [
        ("t.pi.Pi", "getActivity flags 0x0: no FLAG_IMMUTABLE (mutable by default, targetSdk 30), implicit intent"),
        ("t.pi.Pi", "getBroadcast flags 0xa000000: FLAG_MUTABLE, implicit intent")]
    details = result["details"]
    assert (details["immutable"], details["mutable_explicit"], details["not_constant_total"], details["target_sdk"]) == \
        (1, 2, 1, 30), "getService immutable; explicit class and setPackage; passedIn's flags are a parameter"


def test_pending_intent_without_a_flag_on_target_31_is_a_crash_not_a_finding():
    output = {"args": {"android.app.PendingIntent.getActivity": [
        {"class": "a.B", "method": "m()V", "args": [{}, {}, {}, {"values": [{"kind": "int", "value": 0, "hex": "0x0"}]}]}]},
        "by_method": {"a.B->m()V": ["Landroid/content/Intent;-><init>()V"]}, "scope": codechecks.SCOPE}
    ctx = {"outputs": {"manifest": {"target_sdk": 31}}, "package": "t", "apk_path": "x", "sha256": "0" * 64}
    result = codechecks.eval_pending_intent(_sweep(), ctx, output)
    assert result["findings"] == [] and result["details"]["no_flag_throws"] == 1
    ctx["outputs"]["manifest"]["target_sdk"] = 30
    assert len(codechecks.eval_pending_intent(_sweep(), ctx, output)["findings"]) == 1


def test_intent_redirection_flags_exported_unprotected_launchers_only(capable_jar):
    result = _check("intent_redirection", "intent_redirection.apk")
    assert _evidence(result, "intent redirection") == [
        ("t.ir.Forward", "t.ir.Forward: getParcelableExtra + sendBroadcast"),
        ("t.ir.Redirect", "t.ir.Redirect: getParcelableExtra + startActivity")]
    details = result["details"]
    assert (details["exported_components"], details["candidate_methods"], details["bodies_read"]) == (3, 3, 3), \
        "Redirect, Safe and Forward; Internal is not exported and Guarded needs a signature permission"


def test_launches_are_read_from_invoke_lines_only():
    smali = ('    const-string v0, "startActivity"\n'
             '    invoke-virtual {p0, v0}, Lt/A;->startActivity(Landroid/content/Intent;)V\n'
             '    invoke-virtual {p0}, Lt/A;->setResultCode()V\n')
    assert codechecks._launches_in(smali) == ["startActivity"]


def _fast_check(check: str, apk: str, tier: str = "fast") -> dict:
    """A manifest-level check: real manifest_parse and manifest stage output, no jar."""
    path = str(FIXTURES / apk)
    manifest = StaticHandler().manifest_parse({"apk_path": path, "include_surface": True})
    extras = _manifest_extras(path)
    assert manifest["status"] == "ok" and extras["status"] == "ok", (manifest, extras)
    ctx = {"tier": tier, "stages": {"manifest": {"status": "ok"}, "manifest_extras": {"status": "ok"}},
           "outputs": {"manifest": manifest["output"], "manifest_extras": extras["output"]},
           "package": "t.fixture", "apk_path": path, "sha256": "0" * 64}
    result = getattr(_sweep(), "_eval_" + check)(ctx)
    assert result["state"] == "checked", result
    return result


def test_file_provider_paths_flags_root_path_and_dot_not_narrow_paths():
    result = _fast_check("file_provider_paths", "file_provider_paths.apk")
    finding = next(f for f in result["findings"] if "FileProvider shares" in f["title"])
    assert finding["severity"] == "high"
    assert sorted(e["snippet"] for e in finding["evidence"]) == [
        "<files-path name='all_files' path='.'>: files-path with path '.' shares all of it",
        "<root-path name='root' path=''>: root-path shares the whole file system the app can read"]
    assert {e["location"] for e in finding["evidence"]} == {"androidx.core.content.FileProvider (res/xml/wide.xml)"}
    assert result["details"] == {"file_providers": 2, "notes": []}


def test_dynamic_code_loading_separates_external_storage_from_other_loads(capable_jar):
    result = _check("dynamic_code_loading", "dynamic_code_loading.apk")
    assert _evidence(result, "external storage") == [
        ("t.dcl.Loader", "Ldalvik/system/DexClassLoader;-><init>: /sdcard/plugin.dex"),
        ("t.dcl.Loader", "Ldalvik/system/PathClassLoader;-><init>: path not constant (parameter)")]
    assert _evidence(result, "Dynamic code loading") == [
        ("t.dcl.Loader", "InMemoryDexClassLoader: dex from a buffer"),
        ("t.dcl.Loader", "Ldalvik/system/PathClassLoader;-><init>: path not constant (parameter)"),
        ("t.dcl.Loader", "Ljava/lang/System;->load: /data/data/t.dcl/files/libx.so")]
    external = next(f for f in result["findings"] if "external storage" in f["title"])
    assert {e["location"].split("->")[1].split("(")[0] for e in external["evidence"]} == {"fromSdcard", "fromExternalDir"}


def test_storage_modes_finds_world_modes_through_app_subclasses(capable_jar):
    result = _check("storage_modes", "storage_modes.apk")
    assert _evidence(result, "world-readable") == [
        ("t.sm.App", "getSharedPreferences(..., MODE_WORLD_WRITEABLE)"),
        ("t.sm.Db", "openOrCreateDatabase(..., MODE_WORLD_READABLE)"),
        ("t.sm.Main", "openFileOutput(..., MODE_WORLD_READABLE)"),
        ("t.sm.Sub", "openFileOutput(..., MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE)")]
    assert result["details"]["target_sdk"] == 23


def test_storage_modes_at_target_24_are_refused_by_the_platform():
    call = {"class": "a.B", "method": "m()V", "args": [{}, {}, {"values": [{"kind": "int", "value": 1, "hex": "0x1"}]}]}
    output = {"subclass_args": {"openFileOutput": [call]}, "scope": codechecks.SCOPE}
    ctx = {"outputs": {"manifest": {"target_sdk": 24}}, "package": "t", "apk_path": "x", "sha256": "0" * 64}
    result = codechecks.eval_storage_modes(_sweep(), ctx, output)
    assert result["findings"] == [] and result["details"]["refused_by_platform"] == 1
    ctx["outputs"]["manifest"]["target_sdk"] = 23
    assert len(codechecks.eval_storage_modes(_sweep(), ctx, output)["findings"]) == 1


def test_sql_injection_flags_built_sql_not_constants_or_parameters(capable_jar):
    result = _check("sql_injection", "sql_injection.apk")
    assert _evidence(result, "SQL built") == [
        ("t.sql.Repo", "execSQL(<java.lang.String.concat()>)"),
        ("t.sql.Repo", "execSQL(<java.lang.String.format()>)"),
        ("t.sql.Repo", "rawQuery(<java.lang.StringBuilder.toString()>)")]
    assert result["details"]["not_constant"] == [
        {"api": "android.database.sqlite.SQLiteDatabase.execSQL",
         "at": "t.sql.Repo->passed(Landroid/database/sqlite/SQLiteDatabase;Ljava/lang/String;)V (classes.dex)",
         "note": "SQL not constant (parameter)"}]


def test_zip_traversal_flags_the_unchecked_extraction_only(capable_jar):
    result = _check("zip_traversal", "zip_traversal.apk")
    assert _locations(result, "Zip entry names") == [
        "t.zip.Unzip->unsafe(Ljava/io/File;Ljava/util/zip/ZipEntry;)Ljava/io/FileOutputStream;"]
    assert result["details"]["guarded_methods"] == 1


def test_task_hijacking_flags_reparenting_and_foreign_affinity_below_min_sdk_30():
    result = _fast_check("task_hijacking", "manifest_checks.apk")
    assert _evidence(result, "task hijacking") == [
        ("t.mc.Foreign", "taskAffinity='com.other.app'"), ("t.mc.Reparent", "allowTaskReparenting=true")]
    assert result["details"]["min_sdk"] == 24


def test_task_hijacking_is_clean_from_min_sdk_30():
    ctx = {"stages": {"manifest": {"status": "ok"}}, "package": "t", "apk_path": "x", "sha256": "0" * 64,
           "outputs": {"manifest": {"min_sdk": 30, "package_name": "t", "surface": {"components": [
               {"name": "t.A", "type": "activity", "allow_task_reparenting": True}]}}}}
    result = _sweep()._eval_task_hijacking(ctx)
    assert result["state"] == "checked" and result["findings"] == []


def test_deep_link_verification_flags_unverified_web_links_only():
    result = _fast_check("deep_link_verification", "manifest_checks.apk")
    assert _evidence(result, "autoVerify") == [("t.mc.WebLink", "schemes ['https'] hosts ['shop.example.com']")]
    assert result["details"] == {"deep_links": 3, "unverified_web_links": 1}


def test_test_only_is_reported():
    result = _fast_check("test_only", "manifest_checks.apk")
    assert [f["title"] for f in result["findings"]] == ['APK is built with android:testOnly="true"']
    assert _fast_check("test_only", "pending_intent.apk")["findings"] == []


def test_manifest_surface_reports_task_reparenting():
    manifest = StaticHandler().manifest_parse({"apk_path": str(FIXTURES / "manifest_checks.apk"), "include_surface": True})
    rows = {c["name"]: c for c in manifest["output"]["surface"]["components"]}
    assert rows["t.mc.Reparent"]["allow_task_reparenting"] is True
    assert "allow_task_reparenting" not in rows["t.mc.Foreign"]
    assert rows["t.mc.Empty"]["task_affinity"] == ""


def test_test_only_false_is_not_reported():
    ctx = {"stages": {"manifest": {"status": "ok"}}, "package": "t", "apk_path": "x", "sha256": "0" * 64,
           "outputs": {"manifest": {"surface": {"test_only": False}}}}
    assert _sweep()._eval_test_only(ctx)["findings"] == []
