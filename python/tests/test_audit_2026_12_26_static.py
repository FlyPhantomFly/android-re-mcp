"""Regression tests for 2026-12-26 static/sweep/findings/mapping/misc findings (part 4)."""

from __future__ import annotations

import json
import os
import signal
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from types import SimpleNamespace


from android_re_mcp.handlers import (
    apiextractor,
    apkdiff,
    flutter,
    googleservices as gs_mod,
    jni,
    mapping as mapping_mod,
    static as static_mod,
    supplychain as supply_mod,
    sweep as sweep_mod,
)
from android_re_mcp.handlers import apkdiff as apkdiff_mod
from android_re_mcp.handlers.apkdiff import _secret_delta

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


# ── S1: jni_bindings only counts ART runtime root dex files ───────────────────

def test_jni_declarations_ignore_non_runtime_dex_names(tmp_path):
    fixtures = Path(__file__).parent / "fixtures"
    jni_dex = (fixtures / "jni_fixture.dex").read_bytes()
    with zipfile.ZipFile(fixtures / "notesdemo.apk") as zf:
        plain_dex = zf.read("classes.dex")

    apk = tmp_path / "with-old.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", plain_dex)
        zf.writestr("classes2.dex", jni_dex)
        zf.writestr("classes-old.dex", jni_dex)
        zf.writestr("classes0.dex", jni_dex)

    res = jni.collect_declarations(str(apk))
    assert res["coverage"]["dex_entries"] == 2, res["coverage"]
    assert all(d["dex_entry"] in ("classes.dex", "classes2.dex") for d in res["methods"]), (
        set(d["dex_entry"] for d in res["methods"]))
    assert len(res["methods"]) > 0, "expected the real native declarations from classes2.dex"

    scan = {
        "methods": [{"class": "Lcom/x/A;", "method": "n", "descriptor": "()V",
                     "dex": "classes2.dex", "class_index": 0, "method_index": 0}],
        "classes_scanned": 1, "methods_scanned": 1,
    }
    res2 = jni._declarations_from_scan(str(apk), scan)
    assert res2["coverage"]["dex_entries"] == 2, res2["coverage"]


# ── S2/S3: readPermission/writePermission only protect providers; provider export default uses targetSdk ─

class _FakeManifestAPK:
    def __init__(self, xml: str, min_sdk="14", target_sdk="34", package="com.test.app"):
        self._root = ET.fromstring(xml)
        self._pkg = package
        self._min = min_sdk
        self._target = target_sdk

    def get_android_manifest_xml(self):
        return self._root

    def get_package(self):
        return self._pkg

    def get_min_sdk_version(self):
        return self._min

    def get_target_sdk_version(self):
        return self._target

    def get_androidversion_name(self):
        return "1"

    def get_androidversion_code(self):
        return "1"

    def get_permissions(self):
        return []

    def get_attribute_value(self, tag, name):
        return None

    def __getattr__(self, name):
        return lambda *a, **k: None


_MANIFEST_XML = (
    '<manifest package="com.test.app" xmlns:android="http://schemas.android.com/apk/res/android">'
    '<application>'
    '<service android:name=".ExportSvc" android:exported="true" android:readPermission="com.test.SECRET"/>'
    '<activity android:name=".ExportAct" android:exported="true" android:writePermission="com.test.SECRET"/>'
    '<service android:name=".AppPermSvc" android:exported="true" android:permission="com.test.NORMAL"/>'
    '<provider android:name=".DefaultProv" android:authorities="com.test.p2"/>'
    '<provider android:name=".ReadOnlyGuard" android:authorities="com.test.p3" '
    'android:exported="true" android:readPermission="com.test.R"/>'
    '</application></manifest>'
)


def test_sweep_nonprovider_read_write_permission_not_protection(monkeypatch):
    fake = _FakeManifestAPK(_MANIFEST_XML, min_sdk="14", target_sdk="34")
    monkeypatch.setattr(static_mod, "_load_androguard", lambda: (lambda _p: fake, None))
    out = sweep_mod._manifest_extras("/fake/app.apk")
    assert out["status"] == "ok", out
    comps = {c["name"]: c for c in out["output"]["components"]}
    assert comps["com.test.app.ExportSvc"]["protected"] is False, comps["com.test.app.ExportSvc"]
    assert comps["com.test.app.ExportAct"]["protected"] is False
    assert comps["com.test.app.AppPermSvc"]["protected"] is True
    # Provider readPermission alone still leaves write direction open (1.20.1 behavior preserved).
    rog = comps["com.test.app.ReadOnlyGuard"]
    assert rog["protected"] is False and rog["open_directions"] == ["write"]


def test_provider_default_export_uses_target_sdk_only(monkeypatch):
    # minSdk 14, targetSdk 34 -> provider NOT auto-exported
    fake = _FakeManifestAPK(_MANIFEST_XML, min_sdk="14", target_sdk="34")
    entries = static_mod._component_entries(fake)
    prov = next(e for e in entries if e["name"].endswith("DefaultProv"))
    assert prov["exported"] is False, prov
    monkeypatch.setattr(static_mod, "_load_androguard", lambda: (lambda _p: fake, None))
    monkeypatch.setattr(apkdiff_mod, "_load_androguard", lambda: (lambda _p: fake, None))
    extras = sweep_mod._manifest_extras("/fake/app.apk")
    assert extras["status"] == "ok", extras
    assert next(c for c in extras["output"]["components"] if c["name"].endswith("DefaultProv"))["exported"] is False
    diff_facts = apkdiff._manifest_facts("/fake/app.apk")
    assert not any("DefaultProv" in e for e in diff_facts["exported_components"]), diff_facts

    # minSdk 14, targetSdk 16 -> provider exported (targetSdk < 17)
    old_fake = _FakeManifestAPK(_MANIFEST_XML, min_sdk="14", target_sdk="16")
    old_entries = static_mod._component_entries(old_fake)
    old_prov = next(e for e in old_entries if e["name"].endswith("DefaultProv"))
    assert old_prov["exported"] is True and old_prov["exported_mode"] == "auto-pre-17"

    # minSdk 14, targetSdk absent -> targetSdk defaults to minSdk (14 < 17) -> exported
    unset_fake = _FakeManifestAPK(_MANIFEST_XML, min_sdk="14", target_sdk=None)
    unset_prov = next(e for e in static_mod._component_entries(unset_fake) if e["name"].endswith("DefaultProv"))
    assert unset_prov["exported"] is True


# ── S4/S5: native_hardening partial on unchecked ABIs and per-lib failures keep findings ─

def _fake_elf_exec_bytes() -> bytes:
    p = Path(__file__).parent / "fixtures" / "libjni_fixture.so"
    return p.read_bytes()


def test_native_hardening_other_abis_make_partial(tmp_path):
    from android_re_mcp.handlers.sweep import SweepHandler

    apk = tmp_path / "multiabi.apk"
    so = _fake_elf_exec_bytes()
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/liba.so", so)
        zf.writestr("lib/x86_64/libb.so", so)
        zf.writestr("lib/armeabi-v7a/libc.so", so)

    handler = SweepHandler.__new__(SweepHandler)
    res = handler._eval_native_hardening({"apk_path": str(apk), "sha256": "0" * 64, "package": "com.x"})
    assert res["state"] == "partial", res
    assert "x86_64" in (res.get("reason") or ""), res


def test_native_hardening_one_bad_lib_keeps_other_findings(tmp_path, monkeypatch):
    from android_re_mcp.handlers.sweep import SweepHandler

    apk = tmp_path / "onebad.apk"
    so = _fake_elf_exec_bytes()
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libbad.so", so)
        zf.writestr("lib/arm64-v8a/libgood.so", so)


    def flaky_checksec(name, data):
        if name == "libbad.so":
            raise RuntimeError("corrupt program header table")
        return {"hardened": "1/5", "features": {"pie": {"value": False}, "canary": {"value": False}}}

    monkeypatch.setattr(sweep_mod, "checksec_data", flaky_checksec)
    handler = SweepHandler()
    ctx = {"apk_path": str(apk), "package": "com.x", "sha256": "0" * 64}
    res = handler._eval_native_hardening(ctx)
    assert res["state"] == "partial", res
    assert res["details"]["libraries_assessed"] == 1, res["details"]
    assert len(res["findings"]) >= 1, "findings from the readable library were lost"


# ── S6/S7: analyze_code and find_crypto_usage androguard fallback honesty ─────

class _FakeMethod:
    def __init__(self, name, xref_from=(), xref_to=()):
        self.name = name
        self._from = list(xref_from)
        self._to = list(xref_to)

    def get_xref_from(self):
        return self._from

    def get_xref_to(self):
        return self._to


class _FakeClass:
    def __init__(self, name, methods):
        self.name = name
        self._methods = methods

    def get_methods(self):
        return self._methods


class _FakeDx:
    def __init__(self, classes):
        self._classes = classes

    def get_classes(self):
        return self._classes


def test_analyze_code_fallback_reports_true_total_and_truncation(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"pk")
    methods = [_FakeMethod(f"m{i}") for i in range(5)]
    dx = _FakeDx([_FakeClass("Lcom/x/A;", methods)])
    from android_re_mcp.handlers.dex import DexHandler

    monkeypatch.setattr(DexHandler, "methods_with_calls", lambda self, *a, **k: None)
    monkeypatch.setattr(static_mod, "_load_androguard", lambda: ("ok",))
    monkeypatch.setattr(static_mod, "_analyze_apk", lambda p: (None, None, dx))

    out = static_mod.StaticHandler().analyze_code({"apk_path": str(apk), "max_results": 2})
    assert out["status"] == "ok"
    body = out["output"]
    assert len(body["methods"]) == 2
    assert body["total"] == 5 and body["truncated"] is True, body


def test_find_crypto_usage_fallback_skips_bad_dex_like_analyze_code(tmp_path, monkeypatch):
    from android_re_mcp.handlers.dex import DexHandler

    apk = tmp_path / "damaged.apk"
    apk.write_bytes(b"pk")
    caller_cls = _FakeClass("Lcom/x/Caller;", [_FakeMethod("encrypt", xref_to=(
        (SimpleNamespace(name="Ljavax/crypto/Cipher;"), SimpleNamespace(name="doFinal"), 0),))])
    dx = _FakeDx([caller_cls])

    monkeypatch.setattr(DexHandler, "class_references", lambda self, *a, **k: None)
    monkeypatch.setattr(static_mod, "_load_androguard", lambda: ("ok",))
    monkeypatch.setattr(static_mod, "_analyze_apk", lambda p: (_ for _ in ()).throw(ValueError("Bad checksum")))
    monkeypatch.setattr(static_mod, "_analyze_apk_per_dex",
                        lambda p: (dx, [{"name": "classes2.dex", "error": "Bad checksum"}]))

    out = static_mod.StaticHandler().find_crypto_usage({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    assert out["output"]["total_usages"] == 1, out["output"]
    skipped = out["output"].get("skipped") or []
    assert any(s.get("name") == "classes2.dex" for s in skipped), out["output"]


# ── S8: apk_decompile_java moves old out_dir aside and only counts fresh writes ─

def test_apk_decompile_java_moves_old_dir_and_ignores_stale_files(tmp_path, monkeypatch):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"not-a-real-apk")
    out_dir = tmp_path / "app_jadx"
    stale = out_dir / "sources" / "Old.java"
    stale.parent.mkdir(parents=True)
    stale.write_text("class Old { String s = \"STALE\"; }")
    # Fresh mtime: the old `st_mtime >= started - 2` check mistook this for this run's output!
    now = time.time()
    os.utime(stale, (now, now))

    monkeypatch.setattr(static_mod, "_check_tool", lambda name: name == "jadx")
    monkeypatch.setattr(static_mod, "_find_cli", lambda name: "/fake/jadx" if name == "jadx" else None)
    monkeypatch.setattr(static_mod.subprocess, "run",
                        lambda cmd, **k: SimpleNamespace(returncode=0, stdout="", stderr="ERROR - cannot read apk"))

    out = static_mod.StaticHandler().apk_decompile_java({"apk_path": str(apk)})
    assert out["status"] == "error", out

    # Now a successful run into an existing folder must not leave stale classes behind.
    def good_jadx(cmd, **k):
        d = Path(cmd[2]) / "sources"
        d.mkdir(parents=True, exist_ok=True)
        (d / "New.java").write_text("class New {}")
        return SimpleNamespace(returncode=0, stdout="INFO - done", stderr="")

    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("class Old {}")
    monkeypatch.setattr(static_mod.subprocess, "run", good_jadx)
    out2 = static_mod.StaticHandler().apk_decompile_java({"apk_path": str(apk)})
    assert out2["status"] == "ok", out2
    new_out = Path(out2["output"]["out_dir"])
    assert (new_out / "sources" / "New.java").is_file()
    assert not (new_out / "sources" / "Old.java").exists(), "stale class survived in new output dir"
    prev = out2["output"].get("previous_out_dir")
    assert prev and Path(prev).exists(), out2["output"]


# ── S9/S10/S14/S11: SBOM severity/analysis state/title identity, quark total, record unknown pkg ─

def test_normalize_sbom_severity_none_is_info():
    assert sweep_mod._normalize_sbom_severity("none") == "info"
    assert sweep_mod._normalize_sbom_severity("high") == "high"


def test_eval_dependency_sbom_respects_analysis_state_and_component_identity(tmp_path, monkeypatch):
    from android_re_mcp.handlers.sweep import SweepHandler

    handler = SweepHandler()
    ctx = {
        "apk_path": "/tmp/x.apk", "sha256": "0" * 64, "package": "com.example.app",
        "sbom_path": "/tmp/sbom.json",
        "outputs": {
            "supply_chain_audit": {
                "sbom": {
                    "vulnerabilities": [
                        {"id": "CVE-2026-1", "severity": "high", "affects": ["pkg:maven/a/a@1"],
                         "analysis_state": "exploitable"},
                        {"id": "CVE-2026-1", "severity": "high", "affects": ["pkg:maven/b/b@2"],
                         "analysis_state": "in_triage"},
                        {"id": "CVE-2026-2", "severity": "critical", "affects": ["pkg:maven/c/c@3"],
                         "analysis_state": "not_affected"},
                        {"id": "CVE-2026-3", "severity": "none", "affects": ["pkg:maven/d/d@4"],
                         "analysis_state": "resolved"},
                    ],
                },
            },
        },
        "stages": {"supply_chain_audit": {"status": "ok"}},
    }
    res = handler._eval_dependency_sbom(ctx)
    titles = [f["title"] for f in res["findings"]]
    assert len(titles) == 2, titles  # resolved and not_affected are not active leads
    assert titles[0] != titles[1], f"two different affected components got identical finding titles: {titles}"
    assert any("none" not in t for t in titles)


def test_parse_cyclonedx_carries_analysis_state(tmp_path):
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "components": [{"type": "library", "name": "a", "version": "1"}],
        "vulnerabilities": [
            {"id": "CVE-1", "ratings": [{"severity": "high"}], "analysis": {"state": "not_affected"}},
        ],
    }))
    parsed = supply_mod._parse_cyclonedx(str(sbom), {"package_name": "com.x"})
    assert parsed["vulnerabilities"][0].get("analysis_state") == "not_affected", parsed["vulnerabilities"]


def test_eval_quark_uses_match_count_not_sample_len():
    from android_re_mcp.handlers.sweep import SweepHandler

    handler = SweepHandler()
    ctx = {
        "tier": "deep",
        "stages": {"quark_scan": {"status": "ok"}},
        "outputs": {"quark_scan": {"match_count": 80, "matches": [{"rule": f"r{i}"} for i in range(20)]}},
    }
    res = handler._eval_quark_behaviour_scan(ctx)
    assert res["details"]["matches_total"] == 80, res["details"]


def test_vuln_sweep_record_never_uses_unknown_package_bucket(tmp_path, monkeypatch):
    from android_re_mcp.handlers.sweep import SweepHandler

    apk = tmp_path / "broken.apk"
    apk.write_bytes(b"not-an-apk")
    store_calls = []
    fake_findings = SimpleNamespace(
        findings_add=lambda payload, **kw: store_calls.append(payload) or {"status": "ok", "output": {}},
    )
    # Use a real vuln_sweep with all child stages monkeypatched so only manifest fails.
    for attr in ("manifest_parse", "apk_identify", "apk_scan_secrets", "find_urls"):
        monkeypatch.setattr(static_mod.StaticHandler, attr,
                            lambda self, a, _n=attr: (_ for _ in ()).throw(RuntimeError("stage failed")) if _n == "manifest_parse" else {"status": "ok", "output": {}})
    for attr in ("zip_test", "apk_read_signature"):
        from android_re_mcp.handlers.apkops import ApkOpsHandler
        monkeypatch.setattr(ApkOpsHandler, attr, lambda self, a: {"status": "ok", "output": {}})
    from android_re_mcp.handlers.rasp import RaspHandler
    from android_re_mcp.handlers.framework_strings import FrameworkStringsHandler
    from android_re_mcp.handlers.googleservices import GoogleServicesHandler
    from android_re_mcp.handlers.supplychain import SupplyChainHandler
    monkeypatch.setattr(RaspHandler, "rasp_identify", lambda self, a: {"status": "ok", "output": {}})
    monkeypatch.setattr(FrameworkStringsHandler, "framework_strings", lambda self, a: {"status": "ok", "output": {}})
    monkeypatch.setattr(GoogleServicesHandler, "android_google_services", lambda self, a: {"status": "ok", "output": {}})
    monkeypatch.setattr(SupplyChainHandler, "supply_chain_audit", lambda self, a: {"status": "ok", "output": {}})

    h = SweepHandler(findings=fake_findings)
    monkeypatch.setattr(h, "_run_stage", lambda name, fn, params: (
        ({"status": "error", "tool": "manifest", "error": "broken"}, {"status": "error", "error": "broken"})
        if name == "manifest" else
        (fn(params), {"status": "ok"})
    ))
    monkeypatch.setattr(h, "_eval_cleartext_urls",
                        lambda ctx: {"state": "checked", "findings": [{"title": "Lead A", "masvs": ["MASVS-NETWORK-1"]}]})
    out = h.vuln_sweep({"apk_path": str(apk), "record": True})
    assert store_calls == [], f"findings written into a store despite unknown package: {store_calls}"
    rec = out["output"]["recorded"]
    assert rec is not None and rec["added"] == 0 and rec.get("skipped") == 1, rec


# ── S12: blutter timeout kills grandchildren and staging cleaned on early returns ─

def test_blutter_timeout_kills_grandchildren_and_cleans_staging(tmp_path, monkeypatch):

    tools = tmp_path / "tools"
    script = tools / "blutter" / "blutter.py"
    script.parent.mkdir(parents=True)
    script.write_text(
        "import subprocess, sys, time, os\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "open(os.environ['GC_PID_FILE'], 'w').write(str(p.pid))\n"
        "time.sleep(30)\n"
    )
    monkeypatch.setattr(flutter, "tools_dir", lambda: tools)
    monkeypatch.setattr(flutter, "scratch_dir", lambda *parts: tmp_path / "scratch" / Path(*parts))
    pid_file = tmp_path / "gc.pid"
    monkeypatch.setenv("GC_PID_FILE", str(pid_file))
    monkeypatch.setattr(flutter, "_TIMEOUT_LONG", 1)

    so = tmp_path / "libapp.so"
    so.write_bytes(b"ELF-so-data")
    t0 = time.monotonic()
    out = flutter.FlutterHandler().blutter_extract({"so_path": str(so), "dart_version": "2.18.6"})
    elapsed = time.monotonic() - t0
    assert out["status"] == "error" and "timed out" in out["error"].lower(), out
    assert elapsed < 10, elapsed
    gc_pid = int(pid_file.read_text().strip())
    try:
        # killpg is asynchronous and init reaps grandchildren on its own schedule:
        # allow a brief window for the killed grandchild to exit/reap or vanish.
        deadline = time.monotonic() + 2.0
        last_state = None
        while time.monotonic() < deadline:
            try:
                last_state = Path(f"/proc/{gc_pid}/stat").read_text().split()[2]
            except (FileNotFoundError, ProcessLookupError):
                last_state = None
                break
            if last_state in ("Z", "X"):
                break
            time.sleep(0.02)
        assert last_state is None or last_state in ("Z", "X"), (
            f"grandchild process {gc_pid} still running (state={last_state}) after timeout"
        )
    finally:
        try:
            os.kill(gc_pid, signal.SIGKILL)
        except OSError:
            pass

    # Early return during staging (missing libflutter.so) must clean its input staging dir too.
    apk = tmp_path / "partial-flutter.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libapp.so", b"libapp-bytes")
    out2 = flutter.FlutterHandler().blutter_extract({"apk_path": str(apk)})
    assert out2["status"] == "error"
    flutter_scratch = tmp_path / "scratch" / "flutter"
    leftovers = list(flutter_scratch.glob("input-*")) if flutter_scratch.exists() else []
    assert leftovers == [], f"staging dir leaked on early return: {leftovers}"


# ── S15/S16: mapping line_start single value + out-of-range line retrace ─────

def test_mapping_single_line_start_keys_and_out_of_range_unmapped(tmp_path):
    mpath = tmp_path / "mapping.txt"
    mpath.write_text(
        "com.example.Foo -> a:\n"
        "    void doIt():5 -> b\n"
        "    1:3:void run():10:12 -> c\n"
    )
    parsed = mapping_mod.parse_mapping(str(mpath))
    rec = next(m for m in parsed.classes[0].methods if m.obfuscated == "b")
    d = rec.as_dict()
    assert d.get("original_start_line") == 5, d

    out = mapping_mod.retrace_frames(parsed, ["at a.c(SourceFile:99)", "at a.c(SourceFile:2)"])["frames"]
    assert out[0]["status"] == "unmapped", out[0]
    assert "99" in out[0].get("note", "")
    assert out[1]["status"] == "mapped" and out[1].get("line") == 11, out[1]


# ── S18/S19: google-services BOM JSON and strings.xml comments/entities ──────

def test_google_services_json_with_utf8_bom_and_strings_xml_entities(tmp_path):
    bom_json = b'\xef\xbb\xbf{"project_info": {"project_id": "my-proj"}, "client": []}'
    apk = tmp_path / "gs.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/google-services.json", bom_json)
    out = gs_mod.GoogleServicesHandler().android_google_services({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    # Find the section with project_info and assert it parsed
    dump = json.dumps(out["output"])
    assert "my-proj" in dump and "parse_error" not in dump, dump

    smali = tmp_path / "dec"
    (smali / "res" / "values").mkdir(parents=True)
    (smali / "res" / "values" / "strings.xml").write_text(
        '<resources xmlns:xliff="urn:oasis:names:tc:xliff:document:1.2">\n'
        '  <!-- <string name="google_api_key">COMMENTED_FAKE</string> -->\n'
        '  <string name="google_api_key">real&amp;key</string>\n'
        '  <string name="google_app_id">1:<xliff:g id="x">234</xliff:g></string>\n'
        '</resources>')
    out2 = gs_mod.GoogleServicesHandler().android_google_services({"apk_path": str(apk), "smali_dir": str(smali)})
    found = {(f["key"], f["value"]) for f in out2["output"]["string_resources"]["found"]}
    assert ("google_api_key", "real&key") in found and not any(v == "COMMENTED_FAKE" for _, v in found), found
    assert ("google_app_id", "1:234") in found, found


# ── S20/S21: apk_diff bare component names and honest secret-delta slice totals ─

def test_apkdiff_bare_component_name_resolved_like_android():
    xml = ('<manifest package="com.diff.app" xmlns:android="http://schemas.android.com/apk/res/android">'
           '<application><activity android:name="MainActivity" android:exported="true"/>'
           '</application></manifest>')
    fake = _FakeManifestAPK(xml, min_sdk="24", target_sdk="34", package="com.diff.app")
    # Call _manifest_facts via patched _load_androguard
    import unittest.mock as mock
    with mock.patch.object(apkdiff_mod, "_load_androguard", return_value=(lambda _p: fake,)):
        facts = apkdiff_mod._manifest_facts("/fake.apk")
    assert "com.diff.app.MainActivity (activity)" in facts["exported_components"], facts


def test_secret_delta_reports_totals_when_sliced():
    old = {"K": {"risk": "HIGH", "matches": [f"m{i}" for i in range(6)]}}
    new = {"K": {"risk": "HIGH", "matches": [f"n{i}" for i in range(7)]}}
    new_only, changed, old_only = _secret_delta(old, new)
    assert len(changed[0]["gained"]) == 3
    assert changed[0].get("gained_total") == 7 and changed[0].get("lost_total") == 6, changed[0]

    new2 = {"OnlyNew": {"risk": "LOW", "matches": [f"x{i}" for i in range(5)]}}
    no2, _, _ = _secret_delta({}, new2)
    assert no2[0].get("matches_total") == 5, no2[0]


# ── S22: Retrofit @GET("") yields empty endpoint, not literal 'value = ""' ───

def test_api_extractor_empty_get_value(tmp_path):
    smali = tmp_path / "smali"
    smali.mkdir()
    (smali / "Api.smali").write_text(
        ".class public interface Lcom/x/Api;\n"
        ".method public abstract root()Ljava/lang/String;\n"
        "    .annotation runtime Lretrofit2/http/GET;\n"
        "        value = \"\"\n"
        "    .end annotation\n"
        ".end method\n"
        ".method public abstract items()Ljava/lang/String;\n"
        "    .annotation runtime Lretrofit2/http/GET;\n"
        "        value = \"/items\"\n"
        "    .end annotation\n"
        ".end method\n"
    )
    out = apiextractor.ApiExtractorHandler().android_api_extractor({"smali_dir": str(smali)})
    assert out["status"] == "ok", out
    txt = json.dumps(out["output"])
    assert "value =" not in txt, txt
    ann = out["output"].get("annotations") or out["output"].get("endpoints") or []
    assert any(a.get("endpoint") == "" for a in ann) or 'GET ""' in txt or "GET " in txt, out["output"]


# ── S23: findings refuse lone surrogates; legacy report writes never fail ────

def test_findings_surrogates_rejected_and_legacy_report_writes(tmp_path, monkeypatch):
    from android_re_mcp.handlers.findings import FindingsHandler

    monkeypatch.setenv("ANDROID_RE_MCP_HOME", str(tmp_path / "data"))
    h = FindingsHandler()
    bad = h.findings_add({"package": "com.x", "title": "bad \ud800 title"})
    assert bad["status"] == "error" and "surrogate" in bad["error"].lower(), bad

    # Legacy store entry with a lone surrogate: markdown report write must still succeed.
    ok = h.findings_add({"package": "com.x", "title": "good title"})
    assert ok["status"] == "ok"
    store_file = next((tmp_path / "data" / "targets").glob("*/findings.json"))
    data = json.loads(store_file.read_text(encoding="utf-8"))
    data["findings"][0]["title"] = "legacy \ud800 title"
    store_file.write_text(json.dumps(data), encoding="utf-8")

    out_path = tmp_path / "report.md"
    rep = h.findings_report({"package": "com.x", "format": "markdown", "output_path": str(out_path)})
    assert rep["status"] == "ok", rep
    assert out_path.is_file() and out_path.read_text(encoding="utf-8")
