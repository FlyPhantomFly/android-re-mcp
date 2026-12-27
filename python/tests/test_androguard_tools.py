"""Regression tests for the androguard 4.x handlers (finding F-PY-1).

The integration tests run against tests/fixtures/notesdemo.apk; the xref
shape tests substitute fakes for _analyze_apk so all androguard call-graph
record shapes (3.x objects, 2-tuples, 4.x 3-tuples) are covered without
needing bytecode that exercises each one.
"""

from pathlib import Path

import pytest

from android_re_mcp.handlers import static as static_mod

@pytest.fixture
def real_androguard():
    if static_mod._load_androguard() is None:
        pytest.skip("androguard is not installed")


@pytest.fixture
def fake_androguard_loader(monkeypatch):
    """Run the androguard fallback branch against monkeypatched _analyze_apk fakes."""
    from android_re_mcp.handlers.dex import DexHandler

    monkeypatch.setattr(static_mod, "_load_androguard", lambda: (object,))
    monkeypatch.setattr(DexHandler, "methods_with_calls", lambda self, *a, **k: None)
    monkeypatch.setattr(DexHandler, "class_references", lambda self, *a, **k: None)


FIXTURE = Path(__file__).parent / "fixtures" / "notesdemo.apk"


# ── Fake objects covering the call-graph record shapes ────────────────────

class _Named:
    """4.x shape participant: exposes only .name."""

    def __init__(self, name):
        self.name = name


class _MethodObject:
    """3.x shape: method-analysis object with .class_name and .name."""

    def __init__(self, class_name, name):
        self.class_name = class_name
        self.name = name


class _FakeMethod:
    def __init__(self, name, xref_from=(), xref_to=()):
        self.name = name
        self._from = tuple(xref_from)
        self._to = tuple(xref_to)

    def get_xref_from(self):
        return self._from

    def get_xref_to(self):
        return self._to


class _FakeClass:
    def __init__(self, name, methods):
        self.name = name
        self._methods = methods

    def get_methods(self):
        return list(self._methods)


class _FakeDx:
    def __init__(self, classes):
        self._classes = list(classes)

    def get_classes(self):
        return list(self._classes)


def _stub_analysis(*classes):
    """Return a _analyze_apk replacement serving the given classes."""

    def _analyze(apk_path):
        assert Path(apk_path).exists()  # handlers check existence before analysis
        return (None, None, _FakeDx(classes))

    return _analyze


# ── manifest_parse (integration, real fixture) ────────────────────────────

def test_manifest_parse_fixture_fields(real_androguard):
    out = static_mod.StaticHandler().manifest_parse({"apk_path": str(FIXTURE)})
    assert out["status"] == "ok", out.get("error")
    o = out["output"]
    assert o["package_name"] == "com.example.notes"
    assert o["version_name"] == "2.3.1"
    assert o["version_code"] == "23"
    assert o["min_sdk"] == 21
    assert o["target_sdk"] == 28
    assert o["debuggable"] is True
    assert o["allow_backup"] is True
    assert o["network_security_config"] is None


def test_manifest_parse_dangerous_permissions(real_androguard):
    out = static_mod.StaticHandler().manifest_parse({"apk_path": str(FIXTURE)})
    o = out["output"]
    assert "android.permission.INTERNET" in o["permissions"]
    assert set(o["dangerous_permissions"]) == {
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_EXTERNAL_STORAGE",
    }


def test_manifest_parse_categorization_off_by_default(real_androguard):
    out = static_mod.StaticHandler().manifest_parse({"apk_path": str(FIXTURE)})
    assert "permission_categorization" not in out["output"]


def test_manifest_parse_categorization_with_reasons(real_androguard):
    out = static_mod.StaticHandler().manifest_parse({
        "apk_path": str(FIXTURE), "categorize_permissions": True,
    })
    cat = out["output"]["permission_categorization"]
    assert cat["total"] == len(out["output"]["permissions"])
    assert (cat["dangerous_count"], cat["normal_count"]) == (4, 1)

    reasons = {d["permission"]: d["reason"] for d in cat["dangerous"]}
    assert set(reasons) == {
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_EXTERNAL_STORAGE",
    }
    assert reasons["android.permission.CAMERA"] == (
        "microphone/camera access allows covert recording"
    )
    assert reasons["android.permission.ACCESS_FINE_LOCATION"] == (
        "location access enables user tracking"
    )
    assert cat["normal"] == ["android.permission.INTERNET"]
    # npm risk-summary lines, triggered by the same substrings npm uses
    assert "Location permissions enable user tracking." in cat["risk_summary"]
    assert "Microphone/Camera permissions allow covert recording." in cat["risk_summary"]
    assert not any("SMS" in line for line in cat["risk_summary"])


def test_permission_triage_table_matches_npm():
    """The categorization set must equal the npm DANGEROUS_PERMISSIONS list."""
    from android_re_mcp.handlers.static import _DANGEROUS_PERMS, _is_dangerous

    npm_names = {
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_MMS", "WRITE_SMS", "RECEIVE_MMS",
        "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS", "RECORD_AUDIO",
        "PROCESS_OUTGOING_CALLS", "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE",
        "ADD_VOICEMAIL", "USE_SIP", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION", "CAMERA", "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "READ_PHONE_STATE",
        "READ_PHONE_NUMBERS", "USE_BIOMETRIC", "USE_FINGERPRINT", "BODY_SENSORS",
        "ACTIVITY_RECOGNITION", "ACCESS_WIFI_STATE", "CHANGE_WIFI_STATE",
        "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "NFC", "READ_CALENDAR",
        "WRITE_CALENDAR", "PACKAGE_USAGE_STATS", "BIND_DEVICE_ADMIN",
        "INSTALL_PACKAGES", "DELETE_PACKAGES",
    }
    assert _DANGEROUS_PERMS == npm_names
    # every member carries a reason, and short/bare/custom name semantics match npm
    assert static_mod._PERMISSION_REASONS.keys() == npm_names
    assert _is_dangerous("android.permission.INSTALL_PACKAGES") is True
    assert _is_dangerous("INSTALL_PACKAGES") is True  # bare short name
    assert _is_dangerous("com.example.CUSTOM_PERMISSION") is False
    assert _is_dangerous("android.permission.INTERNET") is False


def test_manifest_parse_exported_component_sets(real_androguard):
    out = static_mod.StaticHandler().manifest_parse({"apk_path": str(FIXTURE)})
    o = out["output"]
    assert o["exported_activities"] == [
        "com.example.notes.MainActivity",
        "com.example.notes.AutoExportActivity",
    ]
    assert o["exported_services"] == ["com.example.notes.SyncService"]
    assert o["exported_receivers"] == ["com.example.notes.BootReceiver"]
    assert o["exported_providers"] == ["com.example.notes.NotesProvider"]
    assert len(o["exported_components"]) == 5


def test_manifest_parse_exported_mode_markers(real_androguard):
    """Auto-export reasons are surfaced, not silent."""
    out = static_mod.StaticHandler().manifest_parse({"apk_path": str(FIXTURE)})
    by_name = {c["name"]: c for c in out["output"]["components"]}

    auto = by_name["com.example.notes.AutoExportActivity"]
    assert auto["exported"] is True
    assert auto["exported_mode"] == "auto-intent-filter"  # intent filter + targetSdk 28
    assert auto["has_intent_filter"] is True

    share = by_name["com.example.notes.ShareActivity"]
    assert share["exported"] is False  # no attribute, no filter → never invokable
    assert share["exported_mode"] == "default-false"

    assert by_name["com.example.notes.MainActivity"]["exported_mode"] == "explicit"
    assert by_name["com.example.notes.ExportActivity"]["exported"] is False
    # relative name ".AutoExportActivity" resolved against the package
    assert all(name.startswith("com.example.notes.") for name in by_name)


def test_manifest_parse_reports_missing_file(monkeypatch):
    monkeypatch.setattr(static_mod, "_load_androguard", lambda: (object,))
    out = static_mod.StaticHandler().manifest_parse({"apk_path": "/nowhere/app.apk"})
    assert out["status"] == "error"
    assert "not found" in out["error"]


# ── analyze_code / find_crypto_usage across xref record shapes ────────────

def test_analyze_code_with_v4_xref_tuples(monkeypatch, fake_androguard_loader):
    cls = _FakeClass("Lcom/example/notes/Notes;", [
        _FakeMethod(
            "onCreate",
            xref_from=((_Named("Lcom/other/App;"), _Named("startNotes"), 3),),
            xref_to=((_Named("Landroid/app/Activity;"), _Named("onCreate"), 0),),
        ),
        _FakeMethod(
            "show", xref_from=((_Named("Lcom/other/App;"), _Named("launch")),),
        ),
    ])
    monkeypatch.setattr(static_mod, "_analyze_apk", _stub_analysis(cls))

    out = static_mod.StaticHandler().analyze_code(
        {"apk_path": str(FIXTURE), "class_filter": "example.notes"}
    )
    assert out["status"] == "ok", out.get("error")
    methods = out["output"]["methods"]
    assert out["output"]["total"] == 2
    onCreate = next(m for m in methods if m["method"] == "onCreate")
    assert onCreate["class"] == "com.example.notes.Notes"
    assert onCreate["callers"] == ["com.other.App.startNotes"]
    assert onCreate["callees"] == ["android.app.Activity.onCreate"]
    assert next(m for m in methods if m["method"] == "show")["callers"] == \
        ["com.other.App.launch"]


def test_analyze_code_with_v3_method_objects(monkeypatch, fake_androguard_loader):
    cls = _FakeClass("Lcom/example/notes/Notes;", [
        _FakeMethod(
            "work",
            xref_from=(_MethodObject("Lcom/legacy/Caller;", "invoke"),),
            xref_to=(_MethodObject("Ljava/lang/String;", "valueOf"),),
        ),
    ])
    monkeypatch.setattr(static_mod, "_analyze_apk", _stub_analysis(cls))

    out = static_mod.StaticHandler().analyze_code({"apk_path": str(FIXTURE)})
    assert out["status"] == "ok"
    method = out["output"]["methods"][0]
    assert method["callers"] == ["com.legacy.Caller.invoke"]
    assert method["callees"] == ["java.lang.String.valueOf"]


def test_analyze_code_bad_max_results_falls_back(monkeypatch, fake_androguard_loader):
    cls = _FakeClass("Lcom/example/notes/Notes;", [_FakeMethod("a")])
    monkeypatch.setattr(static_mod, "_analyze_apk", _stub_analysis(cls))
    out = static_mod.StaticHandler().analyze_code(
        {"apk_path": str(FIXTURE), "max_results": "abc"}
    )
    assert out["status"] == "ok"


def test_find_crypto_usage_with_v4_xref_tuples(monkeypatch, fake_androguard_loader):
    cls = _FakeClass("Lcom/example/notes/Notes;", [
        _FakeMethod("encrypt", xref_to=(
            (_Named("Ljavax/crypto/Cipher;"), _Named("doFinal"), 4),
            (_Named("Ljava/lang/String;"), _Named("length"), 0),  # not crypto → dropped
            (_Named("Ljavax/crypto/Cipher;"), _Named("doFinal"), 9),  # dupe → one row
        )),
    ])
    monkeypatch.setattr(static_mod, "_analyze_apk", _stub_analysis(cls))

    out = static_mod.StaticHandler().find_crypto_usage({"apk_path": str(FIXTURE)})
    assert out["status"] == "ok", out.get("error")
    o = out["output"]
    assert o["total_usages"] == 1
    usage = o["usages"][0]
    assert usage["caller_class"] == "com.example.notes.Notes"
    assert usage["caller_method"] == "encrypt"
    assert usage["crypto_api"] == "Cipher"
    assert usage["api_class"] == "javax.crypto.Cipher"
    assert o["summary"] == {"Cipher": 1}


def test_find_crypto_usage_ignores_crypto_classes_themselves(monkeypatch, fake_androguard_loader):
    cipher = _FakeClass("Ljavax/crypto/Cipher;", [_FakeMethod("doFinal", xref_to=(
        ((_Named("Ljavax/crypto/Cipher;"), _Named("doFinal"), 0),),
    ))])
    monkeypatch.setattr(static_mod, "_analyze_apk", _stub_analysis(cipher))
    out = static_mod.StaticHandler().find_crypto_usage({"apk_path": str(FIXTURE)})
    assert out["output"]["total_usages"] == 0


# ── apk_analyze_full aggregation (no masked failures) ──────────────────────

@pytest.fixture()
def patched_children(monkeypatch):
    def patch(manifest, apkid=None, secrets=None, quark=None):
        monkeypatch.setattr(
            static_mod.StaticHandler, "manifest_parse",
            lambda self, args: manifest,
        )
        monkeypatch.setattr(
            static_mod.StaticHandler, "apk_identify",
            lambda self, args: apkid or {"status": "ok", "output": {"files": []}},
        )
        monkeypatch.setattr(
            static_mod.StaticHandler, "apk_scan_secrets",
            lambda self, args: secrets
            or {"status": "ok", "output": {"findings": {
                "package": "p", "results": [{"name": "Google_API_Key", "matches": ["AIzaExample"]}]}}},
        )
        monkeypatch.setattr(
            static_mod.StaticHandler, "quark_scan",
            lambda self, args: quark
            or {"status": "missing_tool", "tool": "quark_scan",
                "error": "quark-engine is not installed in this Python environment.",
                "hint": "install quark-engine"},
        )

    return patch


def test_apk_analyze_full_all_ok(patched_children):
    patched_children(
        manifest={"status": "ok", "output": {"package_name": "p"}},
        quark={"status": "ok", "output": {"matches": [], "report": "=== Quark Behaviour Scan ==="}},
    )
    out = static_mod.StaticHandler().apk_analyze_full({"apk_path": str(FIXTURE)})
    assert out["status"] == "ok"
    o = out["output"]
    assert o["manifest"] == {"package_name": "p"}
    assert o["tool_statuses"] == {"apkid": "ok", "apkleaks": "ok", "manifest": "ok", "quark": "ok"}
    assert "errors" not in out
    assert out["output"]["framework"]
    assert out["output"]["protection_tier"]


def test_apk_analyze_full_reports_partial_failure(patched_children):
    patched_children(
        manifest={"status": "error", "tool": "androguard", "error": "boom"},
    )
    out = static_mod.StaticHandler().apk_analyze_full({"apk_path": str(FIXTURE)})
    assert out["status"] == "degraded"  # not the old masked "ok"
    o = out["output"]
    assert o["manifest"] == {}
    assert o["tool_statuses"]["manifest"] == "error"
    assert o["errors"]["manifest"] == "boom"
    assert "manifest: boom" in out["error"]
    assert "1 hardcoded secret(s)" in o["top_findings"]


def test_apk_analyze_full_error_when_everything_fails(patched_children):
    sentinel = {"status": "error", "error": "down"}
    patched_children(
        manifest=sentinel,
        apkid={"status": "missing_tool", "error": "no apkid"},
        secrets={"status": "missing_tool", "error": "no apkleaks"},
        quark={"status": "missing_tool", "error": "no quark"},
    )
    out = static_mod.StaticHandler().apk_analyze_full({"apk_path": str(FIXTURE)})
    assert out["status"] == "error"
    # Optional (missing_tool) stages stay out of the error map; their
    # absence is recorded in tool_statuses only.
    assert set(out["output"]["errors"]) == {"manifest"}
    assert out["output"]["tool_statuses"] == {
        "apkid": "missing_tool",
        "apkleaks": "missing_tool",
        "manifest": "error",
        "quark": "missing_tool",
    }
    assert out["output"]["protection_tier"] == "unknown"
    assert out["output"]["framework"] is None


def test_apk_analyze_full_reports_missing_file():
    out = static_mod.StaticHandler().apk_analyze_full({"apk_path": "/nowhere/app.apk"})
    assert out["status"] == "error"
    assert "not found" in out["error"]


# ── F-08: _clean_class_name strips exactly one L and one ; ────────────────

def test_clean_class_name_strips_exactly_one_l_and_semicolon():
    f = static_mod._clean_class_name
    assert f("LLambda;") == "Lambda"          # lstrip("L") returned 'ambda'
    assert f("Lcom/x/Lib;") == "com.x.Lib"
    assert f("LL;") == "L"                     # descriptor L only
    assert f("LFoo;") == "Foo"
    assert f("Lcom/x/Foo$Inner;") == "com.x.Foo$Inner"
    assert f("com.example.Plain") == "com.example.Plain"  # no prefix form
    assert f("") == ""


def test_clean_class_name_keeps_slash_conversion():
    f = static_mod._clean_class_name
    assert f("Lcom/x/y/Z;") == "com.x.y.Z"
