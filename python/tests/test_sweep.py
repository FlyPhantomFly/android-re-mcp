"""Deterministic vuln_sweep orchestration, fusion and coverage tests."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import sweep as sweep_mod
from android_re_mcp.handlers.findings import FindingsHandler
from android_re_mcp.handlers.sweep import (
    SweepHandler,
    _manifest_extras,
    _nsc_summary,
    _parse_xml_bytes,
)
from android_re_mcp.handlers.mas_standards import MASVS_CONTROLS

FIXTURE_APK = Path(__file__).parent / "fixtures" / "notesdemo.apk"
GOOGLE_KEY = "AIza" + "Q" * 35


def _bad_elf_exec() -> bytes:
    data = bytearray(0x40)
    data[0:4] = b"\x7fELF"
    data[4] = 2  # 64-bit
    data[5] = 1  # little-endian
    data[6] = 1
    data[0x10:0x12] = (2).to_bytes(2, "little")  # ET_EXEC (not PIE)
    data[0x12:0x14] = (183).to_bytes(2, "little")  # AArch64
    return bytes(data)


def _apk(tmp_path: Path) -> Path:
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libbad.so", _bad_elf_exec())
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00fake")
    return apk


def _manifest_output():
    return {
        "status": "ok", "tool": "androguard",
        "output": {
            "package_name": "com.example.notes", "version_name": "2.3.1",
            "version_code": "23", "min_sdk": 24, "target_sdk": 34,
            "debuggable": True, "allow_backup": True, "network_security_config": None,
            "permissions": ["android.permission.CAMERA", "android.permission.INTERNET"],
            "dangerous_permissions": ["android.permission.CAMERA"],
            "exported_components": ["com.example.notes.MainActivity",
                                    "com.example.notes.ProtectedService"],
        },
    }


def _extras(**overrides):
    output = {
        "attrs": {"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True,
                  "networkSecurityConfig": None, "fullBackupContent": None,
                  "dataExtractionRules": None},
        "components": [
            {"name": "com.example.notes.MainActivity", "type": "activity", "exported": True,
             "exported_mode": "explicit", "has_intent_filter": False, "permissions": [],
             "protected": False, "authorities": None, "grant_uri_permissions": False},
            {"name": "com.example.notes.ProtectedService", "type": "service", "exported": True,
             "exported_mode": "explicit", "has_intent_filter": False,
             "permissions": ["com.example.PERM"], "protected": True},
            {"name": "com.example.notes.HiddenActivity", "type": "activity", "exported": False,
             "exported_mode": "default-false", "has_intent_filter": False, "permissions": [],
             "protected": False},
        ],
        "nsc_declared": False, "nsc_parsed": False, "nsc_entry": None, "nsc_note": None,
        "network_security_config": None, "backup_declared": False, "backup_rule_entries": [],
        "resource_xml_entries_scanned": 0,
    }
    output.update(overrides)
    return {"status": "ok", "tool": "manifest_extras", "output": output}


class FakeStatic:
    def __init__(self, manifest=None, secrets_status="ok"):
        self.manifest = manifest if manifest is not None else _manifest_output()
        self.secrets_status = secrets_status

    def manifest_parse(self, args):
        self.manifest_args = args
        if not args.get("include_surface") or "surface" in (self.manifest.get("output") or {}):
            return self.manifest
        # what manifest_surface gives for a manifest with no surface attributes
        surface = {"shared_user_id": None, "test_only": None, "request_legacy_external_storage": None,
                   "profileable": None, "permissions_defined": [],
                   "queries": {"packages": [], "intents": [], "providers": []}, "components": [], "deep_links": []}
        return {**self.manifest, "output": {**self.manifest["output"], "surface": surface}}

    def apk_identify(self, args):
        return {"status": "ok", "tool": "apkid", "output": {"files": [{"name": "sample.apk"}]}}

    def apk_scan_secrets(self, args):
        if self.secrets_status != "ok":
            return {"status": self.secrets_status, "tool": "apk_scan_secrets",
                    "error": "simulated secret scan failure"}
        return {"status": "ok", "tool": "apkleaks", "output": {
            "findings": {
                "package": "com.example.notes",
                "results": [
                    {"name": "Google API Key", "matches": [GOOGLE_KEY]},
                    {"name": "LinkFinder", "matches": ["http://linkfinder-ignored.example/x"]},
                ],
            },
            "report_path": "/private/report.json",
        }}

    def quark_scan(self, args):
        return {"status": "ok", "tool": "quark_scan", "output": {
            "matches": [{"crime": "send SMS", "score": 80, "rule": "r1"}]}}

    def find_crypto_usage(self, args):
        return {"status": "ok", "tool": "find_crypto_usage", "output": {
            "total_usages": 2, "summary": {"Cipher": 1, "MessageDigest": 1},
            "usages": [{"caller_class": "a", "caller_method": "b", "crypto_api": "Cipher"}],
        }}

    def find_urls(self, args):
        return {"status": "ok", "tool": "find_urls", "output": {
            "total": 2,
            "all_urls": ["http://insecure.example.com/api", "https://ok.example.com/x"],
            "api_endpoints": ["https://ok.example.com/x"], "auth_endpoints": [],
        }}


class FakeApkOps:
    def __init__(self, signature=None):
        self.signature = signature if signature is not None else {
            "apk": "sample.apk", "ok": True, "verifies": True,
            "schemes": {"v1": False, "v2": True, "v3": False},
        }

    def zip_test(self, args):
        return {"status": "ok", "tool": "zip_test", "output": {
            "ok": True, "structural_ok": True, "entries": 4, "duplicates": [], "bad": []}}

    def apk_read_signature(self, args):
        return {"status": "ok", "tool": "apk_read_signature", "output": self.signature}


class FakeRasp:
    def rasp_identify(self, args):
        return {"status": "ok", "tool": "rasp_identify", "output": {
            "detected": [], "protection_tier": "none", "primary_rasp": None}}


class FakeGoogle:
    def android_google_services(self, args):
        return {"status": "ok", "tool": "android_google_services",
                "output": {"google_services_json": {"present": False}}}


class FakeFramework:
    def __init__(self, secret_hits=None, crypto_hits=None, cleartext=None):
        self.secret_hits = secret_hits if secret_hits is not None else [
            {"pattern": "Google API Key", "risk": "HIGH", "value": GOOGLE_KEY,
             "source": "assets/index.android.bundle"},
            {"pattern": "SendGrid API Key", "risk": "HIGH",
             "value": "SG." + "a" * 22 + "." + "b" * 43, "source": "lib/arm64-v8a/libapp.so"},
        ]
        self.crypto_hits = crypto_hits if crypto_hits is not None else [
            {"pattern": "ECB mode", "value": "AES/ECB/PKCS5Padding", "source": "classes.dex",
             "maswe": "MASWE-0007", "mastg_tests": ["MASTG-TEST-0232"]},
            {"pattern": "insecure random", "value": "java.util.Random", "source": "classes.dex",
             "maswe": "MASWE-0012", "mastg_tests": ["MASTG-TEST-0204"]},
        ]
        self.cleartext = cleartext if cleartext is not None else [
            "http://insecure.example.com/api", "http://framework-only.example/x"]

    def framework_strings(self, args):
        return {"status": "ok", "tool": "framework_strings", "output": {
            "framework_guess": ["Flutter", "Unity"], "layers": {"dex": {"sources": 1}},
            "sources_total": 3, "strings_scanned": 100,
            "urls_total": 5, "secret_total": len(self.secret_hits),
            "crypto_total": len(self.crypto_hits),
            "cleartext_http_urls": self.cleartext,
            "secret_hits": self.secret_hits,
            "crypto_hits": self.crypto_hits,
            "truncated": False,
        }}


class FakeSupply:
    def __init__(self, sbom=None):
        self.sbom = sbom

    def supply_chain_audit(self, args):
        return {"status": "ok", "tool": "supply_chain_audit", "output": {
            "apk_identity": {"path": args.get("apk_path", ""), "sha256": "0" * 64},
            "native_libraries": {"total": 1},
            "sdk_fingerprints": [{"name": "OkHttp", "confidence": "inferred"}],
            "sbom": self.sbom,
        }}


# The code_checks stage (GAP-1) as a dexfile-cli jar without hierarchy and xrefs --args answers it.
OLD_JAR_CODE_CHECKS = {"status": "ok", "tool": "code_checks", "output": {
    "capabilities": {"hierarchy": False, "args": False}, "refs_total": 0, "refs_truncated": False,
    "by_target": {}, "by_method": {}, "hierarchy": {}, "args": {}, "runs": [], "scope": "intra-method"}}


def _handler(tmp_path, monkeypatch, *, extras=None, **overrides):
    monkeypatch.setattr(sweep_mod, "_manifest_extras",
                        lambda path: extras if extras is not None else _extras())
    from android_re_mcp.handlers import codechecks
    monkeypatch.setattr(codechecks, "collect", lambda path: OLD_JAR_CODE_CHECKS)
    kwargs = {
        "static": FakeStatic(manifest=overrides.get("manifest")),
        "apkops": FakeApkOps(signature=overrides.get("signature")),
        "rasp": FakeRasp(),
        "googleservices": FakeGoogle(),
        "framework": overrides.get("framework", FakeFramework()),
        "supply": overrides.get("supply", FakeSupply(sbom=overrides.get("sbom"))),
        "findings": FindingsHandler(),
    }
    if overrides.get("secrets_status") is not None:
        kwargs["static"] = FakeStatic(manifest=overrides.get("manifest"),
                                      secrets_status=overrides["secrets_status"])
    return SweepHandler(**kwargs)


def test_fast_sweep_fuses_findings_and_reports_coverage(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    result = _handler(tmp_path, monkeypatch).vuln_sweep({"apk_path": str(apk)})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["tier"] == "fast"
    assert out["stages"]["manifest"]["status"] == "ok"
    assert out["missing_tools"] == [] and out["errors"] == {}
    for check in ("task_hijacking", "deep_link_verification", "test_only", "file_provider_paths"):
        assert out["checks"][check]["state"] == "checked", check  # the manifest stage asks for include_surface
    assert out["target"]["package_name"] == "com.example.notes"
    assert len(out["coverage"]) == 24
    assert set(out["coverage"]) == {control_id for control_id, _cat, _s in MASVS_CONTROLS}
    states = {cid: entry["state"] for cid, entry in out["coverage"].items()}
    assert states["MASVS-STORAGE-1"] == "checked"
    assert states["MASVS-STORAGE-2"] == "partial"  # storage_modes is a deep check (GAP-1)
    assert states["MASVS-CRYPTO-1"] == "partial"  # deep crypto inventory not run in fast tier
    assert states["MASVS-CRYPTO-2"] == "not_assessed"
    assert states["MASVS-NETWORK-1"] == "partial"  # trust_all_tls and webview_config are deep checks (GAP-1)
    assert states["MASVS-PLATFORM-1"] == "partial"  # pending_intent and intent_redirection are deep checks
    assert states["MASVS-NETWORK-2"] == "checked"
    assert states["MASVS-CODE-3"] == "partial"
    assert states["MASVS-CODE-4"] == "partial"
    assert states["MASVS-PRIVACY-1"] == "checked"
    assert states["MASVS-RESILIENCE-4"] == "checked"
    assert out["coverage"]["MASVS-NETWORK-2"]["mastg_tests"] == [
        "MASTG-TEST-0242", "MASTG-TEST-0243", "MASTG-TEST-0286"]
    assert "tier=fast" in out["checks"]["crypto_api_usage"]["reason"]
    not_mapped = [
        e for cid, e in out["coverage"].items()
        if e["state"] == "not_assessed" and e.get("reason") == "no automated check mapped"
    ]
    assert len(not_mapped) >= 1
    assert "tier=fast" in out["checks"]["crypto_api_usage"]["reason"]

    findings = out["findings"]
    by_title = {f["title"]: f for f in findings}
    debug = by_title["Application is debuggable"]
    assert debug["masvs"] == ["MASVS-RESILIENCE-4"]
    assert debug["maswe"] == ["MASWE-0063"]
    assert debug["mastg_tests"] == ["MASTG-TEST-0226"]
    assert debug["status"] == "lead" and debug["severity"] == "high"
    assert debug["evidence"][0]["provenance"] == "static_observed"
    assert "Application backup is allowed (allowBackup=true)" in by_title
    exported = by_title["Unprotected exported activity: com.example.notes.MainActivity"]
    assert exported["maswe"] == ["MASWE-0018"]
    assert exported["mastg_tests"] == ["MASTG-TEST-0364"]
    assert not any("ProtectedService" in title for title in by_title)
    assert any("usesCleartextTraffic=true" in title for title in by_title)
    assert any("Dangerous permissions requested" in title for title in by_title)

    # Fused secrets: GOOGLE_KEY seen by apkleaks and framework strings; SendGrid only framework.
    secret_findings = [f for f in findings if f["title"].startswith("Potential hardcoded secret")]
    assert len(secret_findings) == 2
    google = next(f for f in secret_findings if "Google API Key" in f["title"])
    assert google["confidence"] == "high"
    assert {e["tool"] for e in google["evidence"]} == {"apk_scan_secrets", "framework_strings"}
    assert GOOGLE_KEY not in google["evidence"][0]["snippet"]  # masked
    sendgrid = next(f for f in secret_findings if "SendGrid" in f["title"])
    assert sendgrid["confidence"] == "medium"
    assert all(f["maswe"] == ["MASWE-0004"] for f in secret_findings)

    url_findings = [f for f in findings if f["title"].startswith("Hardcoded cleartext HTTP URL: ")]
    url_by_value = {f["title"].split(": ", 1)[1]: f for f in url_findings}
    assert "http://insecure.example.com/api" in url_by_value
    assert url_by_value["http://insecure.example.com/api"]["confidence"] == "high"
    assert "http://framework-only.example/x" in url_by_value
    assert url_by_value["http://framework-only.example/x"]["confidence"] == "medium"
    assert not any("linkfinder-ignored" in f["description"] for f in findings)

    weak = [f for f in findings if f["title"].startswith("Weak cryptography indicator")]
    assert {f["title"] for f in weak} == {
        "Weak cryptography indicator in strings: ECB mode",
        "Weak cryptography indicator in strings: insecure random",
    }
    assert any("MASWE-0007" in f["maswe"] for f in weak)

    native = [f for f in findings if "Native library built without" in f["title"]]
    assert {f["title"] for f in native} == {
        "Native library built without PIE (PIC): libbad.so",
        "Native library built without stack canaries: libbad.so",
    }
    assert all(f["maswe"] == ["MASWE-0045"] for f in native)
    assert not any("signature does not verify" in f["title"] for f in findings)


def test_deep_tier_runs_crypto_and_quark_checks(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    out = _handler(tmp_path, monkeypatch).vuln_sweep({"apk_path": str(apk), "tier": "deep"})
    assert out["status"] == "ok", out
    data = out["output"]
    assert data["tier"] == "deep"
    assert data["checks"]["crypto_api_usage"]["state"] == "checked"
    assert data["checks"]["crypto_api_usage"]["details"]["total_usages"] == 2
    assert data["checks"]["quark_behaviour_scan"]["state"] == "checked"
    assert data["checks"]["quark_behaviour_scan"]["details"]["matches_total"] == 1
    # crypto_misuse (GAP-1) is not assessed on a jar without xrefs --args, so CRYPTO-2 is partial
    assert data["coverage"]["MASVS-CRYPTO-2"]["state"] == "partial"
    assert data["stages"]["find_crypto_usage"]["status"] == "ok"
    assert data["stages"]["quark_scan"]["status"] == "ok"
    assert data["stages"]["code_checks"]["status"] == "ok"
    for check in ("webview_config", "trust_all_tls", "crypto_misuse", "pending_intent"):
        assert data["checks"][check]["state"] == "not_assessed", check
        assert "no hierarchy" in data["checks"][check]["reason"] or "no xrefs --args" in data["checks"][check]["reason"]
    assert data["checks"]["intent_redirection"]["state"] == "checked"  # reads bodies, needs neither


def test_record_merges_findings_into_store(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    h = _handler(tmp_path, monkeypatch)
    out = h.vuln_sweep({"apk_path": str(apk), "record": True})
    assert out["status"] == "ok"
    recorded = out["output"]["recorded"]
    findings = out["output"]["findings"]
    assert recorded["requested"] == len(findings)
    assert recorded["added"] == len(findings)
    assert recorded["duplicates"] == 0 and recorded["errors"] == []
    listed = FindingsHandler().findings_list({"package": "com.example.notes"})
    assert listed["status"] == "ok"
    assert listed["output"]["total"] == len(findings)
    # Re-running merges duplicates instead of duplicating entries.
    again = h.vuln_sweep({"apk_path": str(apk), "record": True})
    assert again["output"]["recorded"]["duplicates"] == len(findings)
    assert FindingsHandler().findings_list({"package": "com.example.notes"})["output"]["total"] == len(findings)


def test_sweep_with_sbom_vulnerabilities_and_provenance_mismatch(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    sbom = tmp_path / "sbom.json"
    sbom.write_text("{}")
    sbom_out = {
        "valid": True, "spec_version": "1.6", "components_total": 2,
        "vulnerabilities_total": 1,
        "vulnerabilities": [{
            "id": "CVE-2099-0001", "source": "NVD", "severity": "high",
            "description": "bad dependency", "recommendation": "upgrade",
            "affects": ["pkg:maven/x@1"],
        }],
        "provenance_checks": {"component_name_matches_apk": "match",
                              "component_version_matches_apk": "match"},
    }
    out = _handler(tmp_path, monkeypatch, supply=FakeSupply(sbom=sbom_out)).vuln_sweep({
        "apk_path": str(apk), "sbom_path": str(sbom)})
    assert out["status"] == "ok", out
    dep = out["output"]["checks"]["dependency_sbom"]
    assert dep["state"] == "checked"
    vuln_findings = [f for f in out["output"]["findings"]
                     if "Known vulnerability in dependency" in f["title"]]
    assert len(vuln_findings) == 1
    assert vuln_findings[0]["maswe"] == ["MASWE-0044"]
    assert vuln_findings[0]["mastg_tests"] == ["MASTG-TEST-0272", "MASTG-TEST-0274"]
    assert vuln_findings[0]["severity"] == "high"
    assert out["output"]["coverage"]["MASVS-CODE-3"]["state"] == "checked"

    mismatch = dict(sbom_out)
    mismatch["provenance_checks"] = {"component_name_matches_apk": "mismatch",
                                     "component_version_matches_apk": "mismatch"}
    out2 = _handler(tmp_path, monkeypatch, supply=FakeSupply(sbom=mismatch)).vuln_sweep({
        "apk_path": str(apk), "sbom_path": str(sbom)})
    dep2 = out2["output"]["checks"]["dependency_sbom"]
    assert dep2["state"] == "partial"
    assert "sbom_provenance_mismatch" in dep2["reason"]


def test_missing_stage_degrades_and_marks_checks_not_assessed(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    manifest_err = {"status": "error", "tool": "androguard", "error": "manifest boom"}
    out = _handler(tmp_path, monkeypatch, manifest=manifest_err).vuln_sweep({"apk_path": str(apk)})
    assert out["status"] == "degraded", out
    data = out["output"]
    assert "manifest" in data["errors"]
    assert data["checks"]["manifest_debuggable"]["state"] == "not_assessed"
    assert "manifest=" in data["checks"]["manifest_debuggable"]["reason"]
    assert data["coverage"]["MASVS-RESILIENCE-4"]["state"] == "not_assessed"
    assert data["target"]["package_name"] is None


def test_secret_check_partial_when_apkleaks_fails(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    out = _handler(tmp_path, monkeypatch, secrets_status="missing_tool").vuln_sweep({
        "apk_path": str(apk)})
    assert out["status"] == "degraded"
    check = out["output"]["checks"]["hardcoded_secrets"]
    assert check["state"] == "partial"
    assert "apk_scan_secrets=missing_tool" in check["reason"]
    # framework-only secret still becomes a finding
    assert any(f["title"].startswith("Potential hardcoded secret") for f in out["output"]["findings"])
    assert "apk_scan_secrets" in out["output"]["missing_tools"]


def test_nsc_cleartext_trust_and_expired_pin_findings(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    nsc = {
        "cleartext_base": True,
        "cleartext_domains": [["api.example.com"]],
        "allows_user_ca": True,
        "debug_overrides_user_ca": True,
        "has_base_config": True,
        "pin_sets": [{"domains": ["api.example.com"], "expiration": "2000-01-01", "pin_count": 1}],
        "expired_pins": [{"domains": ["api.example.com"], "expiration": "2000-01-01"}],
        "domain_configs": [{"domains": ["api.example.com"], "cleartext": True}],
    }
    extras = _extras(
        attrs={"usesCleartextTraffic": True, "networkSecurityConfig": "@xml/network_security_config"},
        nsc_declared=True, nsc_parsed=True, nsc_entry="res/xml/network_security_config.xml",
        network_security_config=nsc,
    )
    out = _handler(tmp_path, monkeypatch, extras=extras).vuln_sweep({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    titles = {f["title"] for f in out["output"]["findings"]}
    assert "Network security config permits cleartext traffic in base-config" in titles
    assert any(t.startswith("Network security config permits cleartext traffic for domains") for t in titles)
    assert "Network security config trusts user-provided CAs" in titles
    assert "Network security config trusts user CAs in debug-overrides" in titles
    assert any(t.startswith("Expired certificate pin in network security config") for t in titles)
    # NSC present means usesCleartextTraffic=true is ignored for the MASTG 0235 check.
    assert not any("usesCleartextTraffic=true" in t for t in titles)
    assert out["output"]["checks"]["network_security_config"]["state"] == "checked"


def test_nsc_declared_unparsed_is_partial(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    extras = _extras(nsc_declared=True, nsc_parsed=False,
                     nsc_note="declared network security config was not found or could not be parsed")
    out = _handler(tmp_path, monkeypatch, extras=extras).vuln_sweep({"apk_path": str(apk)})
    assert out["output"]["checks"]["cleartext_traffic"]["state"] == "partial"
    assert out["output"]["checks"]["network_security_config"]["state"] == "partial"
    assert "declared network security config" in out["output"]["checks"]["cleartext_traffic"]["reason"]


def test_signature_scheme_v1_only_and_unavailable_and_unsigned(tmp_path, monkeypatch):
    apk = _apk(tmp_path)
    v1 = {"apk": "x", "ok": True, "verifies": True,
          "schemes": {"v1": True, "v2": False, "v3": False}}
    out = _handler(tmp_path, monkeypatch, signature=v1).vuln_sweep({"apk_path": str(apk)})
    assert any("legacy v1 signature scheme" in f["title"] for f in out["output"]["findings"])

    unavailable = {"apk": "x", "ok": True, "verifies": False,
                   "warnings": ["apksigner not on PATH — scheme matrix unavailable"]}
    out2 = _handler(tmp_path, monkeypatch, signature=unavailable).vuln_sweep({"apk_path": str(apk)})
    check = out2["output"]["checks"]["signature_scheme"]
    assert check["state"] == "partial" and "apksigner" in check["reason"]

    unsigned = {"apk": "x", "ok": True, "verifies": False,
                "verify_error": "DOES NOT VERIFY\nERROR: Missing META-INF/MANIFEST.MF", "schemes": {}}
    out3 = _handler(tmp_path, monkeypatch, signature=unsigned).vuln_sweep({"apk_path": str(apk)})
    assert any("signature does not verify" in f["title"] for f in out3["output"]["findings"])


def test_argument_errors_and_deep_missing_tool(tmp_path):
    h = SweepHandler()
    assert h.vuln_sweep({"apk_path": str(tmp_path / "missing.apk")})["status"] == "error"
    assert h.vuln_sweep({"apk_path": str(FIXTURE_APK), "tier": "extreme"})["status"] == "error"
    assert h.vuln_sweep({"apk_path": str(FIXTURE_APK), "sbom_path": ""})["status"] == "error"


def test_nsc_summary_and_xml_parser_unit():
    xml = b"""<?xml version="1.0" encoding="utf-8"?>
    <network-security-config>
      <base-config cleartextTrafficPermitted="true">
        <trust-anchors><certificates src="user"/><certificates src="system"/></trust-anchors>
      </base-config>
      <domain-config cleartextTrafficPermitted="false">
        <domain>api.example.com</domain>
        <pin-set expiration="2099-01-01"><pin digest="SHA-256">AAAA</pin></pin-set>
      </domain-config>
      <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
    </network-security-config>"""
    root = _parse_xml_bytes(xml)
    assert root is not None
    summary = _nsc_summary(root)
    assert summary["cleartext_base"] is True
    assert summary["cleartext_domains"] == []
    assert summary["allows_user_ca"] is True
    assert summary["debug_overrides_user_ca"] is True
    assert summary["pin_sets"][0]["expiration"] == "2099-01-01"
    assert summary["expired_pins"] == []
    assert summary["domain_configs"] == [{"domains": ["api.example.com"], "cleartext": False}]

    expired = b"""<network-security-config>
      <domain-config><domain>old.example.com</domain>
        <pin-set expiration="2000-01-01"><pin digest="SHA-256">AAAA</pin></pin-set>
      </domain-config>
    </network-security-config>"""
    summary2 = _nsc_summary(_parse_xml_bytes(expired))
    assert summary2["allows_user_ca"] is False
    assert summary2["expired_pins"] == [{"domains": ["old.example.com"], "expiration": "2000-01-01"}]


def test_manifest_extras_real_fixture_reads_attrs_and_protection():
    pytest.importorskip("androguard")
    result = _manifest_extras(str(FIXTURE_APK))
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["attrs"]["usesCleartextTraffic"] is True
    assert out["attrs"]["debuggable"] is True
    assert out["attrs"]["allowBackup"] is True
    comps = {c["name"]: c for c in out["components"]}
    assert comps["com.example.notes.MainActivity"]["exported"] is True
    assert comps["com.example.notes.MainActivity"]["protected"] is False
    assert comps["com.example.notes.ExportActivity"]["exported"] is False
    assert out["nsc_declared"] is False and out["nsc_parsed"] is False


def _titles(tmp_path, monkeypatch, manifest, attrs):
    extras = _extras()
    extras["output"]["attrs"] = attrs
    extras["output"]["nsc"] = None
    out = _handler(tmp_path, monkeypatch, manifest=manifest, extras=extras).vuln_sweep(
        {"apk_path": str(_apk(tmp_path))})
    assert out["status"] == "ok", out
    return [f["title"] for f in out["output"]["findings"]]


def test_flags_that_are_absent_get_androids_default(tmp_path, monkeypatch):
    """allowBackup is true unless set, and an app targeting API 27 or lower may use cleartext."""
    import copy

    base = copy.deepcopy(FakeStatic().manifest_parse({}))
    base["output"].update(allow_backup=None, network_security_config=None, target_sdk=27)
    old = _titles(tmp_path, monkeypatch, base, {})
    assert "Application backup is allowed (allowBackup not set, true by default)" in old
    assert "Cleartext traffic permitted by default (targetSdkVersion below 28)" in old

    base["output"].update(allow_backup=False, target_sdk=28)
    new = _titles(tmp_path, monkeypatch, base, {})
    assert not [t for t in new if "backup" in t or t.startswith("Cleartext traffic permitted")]
