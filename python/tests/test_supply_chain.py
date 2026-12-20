"""Supply-chain inventory and CycloneDX SBOM validation tests."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

from android_re_mcp.handlers.supplychain import SupplyChainHandler

FIXTURE_APK = Path(__file__).parent / "fixtures" / "notesdemo.apk"
LIB_BYTES = b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 9 + b"\x03\x00" + b"\x00" * 28


def _sbom(version: str = "2.3.1", name: str = "com.example.notes", severity: str = "high") -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:12345678-1234-1234-1234-123456789abc",
        "metadata": {
            "timestamp": "2026-12-19T00:00:00+00:00",
            "tools": {"components": [{"vendor": "OWASP", "name": "cdxgen", "version": "11.0"}]},
            "component": {"type": "application", "name": name, "version": version},
        },
        "components": [
            {"type": "library", "name": "okhttp", "version": "4.9.0",
             "purl": "pkg:maven/com.squareup.okhttp3/okhttp@4.9.0", "scope": "required"},
            {"type": "library", "name": "gson", "version": "2.10"},
        ],
        "dependencies": [{"ref": name, "dependsOn": ["okhttp"]}],
        "vulnerabilities": [{
            "id": "CVE-2099-0001",
            "source": {"name": "NVD"},
            "ratings": [{"severity": severity}],
            "description": "Example vulnerable library",
            "recommendation": "Upgrade okhttp",
            "affects": [{"ref": "pkg:maven/com.squareup.okhttp3/okhttp@4.9.0"}],
        }],
    }


def test_apk_fixture_inventory_and_sdk_fingerprints(tmp_path):
    apk = tmp_path / "sample.apk"
    lib = LIB_BYTES
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("lib/arm64-v8a/libnative.so", lib)
        zf.writestr("lib/armeabi-v7a/libapp.so", b"x")
        zf.writestr("assets/index.android.bundle", "x")
        zf.writestr("lib/arm64-v8a/libflutter.so", b"x")
        zf.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", b"x")
        zf.writestr("assets/com/google/firebase/config.txt", "x")
    result = SupplyChainHandler().supply_chain_audit({"apk_path": str(apk)})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["apk_identity"]["sha256"] == hashlib.sha256(apk.read_bytes()).hexdigest()
    native = out["native_libraries"]
    assert native["total"] == 3 and native["shown"] == 3
    by_entry = {item["entry"]: item for item in native["libraries"]}
    assert by_entry["lib/arm64-v8a/libnative.so"]["sha256"] == hashlib.sha256(lib).hexdigest()
    assert by_entry["lib/arm64-v8a/libnative.so"]["abi"] == "arm64-v8a"
    names = {item["name"]: item for item in out["sdk_fingerprints"]}
    assert {"Flutter", "React Native", "Unity", "Firebase"} <= set(names)
    assert names["Flutter"]["confidence"] == "inferred"
    assert "entry_names" in names["Flutter"]["sources"]
    assert out["sbom"] is None
    limitations = " ".join(out["limitations"])
    assert "No CVE database" in limitations and "transitive" in limitations
    assert "manifest_status" in out["apk_identity"]


def test_sbom_validates_and_matches_fixture_apk(tmp_path):
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps(_sbom()), encoding="utf-8")
    result = SupplyChainHandler().supply_chain_audit({
        "apk_path": str(FIXTURE_APK), "sbom_path": str(sbom),
    })
    assert result["status"] == "ok", result
    out = result["output"]
    identity = out["apk_identity"]
    assert identity["package_name"] == "com.example.notes"
    assert identity["version_name"] == "2.3.1"
    assert identity["manifest_status"] == "ok"
    parsed = out["sbom"]
    assert parsed["valid"] is True
    assert parsed["spec_version"] == "1.6"
    assert parsed["metadata"]["component"] == {"name": "com.example.notes", "version": "2.3.1"}
    assert parsed["metadata"]["tools"] == ["OWASP/cdxgen@11.0"]
    assert parsed["components_total"] == 2 and parsed["components_shown"] == 2
    assert parsed["components"][0]["name"] == "okhttp"
    assert parsed["vulnerabilities_total"] == 1
    assert parsed["vulnerabilities"][0]["id"] == "CVE-2099-0001"
    assert parsed["vulnerabilities"][0]["severity"] == "high"
    checks = parsed["provenance_checks"]
    assert checks["timestamp_present"] is True
    assert checks["tools_present"] is True
    assert checks["component_name_matches_apk"] == "match"
    assert checks["component_version_matches_apk"] == "match"


def test_sbom_version_name_mismatch_is_reported(tmp_path):
    sbom = tmp_path / "sbom.json"
    sbom.write_text(json.dumps(_sbom(version="9.9.9", name="com.other.app")), encoding="utf-8")
    result = SupplyChainHandler().supply_chain_audit({
        "apk_path": str(FIXTURE_APK), "sbom_path": str(sbom),
    })
    assert result["status"] == "ok"
    checks = result["output"]["sbom"]["provenance_checks"]
    assert checks["component_name_matches_apk"] == "mismatch"
    assert checks["component_version_matches_apk"] == "mismatch"


def test_sbom_errors_are_honest(tmp_path):
    h = SupplyChainHandler()
    assert h.supply_chain_audit({"apk_path": str(tmp_path / "missing.apk")})["status"] == "error"
    assert h.supply_chain_audit({
        "apk_path": str(FIXTURE_APK), "sbom_path": str(tmp_path / "missing.json"),
    })["status"] == "error"
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    assert h.supply_chain_audit({"apk_path": str(FIXTURE_APK), "sbom_path": str(bad)})["status"] == "error"
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"bomFormat": "SPDX", "components": []}), encoding="utf-8")
    assert h.supply_chain_audit({"apk_path": str(FIXTURE_APK), "sbom_path": str(wrong)})["status"] == "error"
    assert h.supply_chain_audit({"apk_path": str(FIXTURE_APK), "sbom_path": ""})["status"] == "error"
    garbage = tmp_path / "garbage.apk"
    garbage.write_text("not a zip", encoding="utf-8")
    assert h.supply_chain_audit({"apk_path": str(garbage)})["status"] == "error"
