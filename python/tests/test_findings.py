"""Structured findings store and report exports."""

from __future__ import annotations

import json

from android_re_mcp.handlers.findings import FindingsHandler
from android_re_mcp.handlers.mas_standards import MASVS_SARIF_TAXONOMY_GUID

PKG = "com.example.notes"
EVIDENCE = [{
    "tool": "manifest_parse",
    "artifact": "/tmp/app.apk",
    "artifact_sha256": "a" * 64,
    "location": "AndroidManifest.xml <application>",
    "snippet": 'android:debuggable="true"',
    "provenance": "static_observed",
}]


def _add(**overrides):
    args = {
        "package": PKG,
        "title": "Application is debuggable",
        "masvs": ["MASVS-RESILIENCE-4"],
        "maswe": ["MASWE-0063"],
        "mastg_tests": ["MASTG-TEST-0226"],
        "severity": "high",
        "confidence": "high",
        "description": "debuggable=true",
        "impact": "debugger attach",
        "recommendation": "ship release builds",
        "evidence": EVIDENCE,
    }
    args.update(overrides)
    return FindingsHandler().findings_add(args)


def test_add_list_update_roundtrip_and_dedupe():
    h = FindingsHandler()
    out = h.findings_add({"package": PKG, "title": "Application is debuggable",
                          "masvs": ["MASVS-RESILIENCE-4"], "maswe": ["MASWE-0063"],
                          "mastg_tests": ["MASTG-TEST-0226"], "severity": "high",
                          "confidence": "high", "description": "debuggable=true",
                          "impact": "debugger attach", "recommendation": "release",
                          "evidence": EVIDENCE})
    assert out["status"] == "ok", out
    finding = out["output"]["finding"]
    assert out["output"]["duplicate"] is False
    assert finding["finding_id"].startswith("F-")
    assert len(finding["fingerprint"]) == 64
    assert finding["status"] == "lead" and finding["masvs"] == ["MASVS-RESILIENCE-4"]

    # Same finding + extra evidence merges into the existing entry.
    duplicate = h.findings_add({"package": PKG, "title": "Application is debuggable",
                                "masvs": ["MASVS-RESILIENCE-4"], "maswe": ["MASWE-0063"],
                                "mastg_tests": ["MASTG-TEST-0226"], "severity": "critical",
                                "evidence": [{
                                    "tool": "tool2", "location": "loc2",
                                    "snippet": "second", "provenance": "device_observed",
                                }]})
    assert duplicate["status"] == "ok"
    assert duplicate["output"]["duplicate"] is True
    assert duplicate["output"]["finding_id"] == finding["finding_id"]
    merged = duplicate["output"]["finding"]
    assert merged["severity"] == "critical"
    assert len(merged["evidence"]) == 2
    assert merged["created_at"] and merged["updated_at"]

    listed = h.findings_list({"package": PKG})
    assert listed["status"] == "ok"
    assert listed["output"]["total"] == 1
    assert listed["output"]["counts"]["by_status"]["lead"] == 1
    assert h.findings_list({"package": PKG, "status": "confirmed"})["output"]["total"] == 0
    assert h.findings_list({"package": PKG, "severity": "critical"})["output"]["total"] == 1
    limited = h.findings_list({"package": PKG, "limit": 1})
    assert limited["output"]["shown"] == 1 and limited["output"]["truncated"] is False

    updated = h.findings_update({"package": PKG, "finding_id": finding["finding_id"],
                                 "status": "confirmed", "confidence": "medium",
                                 "impact": "updated impact",
                                 "evidence": [{"tool": "tool3", "location": "loc3",
                                               "snippet": "third"}]})
    assert updated["status"] == "ok", updated
    stored = updated["output"]["finding"]
    assert stored["status"] == "confirmed"
    assert stored["impact"] == "updated impact"
    assert len(stored["evidence"]) == 3
    assert h.findings_list({"package": PKG, "status": "confirmed"})["output"]["total"] == 1

    # No update fields and unknown finding id are errors.
    assert h.findings_update({"package": PKG, "finding_id": finding["finding_id"]})["status"] == "error"
    assert h.findings_update({"package": PKG, "finding_id": "F-nope", "status": "lead"})["status"] == "error"


def test_validation_errors_and_store_confines_package():
    h = FindingsHandler()
    bad = [
        {"package": "../escape", "title": "x"},
        {"package": PKG, "title": ""},
        {"package": PKG, "title": "x", "masvs": ["NOPE"]},
        {"package": PKG, "title": "x", "maswe": ["MASWE-12"]},
        {"package": PKG, "title": "x", "mastg_tests": ["MASTG-0226"]},
        {"package": PKG, "title": "x", "severity": "urgent"},
        {"package": PKG, "title": "x", "confidence": "certain"},
        {"package": PKG, "title": "x", "status": "open"},
        {"package": PKG, "title": "x", "evidence": "not-a-list"},
        {"package": PKG, "title": "x", "evidence": [{"provenance": "made_up"}]},
        {"package": PKG, "title": "x", "evidence": [{"snippet": "a" * 5000}]},
        {"package": PKG, "title": "x", "description": "a" * 13000},
    ]
    for args in bad:
        result = h.findings_add(args)
        assert result["status"] == "error", (args, result)
    assert h.findings_list({"package": PKG, "limit": 0})["status"] == "error"
    assert h.findings_list({"package": PKG, "limit": True})["status"] == "error"
    assert h.findings_list({"package": PKG, "status": "nope"})["status"] == "error"
    assert h.findings_list({"package": PKG, "severity": "nope"})["status"] == "error"
    assert h.findings_report({"package": PKG, "format": "xml"})["status"] == "error"
    assert h.findings_report({"package": PKG, "output_path": "/tmp/x.txt"})["status"] == "error"
    # package path stays inside the per-target directory
    out = h.findings_add({"package": PKG, "title": "one"})
    assert out["status"] == "ok"
    from android_re_mcp.handlers.findings import _store_path
    path = _store_path(PKG)
    assert path.name == "findings.json" and path.parent.name == "com.example.notes"


def test_store_path_cannot_escape_and_corrupt_store_errors():
    h = FindingsHandler()
    assert h.findings_add({"package": "../escape", "title": "x"})["status"] == "error"
    out = h.findings_add({"package": PKG, "title": "one"})
    assert out["status"] == "ok"
    from android_re_mcp.handlers.findings import _store_path
    path = _store_path(PKG)
    assert path.is_file()
    path.write_text("{not json", encoding="utf-8")
    assert h.findings_list({"package": PKG})["status"] == "error"
    assert h.findings_report({"package": PKG})["status"] == "error"


def test_report_formats_and_filters(tmp_path):
    h = FindingsHandler()
    first = _add()
    assert first["status"] == "ok"
    dismissed = h.findings_add({"package": PKG, "title": "Dismissed candidate",
                                "masvs": ["MASVS-STORAGE-1"], "maswe": ["MASWE-0004"],
                                "status": "dismissed", "severity": "low"})
    assert dismissed["status"] == "ok"
    assert dismissed["output"]["duplicate"] is False

    native = h.findings_report({"package": PKG, "format": "json"})
    assert native["status"] == "ok"
    assert native["output"]["finding_count"] == 1
    assert native["output"]["report"]["counts"]["total"] == 1
    with_dismissed = h.findings_report({"package": PKG, "format": "json",
                                        "include_dismissed": True})
    assert with_dismissed["output"]["finding_count"] == 2

    sarif = h.findings_report({"package": PKG, "format": "sarif"})
    assert sarif["status"] == "ok"
    report = sarif["output"]["report"]
    assert report["version"] == "2.1.0"
    run = report["runs"][0]
    assert run["tool"]["driver"]["name"] == "android-re-mcp"
    assert len(run["tool"]["driver"]["rules"]) == 1
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["masvs"] == ["MASVS-RESILIENCE-4"]
    assert rule["properties"]["maswe"] == ["MASWE-0063"]
    taxonomy = run["taxonomies"][0]
    assert taxonomy["name"] == "OWASP MASVS"
    assert taxonomy["guid"] == MASVS_SARIF_TAXONOMY_GUID
    assert len(taxonomy["taxa"]) == 24
    result = run["results"][0]
    assert result["ruleId"] == rule["id"]
    assert result["level"] == "error"
    assert "android-re-mcp/v1" in result["partialFingerprints"]
    assert result["properties"]["status"] == "lead"
    assert result["properties"]["maswe"] == ["MASWE-0063"]
    assert result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"].startswith("AndroidManifest")

    cdx = h.findings_report({"package": PKG, "format": "cyclonedx"})
    assert cdx["status"] == "ok"
    bom = cdx["output"]["report"]
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert bom["metadata"]["component"]["name"] == PKG
    standards = bom["definitions"]["standards"][0]
    assert standards["version"] == "2.1.0"
    assert len(standards["requirements"]) == 24
    assert len(bom["vulnerabilities"]) == 1
    vuln = bom["vulnerabilities"][0]
    assert vuln["affects"] == [{"ref": PKG}]
    props = {p["name"]: p["value"] for p in vuln["properties"]}
    assert props["android-re-mcp:masvs"] == "MASVS-RESILIENCE-4"
    assert props["android-re-mcp:maswe"] == "MASWE-0063"

    md = h.findings_report({"package": PKG, "format": "markdown"})
    assert md["status"] == "ok"
    text = md["output"]["report"]
    assert "# Findings report" in text and "Application is debuggable" in text
    assert "MASVS-RESILIENCE-4" in text

    out_file = tmp_path / "report.sarif"
    written = h.findings_report({"package": PKG, "format": "sarif",
                                 "output_path": str(out_file)})
    assert written["status"] == "ok" and written["output"]["written"] is True
    assert written["output"]["output_path"] == str(out_file)
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"
    assert h.findings_report({"package": "com.example.none"})["output"]["finding_count"] == 0
