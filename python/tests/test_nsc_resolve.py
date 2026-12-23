"""The network security config in force is the file the manifest names.

nsc_resolve.apk (fixtures/nsc_resolve_PROVENANCE.md) carries the declared
config and a second, unreferenced one that a first-match scan meets first.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import sweep
from android_re_mcp.handlers.static import StaticHandler

APK_PATH = Path(__file__).parent / "fixtures" / "nsc_resolve.apk"
DECLARED = "res/xml/network_security_config.xml"


def test_the_sweep_reads_the_declared_config_not_the_first_one_in_res():
    pytest.importorskip("androguard")
    out = sweep._manifest_extras(str(APK_PATH))["output"]
    assert out["nsc_entry"] == DECLARED and out["nsc_source"] == "resources"
    nsc = out["network_security_config"]
    assert nsc["cleartext_base"] is False and nsc["allows_user_ca"] is True
    assert nsc["expired_pins"] == [{"domains": ["api.example.com"], "expiration": "2020-01-01"}]


def test_manifest_parse_include_nsc_summarizes_the_declared_config():
    pytest.importorskip("androguard")
    result = StaticHandler().manifest_parse({"apk_path": str(APK_PATH), "include_nsc": True})
    assert result["status"] == "ok", result
    nsc = result["output"]["nsc"]
    assert (nsc["declared"], nsc["entry"], nsc["source"]) == (True, DECLARED, "resources")
    assert nsc["reference"] == result["output"]["network_security_config"]
    summary = nsc["summary"]
    assert summary["cleartext_domains"] == [["legacy.example.com"]]
    assert summary["debug_overrides_user_ca"] is True
    assert summary["pin_sets"] == [{"domains": ["api.example.com"], "expiration": "2020-01-01",
                                    "pin_count": 2}]


def test_without_include_nsc_manifest_parse_does_not_read_resources():
    pytest.importorskip("androguard")
    result = StaticHandler().manifest_parse({"apk_path": str(APK_PATH)})
    assert "nsc" not in result["output"]


def test_an_unresolvable_reference_falls_back_to_the_scan_and_says_so(tmp_path, monkeypatch):
    pytest.importorskip("androguard")
    from androguard.core.apk import APK
    monkeypatch.setattr(sweep, "_resolved_xml_entry", lambda apk, raw: None)
    nsc = sweep.load_network_security_config(APK(str(APK_PATH)), str(APK_PATH))
    assert nsc["source"] == "scan" and nsc["entry"] == "res/xml/a.xml"
    assert "did not resolve" in nsc["note"]


def test_a_declared_config_missing_from_the_apk_is_a_note(tmp_path):
    pytest.importorskip("androguard")
    from androguard.core.apk import APK
    stripped = tmp_path / "stripped.apk"
    with zipfile.ZipFile(APK_PATH) as src, zipfile.ZipFile(stripped, "w") as dst:
        for info in src.infolist():
            if info.filename.startswith("res/xml/"):
                continue
            dst.writestr(info, src.read(info))
    nsc = sweep.load_network_security_config(APK(str(stripped)), str(stripped))
    assert nsc["declared"] is True and nsc["summary"] is None
    assert nsc["note"] == "declared network security config was not found or could not be parsed"


@pytest.mark.parametrize("key", ["include_nsc", "categorize_permissions"])
def test_the_guard_wants_booleans(key):
    with pytest.raises(guard.GuardError):
        guard.validate("manifest_parse", {"apk_path": str(APK_PATH), key: "yes"})
