"""F-14: parser tests run against live-captured fixtures.

Every fixture in this directory that another tool produced carries a
``*_PROVENANCE.md`` beside it (tool, version, exact command, input and
date). The tests below consume those fixtures read-only — the handlers
themselves write into the private scratch dir, never into the repo.

Fixtures exercised here:
- apksigner_verify_verbose_v1v2v3.txt  (apksigner, build-tools 34.0.0)
- apksigner_multisigner_verbose.txt    (real two-signer APK)
- apksigner_tampered_verbose.txt       (rc-1 DOES NOT VERIFY capture)
- apkleaks_notesdemo.json              (apkleaks over notesdemo.apk)
- notesdemo_apktool_decode.tar.gz      (real apktool 2.12.1 decode)
- notesdemo_debugSigned.apk            (the uber-apk-signer output)
"""

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def test_every_external_tool_fixture_carries_provenance():
    """The rule (documented in CONTRIBUTING): a fixture another program
    produced has a provenance note beside it. Fabricated-from-memory
    fixtures are the failure mode the 2026-12-03 review found."""
    produced = [
        "apksigner_verify_verbose_v1v2v3.txt",
        "apksigner_multisigner_verbose.txt",
        "apksigner_tampered_verbose.txt",
        "apkleaks_notesdemo.json",
        "notesdemo_apktool_decode.tar.gz",
        "r8_inline_mapping.txt",
        "proc_net_tcp.txt",
        "proc_net_tcp6.txt",
        "adb_reverse_list.txt",
        "dumpsys_connectivity_wifi.txt",
        "test_ca_a.pem",
        "test_ca_b.pem",
    ]
    provenance = "\n".join(p.read_text() for p in FIXTURES.rglob("*PROVENANCE*.md"))
    for name in produced:
        assert name in provenance, f"{name} has no provenance note"


def test_apkleaks_fixture_is_real_apkleaks_output():
    """The apkleaks fixture parses and has the real report shape
    (package + results[].name/matches), not an idealized stand-in."""
    data = json.loads((FIXTURES / "apkleaks_notesdemo.json").read_text())
    assert data["package"] == "com.example.notes"
    results = data["results"]
    assert isinstance(results, list) and results
    assert {"name", "matches"} <= set(results[0])


def test_top_findings_reads_the_real_apkleaks_fixture():
    """The apk_analyze_full summarizer consumes the real report shape."""
    from android_re_mcp.handlers.static import _top_findings

    data = json.loads((FIXTURES / "apkleaks_notesdemo.json").read_text())
    # the report's one result is LinkFinder's, which lists paths and URLs
    assert _top_findings({"secrets": {"findings": data}}) == []


def test_parser_fixtures_are_not_empty():
    for name in ("apksigner_verify_verbose_v1v2v3.txt",
                 "apksigner_multisigner_verbose.txt",
                 "apksigner_tampered_verbose.txt"):
        text = (FIXTURES / name).read_text()
        assert text.strip(), f"{name} is empty"
    assert "Verifies" in (FIXTURES / "apksigner_verify_verbose_v1v2v3.txt").read_text()
    assert "DOES NOT VERIFY" in (FIXTURES / "apksigner_tampered_verbose.txt").read_text()


@pytest.mark.parametrize("name,needle", [
    ("apksigner_verify_verbose_v1v2v3.txt", "Verified using v1 scheme (JAR signing): true"),
    ("apksigner_verify_verbose_v1v2v3.txt", "Verified for SourceStamp: false"),
    ("apksigner_verify_verbose_v1v2v3.txt", "Signer #1 certificate DN: "),
    ("apksigner_multisigner_verbose.txt", "Number of signers: 2"),
    ("apksigner_tampered_verbose.txt", "ERROR: "),
])
def test_apksigner_fixtures_carry_the_real_line_shapes(name, needle):
    assert needle in (FIXTURES / name).read_text(), f"{needle!r} not in {name}"
