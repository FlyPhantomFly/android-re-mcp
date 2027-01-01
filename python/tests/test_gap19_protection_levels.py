"""GAP-19: an exported component guarded by a normal, dangerous or undefined permission is not protected."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from android_re_mcp.handlers import sweep as sweep_mod
from android_re_mcp.handlers.sweep import SweepHandler, _manifest_extras

FIXTURES = Path(__file__).parent / "fixtures"
APK = FIXTURES / "protection_levels.apk"
LEVELS = FIXTURES / "platform_permission_levels.txt"


def _androguard_or_skip():
    from android_re_mcp.handlers.static import _load_androguard

    if _load_androguard() is None:
        pytest.skip("androguard is not installed in this environment")


@pytest.fixture(scope="module")
def components():
    _androguard_or_skip()
    result = _manifest_extras(str(APK))
    assert result["status"] == "ok", result
    return {c["name"].removeprefix("t.prot."): c for c in result["output"]["components"]}, result["output"]


@pytest.fixture(scope="module")
def sweep_findings():
    _androguard_or_skip()
    out = SweepHandler().vuln_sweep({"apk_path": str(APK)})
    # "degraded" only means an optional scanner (apkleaks, …) is missing, as on CI's .[dev]-only runner;
    # the exported-component findings do not depend on it.
    assert out["status"] in ("ok", "degraded"), out
    return {f["title"].rsplit(": t.prot.", 1)[-1]: f for f in out["output"]["findings"]
            if "xported" in f["title"]}


def _guard(component: dict, permission: str) -> dict:
    return next(g for g in component["permission_guards"] if g["permission"] == permission)


def test_own_permission_definitions_are_read_with_their_levels(components):
    _, output = components
    defs = {d["name"]: d for d in output["permission_definitions"]}
    assert defs["t.prot.SIG"]["protection_level"] == "signature"
    assert defs["t.prot.PRIV"]["protection_level"] == "signature|privileged"
    assert defs["t.prot.NORMAL"]["protection_level"] == "normal"
    assert defs["t.prot.DANGER"]["protection_level"] == "dangerous"
    # no protectionLevel attribute: Android reads it as normal
    assert defs["t.prot.IMPLICIT"]["protection_level"] == "normal"


def test_a_signature_permission_protects(components, sweep_findings):
    comps, _ = components
    for name, perm in (("SigActivity", "t.prot.SIG"), ("PrivActivity", "t.prot.PRIV")):
        assert comps[name]["protected"] is True
        assert _guard(comps[name], perm)["guard"] == "strong"
        assert name not in sweep_findings


@pytest.mark.parametrize("name,perm,level", [
    ("NormalActivity", "t.prot.NORMAL", "normal"),
    ("DangerActivity", "t.prot.DANGER", "dangerous"),
    ("ImplicitLevelActivity", "t.prot.IMPLICIT", "normal"),
])
def test_a_normal_or_dangerous_own_permission_is_a_low_finding(components, sweep_findings, name, perm, level):
    comps, _ = components
    assert comps[name]["protected"] is False
    guard = _guard(comps[name], perm)
    assert guard == {"permission": perm, "source": "apk", "protection_level": level, "guard": "weak"}
    finding = sweep_findings[name]
    assert finding["severity"] == "low"
    assert f"a {level} permission ({perm})" in finding["title"]
    assert "MASWE-0018" in finding["maswe"]


def test_an_undefined_permission_in_the_apps_namespace_is_as_open_as_none(components, sweep_findings):
    comps, _ = components
    comp = comps["UndefinedActivity"]
    assert comp["protected"] is False
    assert _guard(comp, "t.prot.UNDEFINED")["guard"] == "undefined"
    finding = sweep_findings["UndefinedActivity"]
    assert finding["severity"] == "medium"
    assert "undefined permission (t.prot.UNDEFINED)" in finding["title"]


def test_another_packages_permission_is_unknown_and_not_flagged(components, sweep_findings):
    comps, _ = components
    comp = comps["OtherAppActivity"]
    guard = _guard(comp, "com.other.vendor.permission.USE")
    assert guard["guard"] == "unknown" and guard["source"] == "other" and guard["note"]
    assert comp["protected"] is True
    assert "OtherAppActivity" not in sweep_findings


def test_platform_signature_permission_protects_and_platform_normal_one_does_not(components, sweep_findings):
    comps, _ = components
    job = comps["JobSvc"]
    assert _guard(job, "android.permission.BIND_JOB_SERVICE")["guard"] == "strong"
    assert job["protected"] is True and "JobSvc" not in sweep_findings
    boot = comps["BootReceiver"]
    guard = _guard(boot, "android.permission.RECEIVE_BOOT_COMPLETED")
    assert guard["guard"] == "weak" and guard["protection_level"] == "normal"
    assert sweep_findings["BootReceiver"]["severity"] == "low"


def test_provider_directions_carry_the_level_of_their_own_guard(components, sweep_findings):
    comps, _ = components
    weak = comps["WeakReadProvider"]
    assert weak["protected"] is False and weak["open_directions"] == []
    assert weak["weak_directions"] == [{"direction": "read", "permission": "t.prot.NORMAL",
                                        "guard": "weak", "protection_level": "normal"}]
    assert sweep_findings["WeakReadProvider"]["severity"] == "low"
    assert "read guarded by a normal permission" in sweep_findings["WeakReadProvider"]["title"]

    undefined = comps["UndefinedWriteProvider"]
    assert [w["direction"] for w in undefined["weak_directions"]] == ["write"]
    assert sweep_findings["UndefinedWriteProvider"]["severity"] == "medium"

    assert comps["StrongProvider"]["protected"] is True
    assert "StrongProvider" not in sweep_findings


def test_exported_components_details_count_each_kind(components):
    _androguard_or_skip()
    handler = SweepHandler()
    _, output = components
    ctx = {"package": "t.prot", "apk_path": str(APK), "sha256": "0" * 64,
           "outputs": {"manifest_extras": output}, "stages": {"manifest_extras": {"status": "ok"}}}
    handler._stage_ok = lambda ctx, name: True  # type: ignore[method-assign]
    details = handler._eval_exported_components(ctx)["details"]
    assert details["exported_weak_guard"] == 5
    assert details["exported_undefined_guard"] == 2
    assert details["exported_unprotected"] == 0
    # Sig, Priv, JobSvc, StrongProvider, OtherAppActivity (unknown)
    assert details["exported_protected"] == 5
    assert details["exported_unknown_guard"] == 1


@pytest.mark.parametrize("raw,text,strength", [
    ("0x00000002", "signature", "strong"),
    ("0x00000003", "signatureOrSystem", "strong"),
    ("0x00000004", "internal", "strong"),
    ("0x08000002", "signature|knownSigner", "strong"),
    ("0x00000012", "signature|privileged", "strong"),
    ("0x00000000", "normal", "weak"),
    ("0x00001001", "dangerous|instant", "weak"),
    (None, "normal", "weak"),
    ("signature|privileged", "signature|privileged", "strong"),
    ("normal", "normal", "weak"),
])
def test_protection_level_values_and_names(raw, text, strength):
    value = sweep_mod._protection_value(raw)
    assert sweep_mod._protection_text(value) == text
    assert sweep_mod._protection_strength(value) == strength


def test_unreadable_protection_level_is_unknown():
    assert sweep_mod._protection_value("@string/nope") is None
    assert sweep_mod._protection_strength(None) == "unknown"


def _device_levels() -> dict[str, tuple[str, str]]:
    levels: dict[str, tuple[str, str]] = {}
    name = package = None
    for line in LEVELS.read_text().splitlines():
        line = line.strip()
        if m := re.match(r"\+ permission:(.*)", line):
            name, package = m.group(1), None
        elif line.startswith("package:"):
            package = line[len("package:"):]
        elif line.startswith("protectionLevel:") and name:
            levels[name] = (package or "", line[len("protectionLevel:"):])
    return levels


def test_platform_tables_match_the_device_capture():
    levels = _device_levels()
    for perm in sweep_mod._PLATFORM_STRONG:
        base = levels[perm][1].split("|")[0]
        assert base in ("signature", "signatureOrSystem", "internal"), (perm, levels[perm])
        assert "appop" not in levels[perm][1].split("|"), perm
    for perm, level in sweep_mod._PLATFORM_WEAK.items():
        assert levels[perm][1].split("|")[0] == level, (perm, levels[perm])
    binds = {p: v for p, v in levels.items() if p.startswith("android.permission.BIND_") and v[0] == "android"}
    assert len(binds) == 101
    assert all(v[1].split("|")[0] == "signature" for v in binds.values())
