"""Regression tests for the F-09 review findings (2026-12-03).

Four resource-tool edge cases, each verified separately:

1. resource_table_list: types filtered out by type_name used to be kept
   as empty husks with truncated=True (live-verified on a real APK: with
   type_name="string", the untouched anim type read 0/37 entries,
   truncated=True). Filtered types are now excluded, and the flag is
   only computed on what was actually collected.
2. `or`-coalescing: limit=0 / resolve_depth=0 turned into the defaults
   (200 / 1). Explicit 0 now behaves as documented (1-entry floor for
   limit; depth 0 = do not follow refs).
3. resolve_depth never recursed (depth only gated a single level).
4. resource_xref stopped at 500 matches and reported that total as
   exact; the cap is now reported (total_is_lower_bound + note).

The androguard-dependent tests run against a stubbed ARSC object — the
real-pipeline paths are covered by the REAL-gated tests in
test_mt_adopt.py.
"""

import stat

import pytest

from android_re_mcp.handlers import apkops as apkops_mod
from android_re_mcp.handlers.apkops import ApkOpsHandler, _coerce_int


# ── _coerce_int semantics (the `or default` fix) ──────────────────────────

def test_coerce_int_explicit_zero_is_not_the_default():
    assert _coerce_int(0, 200, lo=1, hi=2000) == 1      # clamped to the floor
    assert _coerce_int(0, 1, lo=0, hi=5) == 0           # 0 is honored
    assert _coerce_int(None, 200, lo=1, hi=2000) == 200
    assert _coerce_int("abc", 200, lo=1, hi=2000) == 200  # junk → default
    assert _coerce_int("7", 200, lo=1, hi=2000) == 7
    assert _coerce_int(9999, 200, lo=1, hi=2000) == 2000
    assert _coerce_int(-3, 1, lo=0, hi=5) == 0


# ── aapt2-driven table-list tests (fake aapt2, real parsing) ──────────────

_AAPT2_OUT = """\
Binary APK
Package name=com.example.app id=7f
  type anim id=01 entryCount=2
    resource 0x7f010000 anim/fade
    resource 0x7f010001 anim/slide
  type string id=08 entryCount=3
    resource 0x7f080000 string/one
    resource 0x7f080001 string/two
    resource 0x7f080002 string/three
"""


@pytest.fixture()
def fake_aapt2(tmp_path, monkeypatch):
    """A stub aapt2 that prints the captured aapt2 dump resources shape."""
    stub = tmp_path / "bin" / "aapt2"
    stub.parent.mkdir()
    stub.write_text("#!/bin/sh\ncat <<'OUT'\n" + _AAPT2_OUT + "OUT\n")
    stub.chmod(stat.S_IRWXU)
    monkeypatch.setattr(ApkOpsHandler, "_find_aapt2",
                        staticmethod(lambda *a: str(stub)))
    return stub


def test_table_list_filter_excludes_other_types(fake_aapt2, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04stub")
    out = ApkOpsHandler().resource_table_list(
        {"apk_path": str(apk), "type_name": "string"})["output"]
    pkg = out["packages"][0]
    names = [t["name"] for t in pkg["types"]]
    assert names == ["string"], names
    strings = pkg["types"][0]
    assert len(strings["entries"]) == 3
    assert strings["truncated"] is False


def test_table_list_unfiltered_keeps_all_types_and_flags(fake_aapt2, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04stub")
    out = ApkOpsHandler().resource_table_list({"apk_path": str(apk)})["output"]
    pkg = out["packages"][0]
    anim = next(t for t in pkg["types"] if t["name"] == "anim")
    strings = next(t for t in pkg["types"] if t["name"] == "string")
    assert len(anim["entries"]) == 2 and anim["truncated"] is False
    assert len(strings["entries"]) == 3 and strings["truncated"] is False


def test_table_list_limit_zero_is_the_floor_not_the_default(fake_aapt2, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04stub")
    out = ApkOpsHandler().resource_table_list(
        {"apk_path": str(apk), "limit": 0})["output"]
    strings = out["packages"][0]["types"][0]
    assert len(strings["entries"]) == 1  # limit clamps to 1, not 200
    assert strings["truncated"] is True  # 1 of 3 shown


def test_table_list_truncation_flag_is_real(fake_aapt2, tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04stub")
    out = ApkOpsHandler().resource_table_list(
        {"apk_path": str(apk), "type_name": "string", "limit": 2})["output"]
    strings = out["packages"][0]["types"][0]
    assert len(strings["entries"]) == 2
    assert strings["truncated"] is True


# ── resolve_depth (stubbed ARSC) ──────────────────────────────────────────

class _FakeArsc:
    """Enough of ARSCParser: A → B → C ref chain plus an E → F → E cycle."""

    def __init__(self):
        self.res = {
            0x7F000001: [(0, "@string/b")],
            0x7F000002: [(0, "@string/c")],
            0x7F000003: [(0, "plain value")],
            0x7F000004: [(0, "@string/f")],  # E → F → E cycle
            0x7F000005: [(0, "@string/e")],
        }
        self.keys = {("string", "a"): 0x7F000001, ("string", "b"): 0x7F000002,
                     ("string", "c"): 0x7F000003, ("string", "e"): 0x7F000004,
                     ("string", "f"): 0x7F000005}

    def get_packages_names(self):
        return ["com.example.app"]

    def get_res_id_by_key(self, _pkg, rtype, key):
        return self.keys.get((rtype, key))

    def get_resolved_res_configs(self, rid, config_codes=None):
        return list(self.res.get(rid, []))


@pytest.fixture()
def fake_arsc(monkeypatch):
    h = ApkOpsHandler()
    monkeypatch.setattr(ApkOpsHandler, "_arsc", lambda self, path: _FakeArsc())
    import contextlib

    @contextlib.contextmanager
    def _noop():
        yield
    monkeypatch.setattr(ApkOpsHandler, "_quiet_androguard", staticmethod(_noop))
    monkeypatch.setattr(ApkOpsHandler, "_config_name",
                        staticmethod(lambda c: "default"))
    return h


def _apk_file(tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK\x03\x04stub")
    return str(apk)


def test_resolve_depth_zero_disables_following(fake_arsc, tmp_path):
    out = fake_arsc.resource_read(
        {"apk_path": _apk_file(tmp_path), "ids": ["string/a"],
         "resolve_depth": 0})["output"]
    r = out["results"][0]
    assert r["ok"] is True
    assert r["references"] == []
    assert r["variants"][0]["value"] == "@string/b"


def test_resolve_depth_one_stops_after_first_level(fake_arsc, tmp_path):
    out = fake_arsc.resource_read(
        {"apk_path": _apk_file(tmp_path), "ids": ["string/a"],
         "resolve_depth": 1})["output"]
    refs = out["results"][0]["references"]
    assert len(refs) == 1
    assert refs[0]["ref"] == "@string/b"
    assert refs[0]["variants"][0]["value"] == "@string/c"
    # depth 1 must NOT resolve the second hop (b → c's own ref... c is a
    # plain value, but the FIRST ref's inner value b→c was one hop; the
    # second hop would need depth 2)


def test_resolve_depth_two_recurses(fake_arsc, tmp_path):
    out = fake_arsc.resource_read(
        {"apk_path": _apk_file(tmp_path), "ids": ["string/a"],
         "resolve_depth": 2})["output"]
    refs = out["results"][0]["references"]
    assert len(refs) == 2, refs
    assert refs[0]["ref"] == "@string/b"
    assert refs[1]["ref"] == "@string/c"
    assert refs[1]["variants"][0]["value"] == "plain value"


def test_resolve_depth_cycle_guard_terminates(fake_arsc, tmp_path):
    out = fake_arsc.resource_read(
        {"apk_path": _apk_file(tmp_path), "ids": ["string/e"],
         "resolve_depth": 5})["output"]
    refs = out["results"][0]["references"]
    # E → F, then F's @string/e resolves back to the already-seen E and
    # stops: exactly one hop, no infinite loop
    assert len(refs) == 1
    assert refs[0]["ref"] == "@string/f"


# ── resource_xref's 500-cap honesty ───────────────────────────────────────

def test_resource_xref_cap_is_reported_as_a_lower_bound(tmp_path, monkeypatch):
    """501 matching smali files: the walk stops at 500 and must say the
    total is a lower bound, not pretend 500 (or 200) is exact."""
    smali = tmp_path / "dec" / "smali"
    smali.mkdir(parents=True)
    for i in range(501):
        (smali / f"F{i}.smali").write_text("const v0, 0x7f13010b\n")
    monkeypatch.setattr(apkops_mod, "cap_items",
                        lambda items, hint: (items[:200],
                                             {"total": len(items),
                                              "shown": min(200, len(items)),
                                              "truncated": len(items) > 200,
                                              "hint": hint}))
    out = ApkOpsHandler().resource_xref({
        "resource_id": "0x7f13010b", "smali_dir": str(tmp_path / "dec")})["output"]
    assert out["total"] == 500
    assert out.get("total_is_lower_bound") is True
    assert "cap" in out.get("note", "")
    assert out.get("truncated") is True


def test_resource_xref_under_cap_has_no_lower_bound_note(tmp_path, monkeypatch):
    smali = tmp_path / "dec" / "smali"
    smali.mkdir(parents=True)
    (smali / "F.smali").write_text("const v0, 0x7f13010b\n")
    monkeypatch.setattr(apkops_mod, "cap_items",
                        lambda items, hint: (items, {"total": len(items),
                                                     "shown": len(items),
                                                     "truncated": False,
                                                     "hint": hint}))
    out = ApkOpsHandler().resource_xref({
        "resource_id": "0x7f13010b", "smali_dir": str(tmp_path / "dec")})["output"]
    assert out["total"] == 1
    assert "total_is_lower_bound" not in out
    assert "note" not in out
