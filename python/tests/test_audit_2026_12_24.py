"""Regression tests for the 2026-12-24 audit findings (F-01 … F-17).

Each test fails on the code as it was before that audit's fixes. The
manifest and native fixtures are real build artifacts, not hand-written
bytes — see fixtures/audit_fixtures_PROVENANCE.md.
"""

from __future__ import annotations

import json
import re
import queue
import zipfile
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
COMPONENTS_APK = FIXTURES / "exported_components.apk"
COMPONENTS_BASE_APK = FIXTURES / "exported_components_base.apk"
VARIANT_PCS_SO = FIXTURES / "libvariant_pcs.so"


def _androguard_or_skip():
    from android_re_mcp.handlers.static import _load_androguard

    if _load_androguard() is None:
        pytest.skip("androguard is not installed in this environment")


# ── F-01: a long URL must not lose the whole sweep ────────────────────────

def test_f01_a_title_longer_than_the_store_limit_is_elided_not_raised():
    """_finding elides; before, normalize_finding raised and killed the sweep."""
    from android_re_mcp.handlers import sweep as sweep_mod

    handler = sweep_mod.SweepHandler()
    ctx = {"package": "com.example", "apk_path": "/tmp/x.apk", "sha256": "0" * 64}
    long_url = "http://example.com/" + "a" * 600

    finding = handler._finding(
        ctx,
        title=f"Hardcoded cleartext HTTP URL: {long_url}",
        description=f"An http:// URL is present in the app: {long_url}",
        severity="low",
        confidence="medium",
    )

    assert len(finding["title"]) <= 300
    # the cut is marked, and a hash of the whole value follows it (the title is the finding's identity)
    assert re.search(r"… #[0-9a-f]{8}$", finding["title"]), finding["title"]
    # The full value is still recoverable: only the label was shortened.
    assert long_url in finding["description"]


def test_f01_one_check_that_raises_does_not_discard_the_other_findings(monkeypatch):
    """A raising _eval_* degrades to state=error; every other check still reports."""
    from android_re_mcp.handlers import sweep as sweep_mod

    def boom(_self, _ctx):
        raise ValueError("'title' is too long (limit 300 characters)")

    monkeypatch.setattr(sweep_mod.SweepHandler, "_eval_cleartext_urls", boom,
                        raising=True)

    result = sweep_mod.SweepHandler().vuln_sweep({"apk_path": str(COMPONENTS_APK)})

    # Before the fix the exception escaped vuln_sweep as reason=tool_exception
    # and no check reported at all. "degraded" is a legitimate answer here and
    # says nothing about this finding: it is what the sweep says when an
    # external tool such as apkleaks is not installed, which is the case on CI.
    assert result["status"] in ("ok", "degraded"), result
    assert result.get("reason") != "tool_exception", result
    checks = result["output"]["checks"]
    assert checks["cleartext_urls"]["state"] == "error"
    assert "ValueError" in checks["cleartext_urls"]["reason"]
    assert any(entry["state"] != "error" for cid, entry in checks.items()
               if cid != "cleartext_urls"), "only the raising check may be lost"


def test_f01_long_url_sweep_reports_findings_and_an_error_state(tmp_path):
    """End to end: the sweep answers ok, naming the failed check, keeping findings."""
    from android_re_mcp.handlers import sweep as sweep_mod

    handler = sweep_mod.SweepHandler()
    ctx = {"package": "com.example", "apk_path": str(tmp_path / "x.apk"),
           "sha256": "0" * 64,
           "outputs": {"find_urls": {"all_urls": ["http://example.com/" + "b" * 600]}},
           "stages": {"find_urls": {"status": "ok"},
                      "framework_strings": {"status": "ok"}}}
    out = handler._eval_cleartext_urls(ctx)
    assert out["findings"], "a long cleartext URL must still produce its finding"
    assert len(out["findings"][0]["title"]) <= 300


# ── F-02: a recorded sweep must not undo an analyst's triage ──────────────

def test_f02_recorded_sweep_keeps_an_analysts_triage(tmp_path, monkeypatch):
    from android_re_mcp.handlers import findings as findings_mod

    monkeypatch.setattr(findings_mod, "_store_path",
                        lambda package: tmp_path / f"{package}.json")
    handler = findings_mod.FindingsHandler()
    payload = {
        "package": "com.example",
        "title": "Unprotected exported activity: com.example.Main",
        "severity": "medium",
        "status": "lead",
        "description": "the sweep's own words",
    }

    first = handler.findings_add(dict(payload), preserve_triage=True)
    assert first["status"] == "ok"
    finding_id = first["output"]["finding_id"]

    judged = handler.findings_update({
        "package": "com.example", "finding_id": finding_id,
        "status": "dismissed", "severity": "info",
        "description": "reviewed: the activity validates its caller",
    })
    assert judged["status"] == "ok"
    assert judged["output"]["finding"]["triaged"] is True

    # The same sweep runs again and re-reports the same finding.
    again = handler.findings_add(dict(payload), preserve_triage=True)
    assert again["status"] == "ok"
    stored = json.loads((tmp_path / "com.example.json").read_text())["findings"][0]
    assert stored["status"] == "dismissed", "the analyst's status was overwritten"
    assert stored["severity"] == "info", "the analyst's severity was overwritten"
    assert stored["description"].startswith("reviewed:")


def test_f02_a_hand_added_finding_is_still_overwritten_without_the_flag(tmp_path, monkeypatch):
    """preserve_triage is opt-in: findings_add by hand keeps its old behaviour."""
    from android_re_mcp.handlers import findings as findings_mod

    monkeypatch.setattr(findings_mod, "_store_path",
                        lambda package: tmp_path / f"{package}.json")
    handler = findings_mod.FindingsHandler()
    payload = {"package": "com.example", "title": "A finding", "severity": "medium"}
    created = handler.findings_add(dict(payload))
    handler.findings_update({"package": "com.example",
                             "finding_id": created["output"]["finding_id"],
                             "severity": "info"})
    handler.findings_add({**payload, "severity": "high"})
    stored = json.loads((tmp_path / "com.example.json").read_text())["findings"][0]
    assert stored["severity"] == "high"


# ── F-03: <uses-permission-sdk-23> must be visible ────────────────────────

def test_f03_manifest_parse_reports_a_uses_permission_sdk_23():
    _androguard_or_skip()
    from android_re_mcp.handlers.static import StaticHandler

    out = StaticHandler().manifest_parse({"apk_path": str(COMPONENTS_APK)})
    assert out["status"] == "ok", out
    perms = out["output"]["permissions"]
    assert "android.permission.READ_SMS" in perms
    assert "android.permission.READ_SMS" in out["output"]["dangerous_permissions"]
    assert out["output"]["permissions_sdk23"] == ["android.permission.READ_SMS"]


def test_f03_sdk23_helper_reads_the_tag_off_binary_axml():
    _androguard_or_skip()
    from android_re_mcp.handlers.static import _load_androguard, sdk23_permissions

    APK = _load_androguard()[0]
    assert sdk23_permissions(APK(str(COMPONENTS_APK))) == ["android.permission.READ_SMS"]


# ── F-04: a provider guarded in one direction only ────────────────────────

def test_f04_provider_with_only_readpermission_is_reported_as_write_open():
    _androguard_or_skip()
    from android_re_mcp.handlers.sweep import _manifest_extras

    extras = _manifest_extras(str(COMPONENTS_APK))
    assert extras["status"] == "ok", extras
    by_name = {c["name"].rsplit(".", 1)[-1]: c for c in extras["output"]["components"]}

    read_only = by_name["ReadOnlyGuard"]
    assert read_only["protected"] is False, "readPermission alone is not protection"
    assert read_only["open_directions"] == ["write"]

    # The controls either side must keep their verdicts.
    assert by_name["NoGuard"]["protected"] is False
    assert sorted(by_name["NoGuard"]["open_directions"]) == ["read", "write"]
    assert by_name["FullGuard"]["protected"] is True
    assert by_name["FullGuard"]["open_directions"] == []


def test_f04_the_finding_names_the_open_direction():
    _androguard_or_skip()
    from android_re_mcp.handlers.sweep import SweepHandler, _manifest_extras

    extras = _manifest_extras(str(COMPONENTS_APK))
    handler = SweepHandler()
    ctx = {"package": "t.man", "apk_path": str(COMPONENTS_APK), "sha256": "0" * 64,
           "outputs": {"manifest_extras": extras["output"]},
           "stages": {"manifest_extras": {"status": "ok"}}}
    result = handler._eval_exported_components(ctx)
    titles = [f["title"] for f in result["findings"]]
    assert any("ReadOnlyGuard" in t and "write" in t for t in titles), titles


# ── F-05: apk_diff must see implicitly exported components ────────────────

def test_f05_apk_diff_sees_a_newly_added_implicitly_exported_activity():
    _androguard_or_skip()
    from android_re_mcp.handlers.apkdiff import ApkDiffHandler

    result = ApkDiffHandler().apk_diff({"old_path": str(COMPONENTS_BASE_APK),
                                        "new_path": str(COMPONENTS_APK)})
    assert result["status"] == "ok", result
    added = result["output"]["exported_components"]["added"]
    assert any("Implicit" in entry for entry in added), added


def test_f05_manifest_facts_marks_the_implicit_activity_exported():
    _androguard_or_skip()
    from android_re_mcp.handlers.apkdiff import _manifest_facts

    facts = _manifest_facts(str(COMPONENTS_APK))
    assert facts is not None
    assert any("Implicit" in entry for entry in facts["exported_components"])
    # F-03 again, through the diff's own reader.
    assert "android.permission.READ_SMS" in facts["permissions"]


# ── F-06: readelf column shifts and IFUNC ─────────────────────────────────

def test_f06_variant_pcs_symbol_keeps_its_name_and_ifunc_is_not_dropped():
    from android_re_mcp.handlers.native import NativeHandler

    result = NativeHandler().native_exports({"so_path": str(VARIANT_PCS_SO)})
    assert result["status"] == "ok", result
    exports = result["output"]["exports"][VARIANT_PCS_SO.name]
    by_name = {e["name"]: e for e in exports}
    assert "vecfn" in by_name, f"vector-PCS symbol lost: {sorted(by_name)}"
    assert "ifn" in by_name, f"IFUNC symbol dropped: {sorted(by_name)}"
    assert "plain" in by_name
    assert by_name["ifn"]["type"] == "IFUNC"
    assert "11" not in by_name, "the Ndx number was read as a symbol name"


def test_f06_both_parsers_agree_on_the_same_library():
    """readelf and the pure-ELF fallback must not disagree about a symbol."""
    import subprocess

    from android_re_mcp.handlers.native import NativeHandler

    handler = NativeHandler()
    elf_names = {e["name"] for e in handler._parse_elf_exports(VARIANT_PCS_SO)}
    assert {"vecfn", "ifn", "plain"} <= elf_names, elf_names

    import shutil

    if shutil.which("readelf") is None:  # macOS and Windows runners have no GNU readelf
        return
    proc = subprocess.run(["readelf", "--dyn-syms", "--wide", str(VARIANT_PCS_SO)],
                          capture_output=True, text=True, check=False)
    if proc.returncode == 0 and proc.stdout:
        readelf_names = {e["name"] for e in handler._parse_readelf(proc.stdout)}
        assert {"vecfn", "ifn", "plain"} <= readelf_names, readelf_names


def test_f06_gnu_readelf_os_specific_type_is_folded_to_one_column():
    """The exact row GNU readelf 2.44 prints for an ifunc."""
    from android_re_mcp.handlers.native import NativeHandler

    row = ("     6: 0000000000001674    12 <OS specific>: 10 GLOBAL DEFAULT   11 ifn\n")
    parsed = NativeHandler()._parse_readelf(row)
    assert parsed == [{"name": "ifn", "type": "IFUNC", "size": "12", "bind": "GLOBAL"}]


def test_f06_llvm_readelf_variant_pcs_column_is_dropped():
    """The exact row llvm-readelf prints for a vector-PCS function."""
    from android_re_mcp.handlers.native import NativeHandler

    row = ("     4: 0000000000001660    20 FUNC    GLOBAL DEFAULT [VARIANT_PCS]   11 vecfn\n")
    parsed = NativeHandler()._parse_readelf(row)
    assert parsed == [{"name": "vecfn", "type": "FUNC", "size": "20", "bind": "GLOBAL"}]


# ── F-08: one damaged dex must not fail the whole APK ─────────────────────

def test_f08_analyze_code_skips_an_unparseable_dex(tmp_path):
    _androguard_or_skip()
    from android_re_mcp.handlers.static import StaticHandler

    good = (FIXTURES / "jni_fixture.dex").read_bytes()
    apk = tmp_path / "damaged.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", COMPONENTS_APK.read_bytes()[:0] or b"")
        zf.writestr("classes.dex", good)
        # A real dex header whose checksum no longer matches its body: the
        # packer trick androguard refuses the whole APK over.
        broken = bytearray(good)
        broken[40:44] = b"\xde\xad\xbe\xef"
        zf.writestr("classes2.dex", bytes(broken))

    result = StaticHandler().analyze_code({"apk_path": str(apk), "max_results": 5})
    assert result["status"] == "ok", result
    names = [s["name"] for s in result["output"].get("skipped", [])]
    assert "classes2.dex" in names, result["output"]
    assert "note" in result["output"]


# ── F-09: resource_read on an id the table does not hold ──────────────────

def test_f09_absent_resource_id_is_not_reported_ok():
    _androguard_or_skip()
    from android_re_mcp.handlers.apkops import ApkOpsHandler

    result = ApkOpsHandler().resource_read({"apk_path": str(COMPONENTS_APK),
                                            "ids": ["0x7f0effff"]})
    assert result["status"] == "ok"
    entry = result["output"]["results"][0]
    assert entry["ok"] is False, entry
    assert "no resource with this id" in entry["error"]


def test_f09_at_prefixed_reference_is_looked_up_like_the_bare_form():
    """resource_xref accepts "@string/name"; resource_read refused it."""
    from android_re_mcp.handlers.apkops import ApkOpsHandler

    asked: list[tuple] = []

    class FakeArsc:
        def get_res_id_by_key(self, package, rtype, key):
            asked.append((package, rtype, key))
            return 0x7F010001

    assert ApkOpsHandler._resolve_rid(FakeArsc(), "com.example",
                                      "@string/app_name") == 0x7F010001
    assert asked == [("com.example", "string", "app_name")], asked
    # the bare spelling must reach exactly the same lookup
    asked.clear()
    ApkOpsHandler._resolve_rid(FakeArsc(), "com.example", "string/app_name")
    assert asked == [("com.example", "string", "app_name")]


# ── F-10: elements must be grouped under their own window ─────────────────

def test_f10_a_window_with_no_nodes_does_not_shift_the_others():
    from android_re_mcp.handlers import device as device_mod

    xml = (
        '<hierarchy rotation="0">'
        '<window id="1" type="3" pkg="com.sys" title="Empty" layer="2"></window>'
        '<window id="2" type="1" pkg="com.app" title="Main" layer="1" focused="true">'
        '<node class="android.widget.Button" text="Pay" clickable="true"'
        ' bounds="[0,0][10,10]" package="com.app"/>'
        "</window></hierarchy>"
    )
    handler = device_mod.DeviceHandler()

    def fake_dump(_serial, tool, **_kwargs):
        parsed, tree = device_mod._parse_ui_xml(xml, tool)
        parsed["_tree"] = tree
        return parsed

    handler._dump_ui = fake_dump
    report = handler.adb_ui_dump({})["output"]["report"]

    lines = report.splitlines()
    window_two = next(i for i, line in enumerate(lines) if line.startswith("window 2"))
    window_one = next(i for i, line in enumerate(lines) if line.startswith("window 1"))
    pay = next(i for i, line in enumerate(lines) if '"Pay"' in line)
    assert pay > window_two, "the button belongs to window 2, not the system overlay"
    assert window_one < window_two
    # window 1 holds nothing, so no element line may sit between the headers.
    assert all('"' not in line for line in lines[window_one + 1:window_two])


# ── F-11: a misspelled argument must be refused, not ignored ──────────────

def test_f11_listed_schemas_are_closed_to_unknown_properties():
    from android_re_mcp import server as server_mod

    closed = open_ = 0
    for schema in server_mod.TOOL_SCHEMAS:
        listed = server_mod._listed_schema(schema, set())["inputSchema"]
        if listed.get("additionalProperties") is False:
            closed += 1
        elif any(k in listed for k in ("oneOf", "anyOf", "allOf", "$ref")):
            open_ += 1
        else:  # pragma: no cover — a schema that is neither closed nor composed
            raise AssertionError(f"{schema['name']} is open to unknown properties")
    assert closed > 100, f"only {closed} schemas were closed"


def test_f11_a_typo_in_an_argument_name_is_rejected():
    import jsonschema

    from android_re_mcp import server as server_mod

    schema = next(s for s in server_mod.TOOL_SCHEMAS if s["name"] == "dex_strings")
    listed = server_mod._listed_schema(schema, set())["inputSchema"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"apk_path": "/tmp/x.apk", "filterr": "secret"}, listed)
    # the correctly spelled argument still validates
    jsonschema.validate({"apk_path": "/tmp/x.apk"}, listed)


# ── F-12: a logcat buffer overflow must be reported ───────────────────────

def test_f12_dropped_logcat_lines_are_counted_in_the_read():
    from android_re_mcp.handlers.device import DeviceHandler

    handler = DeviceHandler()
    handler._logcat_queue = queue.Queue(maxsize=4)
    for index in range(4):
        handler._logcat_queue.put(f"L{index}")
    # what the reader thread does when the buffer is full
    handler._logcat_dropped += 7

    out = handler.adb_logcat_read({"lines": 10})["output"]
    assert out["count"] == 4
    assert out["dropped"] == 7
    assert "hint_dropped" in out


def test_f12_a_capture_with_no_drops_keeps_its_shape():
    from android_re_mcp.handlers.device import DeviceHandler

    handler = DeviceHandler()
    handler._logcat_queue.put("one")
    out = handler.adb_logcat_read({"lines": 10})["output"]
    assert out == {"lines": ["one"], "count": 1}


# ── F-13: dex_swap must refuse a file that is not a dex ───────────────────

def test_f13_dex_swap_refuses_a_non_dex_file(tmp_path):
    from android_re_mcp.handlers.dex import DexHandler

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", (FIXTURES / "jni_fixture.dex").read_bytes())
    not_a_dex = tmp_path / "payload.dex"
    not_a_dex.write_bytes(b"not a dex")

    result = DexHandler().dex_swap({"apk_path": str(apk), "dex_path": str(not_a_dex),
                                    "entry_name": "classes.dex",
                                    "output_apk": str(tmp_path / "out.apk")})
    assert result["status"] == "error", result
    assert result["reason"] == "not_a_dex"
    assert not (tmp_path / "out.apk").exists(), "a broken APK was written anyway"


def test_f13_dex_swap_still_accepts_a_real_dex(tmp_path):
    from android_re_mcp.handlers.dex import DexHandler

    dex_bytes = (FIXTURES / "jni_fixture.dex").read_bytes()
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("AndroidManifest.xml", b"stub")
    swap_in = tmp_path / "patched.dex"
    swap_in.write_bytes(dex_bytes)

    result = DexHandler().dex_swap({"apk_path": str(apk), "dex_path": str(swap_in),
                                    "entry_name": "classes.dex",
                                    "output_apk": str(tmp_path / "out.apk")})
    assert result["status"] == "ok", result
    assert (tmp_path / "out.apk").is_file()


# ── F-14: duplicate-named zip entries must not vanish silently ────────────

def test_f14_zip_update_reports_collapsed_duplicate_entries(tmp_path):
    from android_re_mcp.handlers.apkops import ApkOpsHandler

    source = tmp_path / "dup.zip"
    with zipfile.ZipFile(source, "w") as zf:
        zf.writestr("a.txt", "one")
        zf.writestr("a.txt", "two")
        zf.writestr("b.txt", "b")

    result = ApkOpsHandler().zip_update({
        "zip_path": str(source),
        "ops": [{"op": "add", "entry_path": "c.txt", "content": "c"}],
        "output_apk": str(tmp_path / "out.zip"),
    })
    assert result["status"] == "ok", result
    assert result["output"]["collapsed_duplicates"] == ["a.txt"]
    assert "appeared more than once" in result["output"]["warning"]


def test_f14_a_zip_without_duplicates_says_nothing_about_them(tmp_path):
    from android_re_mcp.handlers.apkops import ApkOpsHandler

    source = tmp_path / "plain.zip"
    with zipfile.ZipFile(source, "w") as zf:
        zf.writestr("a.txt", "one")

    result = ApkOpsHandler().zip_update({
        "zip_path": str(source),
        "ops": [{"op": "add", "entry_path": "c.txt", "content": "c"}],
        "output_apk": str(tmp_path / "out.zip"),
    })
    assert "collapsed_duplicates" not in result["output"]
    assert "warning" not in result["output"]


# ── F-15: the tools must not advertise what they do not produce ───────────

def test_f15_no_tool_claims_a_dart_snapshot_hash():
    from android_re_mcp import server as server_mod
    from android_re_mcp.handlers import flutter as flutter_mod

    source = Path(flutter_mod.__file__).read_text()
    assert "snapshot hash" not in source

    dart = next(s for s in server_mod.TOOL_SCHEMAS if s["name"] == "dart_snapshot_info")
    assert "AOT/JIT/AppJIT" not in dart["description"]


def test_f15_flutter_version_does_not_return_an_always_null_hash():
    from android_re_mcp.handlers.flutter import FlutterHandler

    result = FlutterHandler().flutter_version({"so_path": str(VARIANT_PCS_SO)})
    body = result.get("output", result)
    assert "snapshot_hash" not in body


# ── F-16: a part-typed field must say so ──────────────────────────────────

def test_f16_ui_text_reports_what_it_already_typed(monkeypatch):
    from android_re_mcp.handlers import device as device_mod

    handler = device_mod.DeviceHandler()
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)

    calls: list[tuple] = []

    def fake_input(*tokens, serial=None, tool=""):
        calls.append(tokens)
        if len(calls) == 1:  # the first chunk lands in the field
            return {"status": "ok", "tool": tool, "output": {}}
        return {"status": "error", "tool": tool, "error": "boom",
                "reason": "adb_input_failed"}

    handler._input = fake_input
    result = handler.ui_text({"text": "user\nsecond"})

    assert result["status"] == "error"
    assert result["reason"] == "partial_text", result
    assert result["output"]["typed_chars"] == 4
    assert result["output"]["total_chars"] == len("user\nsecond")


def test_f16_a_failure_before_anything_is_typed_keeps_the_plain_error(monkeypatch):
    from android_re_mcp.handlers import device as device_mod

    handler = device_mod.DeviceHandler()
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    handler._input = lambda *t, serial=None, tool="": {
        "status": "error", "tool": tool, "error": "boom", "reason": "adb_input_failed"}

    result = handler.ui_text({"text": "abc"})
    assert result["reason"] == "adb_input_failed"


# ── F-17: hyphenated synthetic frames are frames ──────────────────────────

@pytest.mark.parametrize("frame", [
    "at com.example.Iface$-CC.method(SourceFile:2)",
    "at com.example.Thing.work-0E7RQCE(SourceFile:2)",
    "at com.example.-$$Lambda$Foo.run(SourceFile:2)",
])
def test_f17_a_hyphenated_frame_is_recognised_as_a_frame(frame):
    from android_re_mcp.handlers.mapping import _JAVA_FRAME

    assert _JAVA_FRAME.match(frame) is not None, frame


def test_f17_retrace_no_longer_calls_a_d8_synthetic_frame_garbage(tmp_path):
    from android_re_mcp.handlers.mapping import parse_mapping, retrace_frames

    mapping = tmp_path / "mapping.txt"
    mapping.write_text(
        "com.example.Real -> a.b:\n"
        "    1:1:void doIt() -> a\n"
    )
    parsed = parse_mapping(str(mapping))
    frames = retrace_frames(parsed, ["at a.b$-CC.a(SourceFile:1)"])["frames"]
    assert frames[0]["status"] != "not_a_frame", frames[0]


def test_f17_real_garbage_is_still_not_a_frame(tmp_path):
    from android_re_mcp.handlers.mapping import parse_mapping, retrace_frames

    mapping = tmp_path / "mapping.txt"
    mapping.write_text("com.example.Real -> a.b:\n    1:1:void doIt() -> a\n")
    parsed = parse_mapping(str(mapping))
    frames = retrace_frames(parsed, ["this is not a stack frame at all"])["frames"]
    assert frames[0]["status"] == "not_a_frame"
