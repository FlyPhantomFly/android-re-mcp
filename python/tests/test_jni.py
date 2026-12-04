"""jni_bindings: declaration discovery, JNI name derivation, export/table
linking — and the honesty rules that keep "matched" from meaning more than
"candidate presence was observed".

Fixtures (committed, built by build_jni_fixture.sh):
  jni_fixture.dex     — JniBridge/Other classes with ACC_NATIVE methods
  libjni_fixture.so   — arm64 lib with JNI-shaped exports and a static
                        JNINativeMethod table in .data.rel.ro
"""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.jni import (
    JniHandler,
    _descriptor_args,
    _jni_tables,
    jni_mangled_long,
    jni_mangled_short,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixture_apk(tmp_path):
    """notesdemo base + the native dex + the arm64 JNI library."""
    apk = tmp_path / "jni-fixture.apk"
    shutil.copy(FIXTURES / "notesdemo.apk", apk)
    with zipfile.ZipFile(apk, "a") as z:
        z.write(FIXTURES / "jni_fixture.dex", "classes2.dex")
        z.write(FIXTURES / "libjni_fixture.so", "lib/arm64-v8a/libjni_fixture.so")
    return apk


# ── JNI name derivation ───────────────────────────────────────────────────


def test_short_name_plain():
    assert jni_mangled_short("com.example.Foo", "bar") == "Java_com_example_Foo_bar"


def test_short_name_escapes():
    assert jni_mangled_short("com.example.Foo", "under_score") == "Java_com_example_Foo_under_1score"
    assert jni_mangled_short("com.example.Foo", "arr") == "Java_com_example_Foo_arr"
    # a '_' inside the class name escapes too (class separator is '.')
    assert jni_mangled_short("com.ex_ample.Foo", "bar") == "Java_com_ex_1ample_Foo_bar"


def test_short_name_unicode_escape():
    # "_0" + four lowercase hex digits
    assert jni_mangled_short("com.example.Foo", "aé") == "Java_com_example_Foo_a_000e9"


def test_supplementary_plane_uses_two_utf16_units():
    """javac -h emits a surrogate pair for U+20000, not _020000."""
    assert jni_mangled_short("com.example.Foo", "x\U00020000") == \
        "Java_com_example_Foo_x_0d840_0dc00"


def test_long_name_mangles_args():
    assert jni_mangled_long("com.example.Foo", "bar", ["I", "Z"]) == "Java_com_example_Foo_bar__IZ"
    assert jni_mangled_long("com.example.Foo", "bar", ["Ljava/lang/String;"]) == \
        "Java_com_example_Foo_bar__Ljava_lang_String_2"
    assert jni_mangled_long("com.example.Foo", "bar", ["[B", "[Ljava/lang/Object;"]) == \
        "Java_com_example_Foo_bar___3B_3Ljava_lang_Object_2"
    # an overloaded zero-argument method still carries the "__" separator
    assert jni_mangled_long("com.example.Foo", "bar", []) == "Java_com_example_Foo_bar__"


def test_descriptor_args_split():
    assert _descriptor_args("(Ljava/lang/String;I[B)V") == \
        ["Ljava/lang/String;", "I", "[B"]
    assert _descriptor_args("()V") == []


def test_short_name_escapes_the_dollar_like_javac_h():
    """javac -h (probed live on this host) emits Java_p_Outer_00024Inner_run
    for com.example.Outer$Inner.run — HotSpot escapes every '$'. The old
    code emitted Outer$Inner, so every native in a nested class (and any
    Kotlin Companion) could never match an export."""
    assert jni_mangled_short("com.example.Outer$Inner", "run") == \
        "Java_com_example_Outer_00024Inner_run"
    # Kotlin's companion object is a nested class in the bytecode
    assert jni_mangled_short("com.example.Foo$Companion", "go") == \
        "Java_com_example_Foo_00024Companion_go"
    assert jni_mangled_long("com.example.Outer$Inner", "run", ["[B"]) == \
        "Java_com_example_Outer_00024Inner_run___3B"
    # a '$' in a method name escapes identically
    assert jni_mangled_short("com.example.Foo", "a$b") == \
        "Java_com_example_Foo_a_00024b"


def test_descriptor_regex_accepts_array_signatures():
    """JNINativeMethod rows with array arguments ([B, [[I, (I[BJ)Z) are real
    registrations; the old regex rejected them, silently dropping the rows."""
    import re as _re
    from android_re_mcp.handlers.jni import _DESCRIPTOR

    for sig in ("([B)V", "([[I)V", "(I[BJ)Z", "([[IJZ)I",
                "([Ljava/lang/String;I[B)V", "()[B", "(I)V"):
        assert _re.match(_DESCRIPTOR, sig), f"real signature rejected: {sig}"
    for bad in ("([)V", "(B", "(B]", ")V", "(Lcom/;)"):
        assert not _re.match(_DESCRIPTOR, bad), f"implausible string accepted: {bad}"


def test_table_attribution_does_not_cross_libraries():
    """link() upgrades an unmatched row only from the SAME library's table
    attribution: libB's RegisterNatives table is not evidence about libA."""
    from android_re_mcp.handlers.jni import link

    decl = {
        "source_index": 0, "class_name": "com.example.Foo", "method_name": "bar",
        "descriptor": "(I)V", "dex_entry": "classes.dex",
        "short_jni_name": jni_mangled_short("com.example.Foo", "bar"),
    }
    lib_row = {
        "library_section": ".data", "name": "bar", "descriptor": "(I)V",
        "fn_address": 0x1000, "fn_executable": True, "status": "candidate",
        "unknown_reason": None, "pointers": [],
    }
    lib_a = {"abi": "arm64-v8a", "path": "/x/libA.so", "_jni_exports": [],
             "table_rows": [], "table_unknowns": []}
    lib_b = {"abi": "arm64-v8a", "path": "/x/libB.so", "_jni_exports": [],
             "table_rows": [lib_row], "table_unknowns": []}
    libraries = {"examined": [lib_a, lib_b], "unexamined": []}

    rows, attributions, counts = link([decl], [decl], libraries, True)
    row_a = next(r for r in rows if r["library"] == "/x/libA.so")
    row_b = next(r for r in rows if r["library"] == "/x/libB.so")
    assert row_b["status"] == "matched", row_b  # libB's own table attributes it
    assert row_a["status"] == "unmatched", row_a  # libA has no evidence
    assert "table_attributions" not in row_a


def test_descriptor_args_malformed_raises_valueerror():
    """A malformed descriptor must raise the documented ValueError, not a
    bare IndexError."""
    with pytest.raises(ValueError):
        _descriptor_args("([)V")


def test_link_survives_a_malformed_descriptor():
    """A dex whose declaration carries an unparseable descriptor still gets
    its short-name comparison; the long name is dropped, not fabricated."""
    from android_re_mcp.handlers.jni import link

    decl = {
        "source_index": 0, "class_name": "com.example.Foo", "method_name": "bar",
        "descriptor": "([)V", "dex_entry": "classes.dex",
        "short_jni_name": jni_mangled_short("com.example.Foo", "bar"),
    }
    lib = {"abi": "arm64-v8a", "path": "/x/libA.so",
           "_jni_exports": [{"name": decl["short_jni_name"], "address": 0x1000}],
           "table_rows": [], "table_unknowns": []}
    rows, attributions, counts = link([decl], [decl],
                                      {"examined": [lib], "unexamined": []}, True)
    assert rows[0]["status"] == "matched", rows[0]  # the short export matches
    assert rows[0]["candidates"][0]["kind"] == "short"


# ── declaration discovery ─────────────────────────────────────────────────


def test_declarations_found_with_indices(fixture_apk):
    from android_re_mcp.handlers.jni import collect_declarations

    dex = collect_declarations(str(fixture_apk))
    assert dex["scope"] == "apk-root-dex-declarations"
    assert dex["coverage"]["dex_entries"] == 2
    assert dex["coverage"]["examined_dex_entries"] == 2
    assert dex["coverage"]["examined_classes"] == 3
    methods = dex["methods"]
    by_name = {(m["class_name"].rsplit(".", 1)[-1], m["method_name"]) for m in methods}
    assert ("JniBridge", "readTag") in by_name
    assert ("JniBridge", "writeTag") in by_name
    assert ("JniBridge", "under_score") in by_name
    assert ("Other", "hidden") in by_name
    assert all(m["descriptor"].startswith("(") for m in methods)
    read_tag = next(m for m in methods if m["method_name"] == "readTag")
    assert read_tag["dex_entry"] == "classes2.dex"
    assert read_tag["dex_entry_index"] == 1
    assert isinstance(read_tag["method_index"], int)
    assert dex["unknowns"] == []


def test_apk_without_natives_is_an_honest_empty_inventory():
    from android_re_mcp.handlers.jni import collect_declarations

    dex = collect_declarations(str(FIXTURES / "notesdemo.apk"))
    assert dex["methods"] == []
    assert dex["coverage"]["examined_dex_entries"] == dex["coverage"]["dex_entries"] == 1
    assert dex["unknowns"] == []


# ── export and table extraction ───────────────────────────────────────────


def test_elf_exports_from_the_fixture():
    from android_re_mcp.handlers.jni import _elf_exports

    exports, error = _elf_exports(FIXTURES / "libjni_fixture.so")
    assert error is None
    names = [e["name"] for e in exports]
    assert "Java_com_example_notes_JniBridge_readTag" in names
    assert "Java_com_example_notes_JniBridge_readTag__I" in names
    assert "Java_com_example_notes_JniBridge_under_1score" in names
    assert all(e["name"] for e in exports if e["name"].startswith("Java_"))


def test_table_rows_from_the_fixture():
    rows, unknowns = _jni_tables(FIXTURES / "libjni_fixture.so")
    assert unknowns == []
    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"sharedShort", "writeTag", "hidden", "absentEverywhere", "dangling"}
    assert by_name["sharedShort"]["descriptor"] == "(I)V"
    assert by_name["sharedShort"]["fn_executable"] is True
    assert by_name["sharedShort"]["status"] == "candidate"
    # the deliberately non-executable function pointer stays an honest unknown
    assert by_name["dangling"]["status"] == "unknown"
    assert "not resolve into an executable section" in by_name["dangling"]["unknown_reason"]


# ── linking through the handler ───────────────────────────────────────────


def test_linking_statuses_on_the_fixture(fixture_apk):
    out = JniHandler().jni_bindings({"apk_path": str(fixture_apk)})
    assert out["status"] == "ok", out
    o = out["output"]
    assert o["scan_scope"]["complete"] is True
    assert "never uniqueness" in o["scan_scope"]["note"]
    rows = {(r["class_name"].rsplit(".", 1)[-1], r["method_name"], r["descriptor"]): r
            for r in o["bindings"]}
    # matched: candidate presence, exactly one candidate per row
    assert rows[("JniBridge", "sharedShort", "(I)V")]["status"] == "matched"
    assert rows[("JniBridge", "sharedShort", "(I)V")]["candidates"][0]["kind"] == "short"
    assert rows[("JniBridge", "under_score", "(Ljava/lang/String;)V")]["status"] == "matched", \
        "the _1 escape must bind"
    assert rows[("JniBridge", "hidden", "(Ljava/lang/String;)V")]["status"] == "matched"
    assert rows[("JniBridge", "writeTag", "(I)V")]["status"] == "matched"
    assert rows[("JniBridge", "writeTag", "(Ljava/lang/String;[B)V")]["status"] == "matched"
    # ambiguous: BOTH the short and the long form of readTag are exported
    read_tag = rows[("JniBridge", "readTag", "(I)Ljava/lang/String;")]
    assert read_tag["status"] == "ambiguous"
    assert [c["kind"] for c in read_tag["candidates"]] == ["short", "long"]
    # no export, but a unique JNINativeMethod table row attributes it: the
    # binding and the attribution half must agree
    absent = rows[("JniBridge", "absentEverywhere", "(Ljava/lang/String;)V")]
    assert absent["status"] == "matched", absent
    assert absent["table_attributions"], absent
    # Other.hidden has no export and the table row is ambiguous across classes
    assert rows[("Other", "hidden", "(Ljava/lang/String;)V")]["status"] == "unmatched"
    assert o["coverage"] == {"matched": 6, "ambiguous": 1, "unmatched": 1}


def test_table_attribution_honesty(fixture_apk):
    out = JniHandler().jni_bindings({"apk_path": str(fixture_apk)})
    o = out["output"]
    attributions = {a["name"]: a for a in o["table_attributions"]}
    # unique (name, descriptor) pair in the complete inventory -> attributed,
    # and even then the wording says candidate presence, not registration
    assert attributions["sharedShort"]["attribution"]["status"] == "attributed"
    assert attributions["sharedShort"]["attribution"]["class_name"] == "com.example.notes.JniBridge"
    assert "not proof of registration" in attributions["sharedShort"]["attribution"]["note"]
    assert attributions["absentEverywhere"]["attribution"]["status"] == "attributed"
    # hidden(String)V exists in BOTH classes: a table row names no class
    assert attributions["hidden"]["attribution"]["status"] == "ambiguous"
    assert set(attributions["hidden"]["attribution"]["candidates"]) == \
        {"com.example.notes.JniBridge", "com.example.notes.Other"}
    # the non-executable fn pointer is an unknown, not a guess
    assert attributions["dangling"]["attribution"]["status"] == "unknown"


def test_partial_scan_turns_absence_into_unknown(fixture_apk):
    """Requesting an ABI the APK does not bundle leaves every declaration
    unknown — never unmatched — and the scope says what was skipped."""
    out = JniHandler().jni_bindings({"apk_path": str(fixture_apk), "abis": ["x86_64"]})
    o = out["output"]
    assert o["scan_scope"]["complete"] is False
    assert o["scan_scope"]["libraries"]["unexamined"] == ["lib/arm64-v8a/libjni_fixture.so"]
    statuses = {r["status"] for r in o["bindings"]}
    assert statuses == {"unknown"}, "absence under a partial scan is unknown"
    assert o["coverage"] == {"unknown": len(o["bindings"])}
    assert any("not examined" in u for u in o["unknowns"])


def test_class_filter_does_not_narrow_table_attribution(fixture_apk):
    out = JniHandler().jni_bindings(
        {"apk_path": str(fixture_apk), "class_name": "com.example.notes.Other"})
    o = out["output"]
    assert all(r["class_name"] == "com.example.notes.Other" for r in o["bindings"])
    # hidden's table row still sees BOTH classes even though Other was selected
    attributions = {a["name"]: a for a in o["table_attributions"]}
    assert attributions["hidden"]["attribution"]["status"] == "ambiguous"


# ── guard behavior ────────────────────────────────────────────────────────


def test_missing_and_non_zip_apk_are_honest_errors(tmp_path):
    handler = JniHandler()
    out = handler.jni_bindings({"apk_path": str(tmp_path / "nope.apk")})
    assert out["status"] == "error"
    assert "not found" in out["error"]
    plain = tmp_path / "plain.apk"
    plain.write_bytes(b"not a zip")
    out = handler.jni_bindings({"apk_path": str(plain)})
    assert out["status"] == "error"
    assert "not a readable zip" in out["error"]


def test_missing_androguard_is_a_named_missing_tool(fixture_apk, monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "androguard", None)
    monkeypatch.setitem(sys.modules, "androguard.core.dex", None)
    out = JniHandler().jni_bindings({"apk_path": str(fixture_apk)})
    assert out["status"] == "missing_tool"
    assert "androguard" in out["hint"]


def test_guard_refuses_an_unknown_abi_shape():
    import pytest

    from android_re_mcp.guard import GuardError, validate

    with pytest.raises(GuardError, match="array of non-empty strings"):
        validate("jni_bindings", {"apk_path": "/x/a.apk", "abis": "arm64-v8a"})
    with pytest.raises(GuardError, match="abis"):
        validate("jni_bindings", {"apk_path": "/x/a.apk", "abis": ["riscv64"]})
    with pytest.raises(GuardError, match="array of non-empty strings"):
        validate("jni_bindings", {"apk_path": "/x/a.apk", "method_names": "foo"})
    args = validate("jni_bindings", {"apk_path": "/x/a.apk", "abis": ["arm64-v8a"]})
    assert args["abis"] == ["arm64-v8a"]


def test_the_missing_pyelftools_message_does_not_call_it_undeclared(monkeypatch):
    """pass-2 F-43(d): pyelftools is a declared core dependency; the old text told the reader to declare it."""
    import builtins
    from pathlib import Path

    from android_re_mcp.handlers import jni

    real_import = builtins.__import__

    def refuse(name, *args, **kwargs):
        if name.startswith("elftools"):
            raise ImportError("blocked for the test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse)
    exports, error = jni._elf_exports(Path("/nonexistent/libx.so"))
    assert exports == []
    assert "declare it" not in error and "core dependency" in error and "pyelftools~=0.33" in error
