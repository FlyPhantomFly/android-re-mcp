"""mapping_lookup + mapping_path integration: R8/ProGuard resolution facts.

Pure Python; no jar, no device. Fixtures are hand-written mapping files that
mirror R8's output shape, including header facts, overload collisions that
demand descriptor verification, malformed lines, and a no-class-record file.
"""

from __future__ import annotations

import pytest

from android_re_mcp.handlers.mapping import (
    MappingHandler,
    _java_type_to_descriptor,
    _split_args,
    parse_mapping,
)

HEADER = """\
# compiler: R8
# compiler_version: 3.3.75
# min_api: 21
# map_version: 1.0
# pg_map_id: 8f14e45f
# pg_map_hash: sha256-abcdef0123456789
"""

MAPPING = HEADER + """\
com.example.notes.Notes -> com.example.notes.Notes:
    int id -> a
    java.lang.String label -> b
    void <init>() -> <init>
    void onEvent(java.lang.String,int) -> a
    void onEvent(java.lang.String) -> a
    java.lang.String getName(int) -> c
com.example.app.Deep -> a.b.c:
    java.util.List<java.lang.String> items -> d
    void run(java.util.List<java.lang.String>,boolean) -> run
"""


@pytest.fixture
def mapping_file(tmp_path):
    p = tmp_path / "mapping.txt"
    p.write_text(MAPPING)
    return p


def test_java_type_to_descriptor():
    assert _java_type_to_descriptor("int") == "I"
    assert _java_type_to_descriptor("boolean") == "Z"
    assert _java_type_to_descriptor("java.lang.String") == "Ljava/lang/String;"
    assert _java_type_to_descriptor("java.lang.String[]") == "[Ljava/lang/String;"
    assert _java_type_to_descriptor("int[][]") == "[[I"
    assert _java_type_to_descriptor("java.util.List<java.lang.String>") == "Ljava/util/List;"
    assert _java_type_to_descriptor("void") == "V"


def test_split_args_respects_generics():
    assert _split_args("java.util.List<java.lang.String>, boolean, int") == \
        ["java.util.List<java.lang.String>", "boolean", "int"]


def test_header_facts_parse_with_and_without_pg_map_id(mapping_file):
    parsed = parse_mapping(mapping_file)
    assert parsed.header["compiler"] == "R8"
    assert parsed.header["compiler_version"] == "3.3.75"
    assert parsed.header["min_api"] == "21"
    assert parsed.header["pg_map_id"] == "8f14e45f"
    assert parsed.header["pg_map_hash"] == "sha256-abcdef0123456789"

    no_id = mapping_file.read_text().splitlines()
    without = "\n".join(l for l in no_id if not l.startswith("# pg_map_"))
    p2 = mapping_file.with_name("mapping2.txt")
    p2.write_text(without)
    parsed2 = parse_mapping(p2)
    assert "pg_map_id" not in parsed2.header
    assert parsed2.header["compiler"] == "R8"


def test_class_and_member_resolution(mapping_file):
    handler = MappingHandler()
    out = handler.mapping_lookup(
        {"mapping_path": str(mapping_file), "class_name": "a.b.c",
         "method_name": "run", "descriptor": "(Ljava/util/List;Z)V"})
    o = out["output"]
    assert o["class"]["status"] == "mapped"
    assert o["class"]["original"] == "com.example.app.Deep"
    assert o["member"]["status"] == "mapped"
    assert o["member"]["original"]["name"] == "run"
    assert o["member"]["verified_by"] == "method"
    assert o["coverage"] == {"mapped": 2}


def test_descriptor_verification_blocks_a_bare_name_match(mapping_file):
    """Two overloads share the same obfuscated name `a` — only the DEX
    prototype may pick; bare-name resolution would be wrong."""
    handler = MappingHandler()
    out = handler.mapping_lookup(
        {"mapping_path": str(mapping_file), "class_name": "com.example.notes.Notes",
         "method_name": "a", "descriptor": "(Ljava/lang/String;I)V"})
    member = out["output"]["member"]
    assert member["status"] == "mapped"
    assert member["original"]["name"] == "onEvent"
    assert member["original"]["descriptor"] == "(Ljava/lang/String;I)V"

    # wrong descriptor: the name match must NOT resolve
    out = handler.mapping_lookup(
        {"mapping_path": str(mapping_file), "class_name": "com.example.notes.Notes",
         "method_name": "a", "descriptor": "(I)V"})
    member = out["output"]["member"]
    assert member["status"] == "ambiguous"
    assert member["reason"] == "descriptor-mismatch"
    assert member["candidate_count"] == 2

    # no descriptor at all: ambiguous, with a disambiguation hint
    out = handler.mapping_lookup(
        {"mapping_path": str(mapping_file), "class_name": "com.example.notes.Notes",
         "method_name": "a"})
    member = out["output"]["member"]
    assert member["status"] == "ambiguous"
    assert member["reason"] == "multiple-records"
    assert "descriptor" in member["hint"]


def test_unmapped_is_a_fact(mapping_file):
    handler = MappingHandler()
    out = handler.mapping_lookup({"mapping_path": str(mapping_file),
                                  "class_name": "x.y.z"})
    o = out["output"]
    assert o["class"]["status"] == "unmapped"
    assert "member" not in o, "no member was queried"
    assert o["coverage"] == {"unmapped": 1}
    # a member query against an unresolved class is refused honestly
    out = handler.mapping_lookup({"mapping_path": str(mapping_file),
                                  "class_name": "x.y.z", "method_name": "a"})
    member = out["output"]["member"]
    assert member["status"] == "unmapped"
    assert "cannot verify" in member["note"]


def test_field_type_verification(mapping_file):
    handler = MappingHandler()
    out = handler.mapping_lookup(
        {"mapping_path": str(mapping_file), "class_name": "a.b.c",
         "field_name": "d", "field_type": "Ljava/util/List;"})
    member = out["output"]["member"]
    assert member["status"] == "mapped"
    assert member["original"]["name"] == "items"

    out = handler.mapping_lookup(
        {"mapping_path": str(mapping_file), "class_name": "a.b.c",
         "field_name": "d", "field_type": "I"})
    assert out["output"]["member"]["status"] == "ambiguous"
    assert out["output"]["member"]["reason"] == "type-mismatch"


def test_malformed_lines_are_sampled_not_fatal(tmp_path):
    text = MAPPING + "this line is garbage\nmore garbage here\n\n  -> broken\n"
    p = tmp_path / "messy.txt"
    p.write_text(text)
    handler = MappingHandler()
    out = handler.mapping_lookup({"mapping_path": str(p), "class_name": "a.b.c"})
    o = out["output"]
    assert o["class"]["status"] == "mapped", "the parse keeps what it can"
    malformed = o["mapping"]["malformed"]
    assert malformed["count"] == 3
    assert malformed["sampled"] == 3
    assert malformed["samples"][0]["line"] == 17  # the first line after the mapping body
    assert malformed["samples"][0]["text"].startswith("this line is garbage")


def test_malformed_sample_is_bounded(tmp_path):
    junk = "\n".join(f"garbage line {i}" for i in range(40))
    text = MAPPING + "\n" + junk + "\n"
    p = tmp_path / "very-messy.txt"
    p.write_text(text)
    out = MappingHandler().mapping_lookup({"mapping_path": str(p)})
    malformed = out["output"]["mapping"]["malformed"]
    assert malformed["count"] == 40
    assert malformed["sampled"] <= 8, "samples stay bounded; the count stays honest"


def test_no_class_records_is_an_honest_error(tmp_path):
    usage = tmp_path / "usage.txt"
    usage.write_text("# this is a seeds/usage list\ncom.example.Foo\ncom.example.Bar\n")
    out = MappingHandler().mapping_lookup({"mapping_path": str(usage)})
    assert out["status"] == "error"
    assert "no class records" in out["error"]


def test_missing_and_oversized_mapping_are_actionable(tmp_path):
    handler = MappingHandler()
    out = handler.mapping_lookup({"mapping_path": str(tmp_path / "nope.txt")})
    assert out["status"] == "error"
    assert "does not exist" in out["error"]
    assert "pg-map-output" in out["hint"]

    big = tmp_path / "big.txt"
    with big.open("wb") as fh:
        fh.write(b"# compiler: R8\n" + b"a -> b:\n" * (1 << 28))
    out = handler.mapping_lookup({"mapping_path": str(big)})
    assert out["status"] == "error"
    assert "cap" in out["error"]


def test_class_summary_without_query(mapping_file):
    out = MappingHandler().mapping_lookup({"mapping_path": str(mapping_file)})
    o = out["output"]
    assert o["mapping"]["classes"] == 2
    assert o["mapping"]["methods"] == 5
    assert o["mapping"]["fields"] == 3
    assert o["mapping"]["sha256"]
    assert "hint" in o


def test_parse_summary_counts(mapping_file):
    parsed = parse_mapping(mapping_file)
    assert parsed.summary(str(mapping_file))["methods"] == 5
    assert parsed.summary(str(mapping_file))["fields"] == 3


def test_r8_inline_frame_prefixes_are_member_lines(tmp_path):
    """Real R8 mappings prefix member lines with inline-frame ranges:
    `1:6:int add(int):6:6 -> a` must resolve as the method, not a field."""
    text = """# compiler: R8
# pg_map_id: 477f
com.example.notes.Calculator -> a:
    int state -> a
    1:6:void <init>(int):5:5 -> <init>
    1:6:int add(int):6:6 -> a
    1:1:java.lang.String describe():7:7 -> b
"""
    p = tmp_path / "r8.txt"
    p.write_text(text)
    handler = MappingHandler()
    out = handler.mapping_lookup({"mapping_path": str(p), "class_name": "a",
                                  "method_name": "a", "descriptor": "(I)I"})
    member = out["output"]["member"]
    assert member["status"] == "mapped"
    assert member["original"]["name"] == "add"
    assert member["original"]["descriptor"] == "(I)I"
    assert member["original"]["source_line"] == 6
    # the frame-prefixed <init> line must not become a field
    summary = out["output"]["mapping"]
    assert summary["fields"] == 1  # only `int state -> a`
    assert summary["methods"] == 3
