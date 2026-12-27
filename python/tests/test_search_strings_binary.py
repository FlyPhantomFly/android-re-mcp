"""search_strings in a binary file reports every occurrence where it is (pass-4 F-72).

rg's JSON reports a match as the line that holds it, and a "line" of a binary file runs from newline to newline,
often the whole file. A 32 MB .so with 26,501 occurrences of a URL came back as total 1, and the one match's text
was the first 2000 characters of the file (the ELF header), without the match in it. These tests run the real rg.
"""

import shutil

import pytest

from android_re_mcp.handlers.static import StaticHandler

@pytest.fixture(autouse=True)
def _require_rg():
    if shutil.which("rg") is None:
        pytest.skip("needs ripgrep (rg) on PATH")


HEADER = b"\x7fELF\x02\x01\x01" + b"\x00" * 57


def _search(path, pattern):
    out = StaticHandler().search_strings({"path": str(path), "pattern": pattern})
    assert out["status"] == "ok", out
    return out["output"]


def _strings_blob(*strings, junk=b"\x00\xff\x13\x00"):
    return HEADER + b"".join(s + junk for s in strings)


@pytest.mark.parametrize("junk", [b"\x00\x00", b"\x00\xff\xfe\x00"])  # valid UTF-8 (rg says "text") and not ("bytes")
def test_every_occurrence_in_a_binary_file_is_a_match_with_its_string_and_offset(tmp_path, junk):
    strings = [b"https://api.one.example/v1/login", b"unrelated", b"https://api.two.example/v1/login?x=1",
               b"misc", b"key=https://api.three.example/v1/login"]
    blob = _strings_blob(*strings, junk=junk)
    so = tmp_path / "libx.so"
    so.write_bytes(blob)
    out = _search(so, r"v1/login")
    assert out["total"] == 3
    assert [m["text"] for m in out["matches"]] == [strings[0].decode(), strings[2].decode(), strings[4].decode()]
    for m in out["matches"]:
        assert blob[m["offset"]:m["offset"] + 8] == b"v1/login"


def test_a_long_string_is_cut_around_the_match(tmp_path):
    long = b"A" * 5000 + b"needle" + b"B" * 5000
    so = tmp_path / "liby.so"
    so.write_bytes(_strings_blob(long))
    (match,) = _search(so, "needle")["matches"]
    assert match["text"] == "A" * 200 + "needle" + "B" * 200


def test_a_text_file_still_gives_one_match_per_line(tmp_path):
    java = tmp_path / "A.java"
    java.write_text("class A {\n  String u = \"https://x/v1/login\" + \"https://y/v1/login\";\n}\n")
    out = _search(java, r"v1/login")
    assert out["total"] == 1
    (match,) = out["matches"]
    assert match["line"] == 2 and "offset" not in match and match["text"].startswith("  String u")


def test_a_decompiled_tree_with_both_kinds_of_file(tmp_path):
    (tmp_path / "smali").mkdir()
    (tmp_path / "smali" / "B.smali").write_text('const-string v0, "token=abc"\n')
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "libz.so").write_bytes(_strings_blob(b"token=def", b"x", b"token=ghi"))
    out = _search(tmp_path, "token=")
    assert out["total"] == 3
    assert sorted(m["text"] for m in out["matches"]) == ["const-string v0, \"token=abc\"", "token=def", "token=ghi"]


def test_the_cap_counts_occurrences_in_a_binary_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "10")
    so = tmp_path / "libw.so"
    so.write_bytes(_strings_blob(*[f"secret{i}".encode() for i in range(25)]))
    out = _search(so, "secret")
    assert out["total"] == 25 and len(out["matches"]) == 10 and out["truncated"] is True
