"""content_query: parsing real `content query` output, and the handler's argv.

Fixtures are device captures; see fixtures/content/PROVENANCE.md.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers.content import ContentHandler, parse_content_query

FIX = Path(__file__).parent / "fixtures" / "content"


def _read(name: str) -> str:
    return (FIX / name).read_text()


def test_rows_with_and_without_a_projection():
    assert parse_content_query(_read("ok_where.txt"), ["name", "value"]) == {
        "rows": [{"name": "screen_off_timeout", "value": "600000"}]}
    assert parse_content_query(_read("nofilter_cols.txt")) == {"rows": [{
        "_id": "741124", "name": "screen_off_timeout", "value": "600000",
        "is_preserved_in_restore": "true"}]}
    assert parse_content_query(_read("empty.txt")) == {"rows": []}


def test_null_empty_and_comma_values():
    rows = parse_content_query(_read("secure_rows.txt"))["rows"]
    assert rows == [
        {"name": "closedBeta", "value": ""},
        {"name": "sysui_qs_fancy_anim", "value": None},
        {"name": "com.oplus.icons.icon_config",
         "value": '{"smooth_corner": 30, "smooth_weight": 0.99, "min_corner": 30}'},
    ]


def test_a_projection_keeps_a_value_that_looks_like_another_column_whole():
    text = _read("value_with_name_eq.txt")
    assert parse_content_query(text, ["name", "value"])["rows"] == [
        {"name": "android_re_mcp_test_eq", "value": "mode=fast, retries=3"}]
    # Without the column names the split has to guess, and guesses wrong.
    assert parse_content_query(text)["rows"][0]["value"] == "mode=fast"


def test_a_value_with_a_newline_stays_in_its_row():
    assert parse_content_query(_read("value_with_newline.txt"), ["name", "value"])["rows"] == [
        {"name": "android_re_mcp_test_nl", "value": "line one\nline two"}]


def test_errors_keep_the_whole_exception_message_without_the_stack():
    parsed = parse_content_query(_read("where_unsupported.txt"))
    assert parsed["authority"] == "settings"
    assert parsed["error"].startswith("java.lang.IllegalArgumentException: Supported SQL:\n")
    assert parsed["error"].endswith("where:name LIKE 'android_re_mcp_test_%' whereArgs:null")
    assert "\tat " not in parsed["error"] and "DatabaseUtils" not in parsed["error"]


@pytest.fixture()
def fake_adb(monkeypatch, tmp_path):
    """A Python fake adb printing one capture for any `shell`, logging the argv.

    Error captures go to stderr: on the device `content` prints errors there and exits 0."""
    def install(capture: str):
        stream = "stderr" if _read(capture).startswith("Error while accessing provider:") else "stdout"
        log = tmp_path / "argv.json"
        adb = tmp_path / "bin" / "adb"
        adb.parent.mkdir(exist_ok=True)
        adb.write_text(f"""#!{sys.executable}
import json, sys
open({str(log)!r}, "a").write(json.dumps(sys.argv[1:]) + "\\n")
sys.{stream}.write(open({str(FIX / capture)!r}).read())
""")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{adb.parent}:{os.environ['PATH']}")
        monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
        return log
    return install


def test_the_shell_command_is_quoted_for_the_device(fake_adb):
    log = fake_adb("ok_where.txt")
    result = ContentHandler().content_query({
        "uri": "content://settings/system", "projection": ["name", "value"],
        "where": "name='screen_off_timeout'", "sort": "name DESC", "serial": "f982678d"})
    assert result["status"] == "ok", result
    argv = json.loads(log.read_text().splitlines()[0])
    assert argv == ["-s", "f982678d", "shell",
                    "content query --uri content://settings/system --projection name:value "
                    "--where 'name='\"'\"'screen_off_timeout'\"'\"'' --sort 'name DESC'"]
    out = result["output"]
    assert out["rows"] == [{"name": "screen_off_timeout", "value": "600000"}]
    assert out["columns"] == ["name", "value"] and "uid 2000" in out["note"]


@pytest.mark.parametrize("capture, reason", [
    ("denied.txt", "permission_denied"), ("noauth.txt", "provider_not_found"),
    ("badcol.txt", "query_failed")])
def test_refusals_are_errors_with_a_reason(fake_adb, capture, reason):
    fake_adb(capture)
    result = ContentHandler().content_query({"uri": "content://x/y"})
    assert result["status"] == "error" and result["reason"] == reason, result
    assert result["uri"] == "content://x/y"


def test_limit_truncates_and_says_how_many(fake_adb):
    fake_adb("secure_rows.txt")
    out = ContentHandler().content_query({"uri": "content://settings/secure", "limit": 2})["output"]
    assert len(out["rows"]) == 2 and out["total"] == 3 and out["truncated"] is True


@pytest.mark.parametrize("args", [
    {}, {"uri": "http://x"}, {"uri": "content://a b"}, {"uri": "content://a/$(id)"},
    {"uri": "content://a/b'"}, {"uri": "content://a", "projection": ["ok", "no;"]},
    {"uri": "content://a", "projection": "name"}, {"uri": "content://a", "where": "a\nb"},
    {"uri": "content://a", "limit": 0}, {"uri": "content://a", "limit": 501},
])
def test_the_guard_refuses_bad_arguments(args, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "vuln")
    guard.validate("content_query", {"uri": "content://settings/system", "projection": ["name"],
                                     "where": "name='x'", "limit": 500})
    with pytest.raises(guard.GuardError, match="'(uri|projection|where|limit)'"):
        guard.validate("content_query", args)


def test_the_tool_is_in_the_vuln_group():
    assert guard.tool_group("content_query") == "vuln"
    with pytest.raises(guard.GuardError, match="'vuln' tool group"):
        guard.validate("content_query", {"uri": "content://settings/system"})
