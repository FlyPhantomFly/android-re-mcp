"""Regression tests for adb_ui_dump (extension E-PY-8).

Hermetic: a fake `adb` script on PATH answers `exec-out uiautomator
dump /dev/tty` with fixture XML, so no device is needed. The fallback
(two-step dump + cat) and the failure paths are covered the same way.
"""

import os
import stat
import subprocess  # noqa: F401 — re-imported through the fake sh shim
import textwrap

import pytest

from android_re_mcp.handlers import device as device_mod


@pytest.fixture(autouse=True)
def _ui_group_on(monkeypatch):
    """These tests exercise the UI tools, which sit in the opt-in ui group."""
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")

UI_XML = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="0" layout-inst="7">
      <node index="0" text="" resource-id="" class="android.widget.FrameLayout"
            package="com.example.notes" content-desc="" checkable="false"
            clickable="false" scrollable="false" checked="false" enabled="true"
            bounds="[0,0][1080,2400]">
        <node index="0" text="Notes" resource-id="com.example.notes:id/title"
              class="android.widget.TextView" package="com.example.notes"
              content-desc="" clickable="false" bounds="[42,110][300,180]"
              enabled="true"/>
        <node index="1" text="" resource-id="com.example.notes:id/fab"
              class="android.widget.Button" package="com.example.notes"
              content-desc="Add note" clickable="true"
              bounds="[900,2200][1050,2350]" enabled="true"/>
        <node index="2" text="" resource-id="" class="android.widget.ScrollView"
              package="com.example.notes" content-desc="" scrollable="true"
              clickable="false" bounds="[0,200][1080,2100]" enabled="true"/>
        <node index="3" text="" resource-id="com.example.notes:id/save"
              class="android.widget.Button" package="com.example.notes"
              content-desc="" clickable="true" enabled="false"
              bounds="[10,2400][150,2450]"/>
        <node index="4" text="" resource-id="" class="android.widget.CheckBox"
              package="com.example.notes" content-desc="" checkable="true"
              checked="false" bounds="[10,2500][60,2540]" enabled="true"/>
        <node index="5" text="" resource-id="" class="android.view.View"
              package="com.example.notes" content-desc="Long press me"
              long-clickable="true" bounds="[0,2600][100,2650]" enabled="true"/>
        <node index="6" text="" resource-id="com.example.notes:id/query"
              class="android.widget.EditText" package="com.example.notes"
              content-desc="" focused="true" focusable="true"
              bounds="[0,2700][500,2760]" enabled="true"/>
        <node index="7" text="Tab" resource-id="" class="android.view.View"
              package="com.example.notes" content-desc="" selected="true"
              bounds="[0,2800][200,2860]" enabled="true"/>
        <node index="8" text="" resource-id="com.example.notes:id/pin"
              class="android.widget.EditText" package="com.example.notes"
              content-desc="" password="true" editable="true"
              bounds="[0,2900][300,2960]" enabled="true"/>
        <node index="9" text="" resource-id="" class="android.view.View"
              package="com.example.notes" content-desc="" clickable="true"
              bounds="[50,50][50,50]" enabled="true"/>
        <node index="10" text="Offscreen" resource-id="" class="android.view.View"
              package="com.example.notes" content-desc="" bounds="[-40,3000][40,3040]"
              enabled="true"/>
      </node>
    </hierarchy>
""")

NOT_XML = "UI hierchary dumped to: /sdcard/window_dump.xml\nERROR: could not get idle state.\n"


@pytest.fixture()
def fake_adb_factory(monkeypatch, tmp_path):
    """Create a fake adb that answers with a caller-chosen script body."""

    def install(script_body: str) -> str:
        bin_dir = tmp_path / f"bin-{len(list(tmp_path.iterdir()))}"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        adb.write_text("#!/bin/sh\n" + script_body)
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        # Prepend, don't replace: the fake adb's own helpers (cat, echo)
        # still need to resolve.
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        return str(adb)

    return install


SCREEN_BODY = (
    "case \" $* \" in\n"
    "  *\" wm size \"*) printf 'Physical size: 1080x2400\\n' ;;\n"
    "  *\" wm density \"*) printf 'Physical density: 440\\n' ;;\n"
    "  *) cat <<'XMLEOF'\n{xml}XMLEOF\n;;\nesac\n"
)


def test_ui_dump_parses_elements(fake_adb_factory):
    fake_adb_factory(SCREEN_BODY.format(xml=UI_XML))
    handler = device_mod.DeviceHandler()
    result = handler.adb_ui_dump({})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["package"] == "com.example.notes"
    assert out["element_count"] == 11
    # The parser's element dicts back the selector tools; the tool output
    # carries them once, as report lines.
    parsed = handler._dump_ui(None, "adb_ui_dump")
    out["elements"] = parsed["elements"]
    by_label = {el.get("text") or el.get("desc"): el for el in out["elements"]}
    fab = by_label["Add note"]
    assert fab["class"] == "Button"
    assert fab["clickable"] == "true"
    assert fab["bounds"] == "[900,2200][1050,2350]"
    title = by_label["Notes"]
    assert title["class"] == "TextView"
    assert title["id"] == "com.example.notes:id/title"
    report = out["report"]
    assert '"Add note"' in report and "[clk]" in report
    assert "note:flags: clk=clickable lclk=long-clickable" in report
    # Plain containers (no text/click/scroll/flags) are excluded from the list.
    assert "FrameLayout" not in report
    # New per-element keys keep string values.
    disabled = next(el for el in out["elements"] if el.get("enabled") == "false")
    assert disabled["id"] == "com.example.notes:id/save"
    assert disabled["clickable"] == "true"
    # `enabled` is omitted when true (non-default convention).
    assert "enabled" not in fab
    checkbox = next(el for el in out["elements"] if el.get("checkable") == "true")
    assert checkbox["class"] == "CheckBox"
    assert "text" not in checkbox and "id" not in checkbox
    long_click = by_label["Long press me"]
    assert long_click["long_clickable"] == "true"
    focused = next(el for el in out["elements"] if el.get("focused") == "true")
    assert focused["class"] == "EditText"
    selected = next(el for el in out["elements"] if el.get("selected") == "true")
    assert selected["text"] == "Tab"
    password = next(el for el in out["elements"] if el.get("password") == "true")
    assert password["id"] == "com.example.notes:id/pin"
    # Zero-area and negative-bounds nodes are listed when they carry state;
    # bounds pass through verbatim.
    zero_area = next(el for el in out["elements"] if el["bounds"] == "[50,50][50,50]")
    assert zero_area["clickable"] == "true"
    negative = next(el for el in out["elements"] if el["bounds"] == "[-40,3000][40,3040]")
    assert negative["text"] == "Offscreen"
    # Report decoration.
    assert "screen:" in report
    assert "note:DEGRADED" in report
    # Every flag the dicts carry also reaches the report.
    for token in ("[clk]", "dis", "chk", "lclk", "foc", "sel", "pwd"):
        assert token in report, token
    assert "id=com.example.notes:id/save" in report


def test_ui_dump_report_truncates_long_labels(fake_adb_factory):
    label = "x" * 250
    xml = (
        "<?xml version='1.0'?>\n<hierarchy rotation=\"0\">"
        f"<node text=\"{label}\" class=\"android.widget.TextView\" "
        "bounds=\"[0,0][10,10]\"/></hierarchy>"
    )
    fake_adb_factory(f"cat <<'XMLEOF'\n{xml}\nXMLEOF\n")
    handler = device_mod.DeviceHandler()
    result = handler.adb_ui_dump({})
    assert result["status"] == "ok"
    # The parser keeps the full text (selectors match on it); the report truncates.
    assert handler._dump_ui(None, "adb_ui_dump")["elements"][0]["text"] == label
    assert 'xxxxxxxxxx...truncated"' in result["output"]["report"]


def test_ui_dump_omits_screen_line_when_wm_fails(fake_adb_factory):
    fake_adb_factory(f"cat <<'XMLEOF'\n{UI_XML}XMLEOF\n")
    result = device_mod.DeviceHandler().adb_ui_dump({})
    assert result["status"] == "ok", result
    # `wm size` answered with XML garbage → no screen line, no crash.
    assert "screen:" not in result["output"]["report"]


def test_ui_dump_ignores_trailing_tty_notice(fake_adb_factory):
    """Android 16 / uiautomator prints 'UI hierchary dumped to: /dev/tty' after the XML."""
    fake_adb_factory(f"cat <<'XMLEOF'\n{UI_XML}XMLEOF\necho 'UI hierchary dumped to: /dev/tty'\n")
    result = device_mod.DeviceHandler().adb_ui_dump({})
    assert result["status"] == "ok", result
    assert result["output"]["package"] == "com.example.notes"
    assert result["output"]["element_count"] == 11


def test_ui_dump_falls_back_to_two_step_when_tty_refused(fake_adb_factory):
    """/dev/tty unsupported → dump to file + cat is used automatically."""
    fake_adb_factory(
        "if [ \"$1\" = \"exec-out\" ]; then echo 'ERROR: unsupported'; exit 1; "
        "else cat <<'XMLEOF'\n" + UI_XML + "XMLEOF\nfi\n"
    )
    result = device_mod.DeviceHandler().adb_ui_dump({})
    assert result["status"] == "ok"
    assert result["output"]["package"] == "com.example.notes"


def test_ui_dump_reports_a_total_failure(fake_adb_factory):
    fake_adb_factory("echo 'ERROR: could not get idle state.' >&2; exit 1\n")
    result = device_mod.DeviceHandler().adb_ui_dump({})
    assert result["status"] == "error"
    assert "no XML" in result["error"]


def test_ui_dump_survives_malformed_xml(fake_adb_factory):
    fake_adb_factory("echo '<?xml version=\"1.0\"?><hierarchy><node>'\n")
    result = device_mod.DeviceHandler().adb_ui_dump({})
    assert result["status"] == "error"
    assert "parse error" in result["error"]


def test_ui_dump_missing_adb(monkeypatch, tmp_path):
    # Simulate a host with no adb at all (the SDK fallback would find one).
    monkeypatch.setattr(device_mod, "adb_resolution", lambda: (None, "missing"))
    monkeypatch.setattr(device_mod, "find_adb", lambda: None)
    result = device_mod.DeviceHandler().adb_ui_dump({})
    assert result["status"] == "missing_tool"


# ── R7-8: adb_shell passes the command as one argument ───────────────────

@pytest.fixture()
def fake_adb(tmp_path, monkeypatch):
    """A fake adb that appends its argv (one entry per line) to a log file."""
    log = tmp_path / "argv.log"
    adb = tmp_path / "adb"
    adb.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
printf '%s\\n' __END__ >> {log}
""")
    adb.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    return log


def _argv(fake_log):
    if not fake_log.exists():
        return []  # adb never ran
    entries = [e for e in fake_log.read_text().splitlines() if e != "__END__"]
    return entries


def test_adb_shell_command_arrives_as_one_argument(fake_adb):
    from android_re_mcp.handlers import device as device_mod

    out = device_mod.DeviceHandler().adb_shell({"command": "sh -c 'echo a; echo b'"})
    assert out["status"] == "ok"
    argv = _argv(fake_adb)
    assert argv == ["shell", "sh -c 'echo a; echo b'"], (
        f"the command was split; adb would lose the device-side quoting: {argv}")


def test_adb_shell_empty_command_refused_before_adb(fake_adb):
    from android_re_mcp.handlers import device as device_mod

    out = device_mod.DeviceHandler().adb_shell({"command": ""})
    assert out["status"] == "error"
    assert "empty" in out["error"]
    out = device_mod.DeviceHandler().adb_shell({"command": "   "})
    assert out["status"] == "error"
    assert _argv(fake_adb) == [], "adb ran for an empty command"


def test_adb_shell_unbalanced_quote_no_longer_raises(fake_adb):
    from android_re_mcp.handlers import device as device_mod

    out = device_mod.DeviceHandler().adb_shell({"command": "echo 'unbalanced"})
    assert out["status"] == "ok"  # adb received the raw string; the device shell answers
    assert _argv(fake_adb) == ["shell", "echo 'unbalanced"]


def test_ui_dump_output_does_not_repeat_the_elements_as_json(fake_adb_factory):
    """The element list travels once, as report lines (the JSON copy doubled the cost)."""
    fake_adb_factory(SCREEN_BODY.format(xml=UI_XML))
    out = device_mod.DeviceHandler().adb_ui_dump({})["output"]
    assert "elements" not in out
    assert set(out) == {"package", "rotation", "element_count", "windows", "degraded", "report"}
    assert out["report"].count("bounds=") == out["element_count"]


def test_ui_dump_report_carries_what_the_json_did(fake_adb_factory):
    """Hint, a desc next to a text, editable and stale all reach the report."""
    xml = (
        "<?xml version='1.0'?>\n<hierarchy rotation=\"0\">"
        "<node class=\"android.widget.EditText\" hint=\"Search settings\" "
        "focusable=\"true\" editable=\"true\" bounds=\"[0,0][100,50]\"/>"
        "<node class=\"android.view.View\" text=\"Live\" stale=\"true\" "
        "bounds=\"[0,60][100,90]\"/>"
        "<node class=\"android.widget.Button\" text=\"OK\" content-desc=\"Confirm order\" "
        "clickable=\"true\" bounds=\"[0,100][100,150]\"/></hierarchy>"
    )
    fake_adb_factory(f"cat <<'XMLEOF'\n{xml}\nXMLEOF\n")
    report = device_mod.DeviceHandler().adb_ui_dump({})["output"]["report"]
    assert 'hint="Search settings"' in report
    assert "[focable,edit]" in report
    assert "[stale]" in report
    assert '"OK"  desc="Confirm order"' in report
    assert "edit=editable stale=not refreshed" in report


def test_ui_dump_report_lists_up_to_150_elements(fake_adb_factory):
    nodes = "".join(
        f"<node class=\"android.widget.TextView\" text=\"row{i}\" bounds=\"[0,{i}][10,{i + 1}]\"/>"
        for i in range(160)
    )
    xml = f"<?xml version='1.0'?>\n<hierarchy rotation=\"0\">{nodes}</hierarchy>"
    fake_adb_factory(f"cat <<'XMLEOF'\n{xml}\nXMLEOF\n")
    report = device_mod.DeviceHandler().adb_ui_dump({})["output"]["report"]
    assert '"row149"' in report and '"row150"' not in report
    assert "+10 more (find them with ui_tap_selector dry_run, ui group)" in report


# ── paged / JSON dump (device-extra group) ────────────────────────────────

def _rows_xml(count: int, label: str = "row") -> str:
    nodes = "".join(
        f"<node class=\"android.widget.TextView\" text=\"{label}{i}\" bounds=\"[0,{i}][10,{i + 1}]\"/>"
        for i in range(count)
    )
    return f"<?xml version='1.0'?>\n<hierarchy rotation=\"0\">{nodes}</hierarchy>"


def test_ui_dump_pages_walk_the_whole_screen_with_cursors(fake_adb_factory):
    fake_adb_factory(f"cat <<'XMLEOF'\n{_rows_xml(130)}\nXMLEOF\n")
    handler = device_mod.DeviceHandler()
    first = handler.adb_ui_dump({"page_size": 50})["output"]
    assert first["element_count"] == 130 and first["offset"] == 0
    assert '"row0"' in first["report"] and '"row49"' in first["report"] and '"row50"' not in first["report"]
    assert "elements 0-49 of 130" in first["report"] and "more" not in first["report"]
    second = handler.adb_ui_dump({"page_size": 50, "cursor": first["next_cursor"]})["output"]
    assert '"row50"' in second["report"] and '"row99"' in second["report"]
    last = handler.adb_ui_dump({"page_size": 50, "cursor": second["next_cursor"]})["output"]
    assert '"row129"' in last["report"] and "next_cursor" not in last
    assert first["fingerprint"] == second["fingerprint"] == last["fingerprint"]


def test_ui_dump_json_format_returns_element_dicts(fake_adb_factory):
    fake_adb_factory(f"cat <<'XMLEOF'\n{_rows_xml(3)}\nXMLEOF\n")
    out = device_mod.DeviceHandler().adb_ui_dump({"format": "json"})["output"]
    assert "report" not in out and [e["text"] for e in out["elements"]] == ["row0", "row1", "row2"]
    assert out["elements"][0]["bounds"] == "[0,0][10,1]" and "next_cursor" not in out


def test_ui_dump_cursor_from_another_screen_is_stale(fake_adb_factory):
    fake_adb_factory(f"cat <<'XMLEOF'\n{_rows_xml(120)}\nXMLEOF\n")
    handler = device_mod.DeviceHandler()
    cursor = handler.adb_ui_dump({"page_size": 50})["output"]["next_cursor"]
    fake_adb_factory(f"cat <<'XMLEOF'\n{_rows_xml(120, label='other')}\nXMLEOF\n")
    out = handler.adb_ui_dump({"page_size": 50, "cursor": cursor})
    assert out["status"] == "error" and out["reason"] == "stale_snapshot"


def test_tree_fingerprint_is_stable_and_order_sensitive():
    from android_re_mcp.handlers import uitree

    def fp(xml):
        _parsed, root = device_mod._parse_ui_xml(xml, "adb_ui_dump")
        return uitree.tree_fingerprint(root)

    assert fp(_rows_xml(3)) == fp(_rows_xml(3)) and len(fp(_rows_xml(3))) == 8
    swapped = _rows_xml(3).replace("row0", "rowX").replace("row1", "row0").replace("rowX", "row1")
    assert fp(swapped) != fp(_rows_xml(3))


def test_dump_page_options_are_dropped_while_the_group_is_off(monkeypatch):
    from android_re_mcp import guard

    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")  # device-extra off
    assert guard.validate("adb_ui_dump", {"format": "json", "page_size": 9, "cursor": "x"}) == {}
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")
    assert guard.validate("adb_ui_dump", {"format": "json", "page_size": 50,
                                          "cursor": "0a1b2c3d:50"})["page_size"] == 50
    for bad in ({"format": "xml"}, {"page_size": 49}, {"page_size": 401}, {"cursor": "nope"}):
        with pytest.raises(guard.GuardError):
            guard.validate("adb_ui_dump", bad)


def test_dump_schema_gains_the_options_only_with_the_group(monkeypatch):
    import asyncio

    from mcp.types import ListToolsRequest

    from android_re_mcp import server as server_mod

    def dump_schema():
        srv = server_mod.create_server()
        tools = asyncio.run(srv.request_handlers[ListToolsRequest](
            ListToolsRequest(method="tools/list"))).root.tools
        return next(t for t in tools if t.name == "adb_ui_dump")

    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")  # device-extra off
    plain = dump_schema()
    assert not {"format", "page_size", "cursor"} & plain.inputSchema["properties"].keys()
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")
    extended = dump_schema()
    assert {"format", "page_size", "cursor"} <= extended.inputSchema["properties"].keys()
    assert extended.description.startswith(plain.description) and "stale_snapshot" in extended.description
    assert set(server_mod.GROUP_SCHEMA_EXTRAS) == set(guard_props := __import__(
        "android_re_mcp.guard", fromlist=["GROUP_PROPERTIES"]).GROUP_PROPERTIES)
    for tool, (_group, keys) in guard_props.items():
        assert set(server_mod.GROUP_SCHEMA_EXTRAS[tool]["properties"]) == set(keys)
