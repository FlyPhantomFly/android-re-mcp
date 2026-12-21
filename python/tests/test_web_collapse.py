"""WebView collapsing (WP13) over a real resident-service dump of a small page.

The fixture is the HTMLViewer window of a version 4 resident dump on the test
phone (Android 16) of a page with a heading, a paragraph holding bold text and a
link, a two-item list with a second link, a button, a text field, a checkbox, an
empty div and a last paragraph.
"""

from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import uitree

FIXTURE = Path(__file__).parent / "fixtures" / "ui" / "webview_probe.xml"


def _parsed():
    parsed, roots = device_mod._parse_ui_xml(FIXTURE.read_text(), "t")
    parsed["_tree"] = roots
    return parsed, roots


def _web_nodes(roots):
    for root in roots:
        for node in uitree.iter_nodes(root):
            if node.chrome_role == uitree.WEB_ROOT_ROLE:
                return uitree.iter_nodes(node)
    raise AssertionError("no web root in the fixture")


def test_the_fixture_carries_chromium_roles_and_link_targets():
    _parsed_result, roots = _parsed()
    nodes = _web_nodes(roots)
    assert {n.chrome_role for n in nodes} >= {"rootWebArea", "heading", "paragraph", "link", "listItem",
                                              "listMarker", "button", "textField", "checkBox"}
    assert sorted(n.target_url for n in nodes if n.target_url) == ["https://example.com/a",
                                                                   "https://example.com/b"]


def test_collapse_keeps_controls_and_folds_text_into_markdown():
    parsed, roots = _parsed()
    per_root, web_roots, collapsed = uitree.collapse_web_elements(roots)
    assert web_roots == 1 and collapsed == 11
    web = [e for e in per_root[0] if e["class"] == "WebText" or e.get("role")]
    assert [(e["class"], e.get("role"), e.get("text") or e.get("desc"), e.get("href")) for e in web] == [
        ("WebText", None, "# Probe heading", None),
        ("WebText", None, "First paragraph with bold words and a", None),
        ("View", "link", "first link", "https://example.com/a"),
        ("WebText", None, "inside.", None),
        ("WebText", None, "- Item one", None),
        ("WebText", None, "- Item two", None),
        ("View", "link", "second link", "https://example.com/b"),
        ("Button", "button", "Press me", None),
        ("EditText", "textField", None, None),
        ("CheckBox", "checkBox", None, None),
        ("WebText", None, "Last paragraph.", None),
    ]
    # Outside the web subtree the elements are the plain dump's, in order.
    plain_outside = [e for e in parsed["elements"] if not e["bounds"] or e not in web]
    web_root_index = next(i for i, e in enumerate(per_root[0]) if e["class"] == "WebView")
    assert per_root[0][:web_root_index + 1] == parsed["elements"][:web_root_index + 1]
    assert per_root[0][-1] == parsed["elements"][-1]
    assert plain_outside  # sanity


def test_collapse_drops_no_text_token_and_merges_no_controls():
    _parsed_result, roots = _parsed()
    nodes = _web_nodes(roots)
    per_root, _web_roots, _collapsed = uitree.collapse_web_elements(roots)
    out_text = " ".join(" ".join(filter(None, (e.get("text"), e.get("desc"), e.get("hint"))))
                        for e in per_root[0])
    tokens = {tok for n in nodes if n.chrome_role != "listMarker"
              for tok in f"{n.text} {n.desc} {n.hint}".split()}
    assert tokens and all(tok in out_text for tok in tokens), tokens - set(out_text.split())
    controls = [n for n in nodes if n.chrome_role != uitree.WEB_ROOT_ROLE and uitree.web_interactive(n)]
    kept = [e for e in per_root[0] if e.get("role")]
    assert len(kept) == len(controls) == 5
    assert sorted(e["bounds"] for e in kept) == sorted(n.bounds_str for n in controls)


def test_a_dump_without_web_content_is_unchanged():
    xml = FIXTURE.read_text().replace(' chrome-role="rootWebArea"', "")
    parsed, roots = device_mod._parse_ui_xml(xml, "t")
    per_root, web_roots, collapsed = uitree.collapse_web_elements(roots)
    assert (web_roots, collapsed) == (0, 0)
    assert [e for els in per_root for e in els] == parsed["elements"]


@pytest.fixture
def web_handler(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")
    handler = device_mod.DeviceHandler()
    handler._screen_info = lambda serial: ""
    dumps = []

    def fake_dump(serial, tool):
        dumps.append(tool)
        parsed, _roots = _parsed()
        return parsed

    handler._dump_ui = fake_dump
    handler.dumps = dumps
    return handler


def test_adb_ui_dump_report_shows_the_collapsed_view_per_window(web_handler):
    out = web_handler.adb_ui_dump({"collapse_web": True})
    assert out["status"] == "ok" and out["output"]["web"] == {"web_roots": 1, "collapsed_nodes": 11}
    report = out["output"]["report"]
    assert "window 4418 (APPLICATION com.android.htmlviewer, title 'Probe', focused/active)" in report
    assert '  WebText  "# Probe heading"  bounds=[28,424][1214,561]' in report
    assert '  View(link)  "first link"  href="https://example.com/a"  bounds=[987,631][1179,701]' in report
    assert out["output"]["element_count"] == 22
    plain = web_handler.adb_ui_dump({})
    assert "WebText" not in plain["output"]["report"] and "web" not in plain["output"]


def test_adb_ui_dump_json_page_and_cursor_keep_collapsed_and_plain_apart(web_handler):
    page = web_handler.adb_ui_dump({"collapse_web": True, "format": "json", "page_size": 50})
    assert page["output"]["web"]["web_roots"] == 1
    assert any(e.get("href") == "https://example.com/b" for e in page["output"]["elements"])
    plain = web_handler.adb_ui_dump({"format": "json", "page_size": 50})
    assert plain["output"]["fingerprint"] != page["output"]["fingerprint"]
    stale = web_handler.adb_ui_dump({"cursor": f"{page['output']['fingerprint']}:0"})
    assert stale["reason"] == "stale_snapshot"
    again = web_handler.adb_ui_dump({"collapse_web": True, "cursor": f"{page['output']['fingerprint']}:0"})
    assert again["status"] == "ok"


def test_collapse_web_needs_the_resident_service(web_handler, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "0")
    out = web_handler.adb_ui_dump({"collapse_web": True})
    assert out["status"] == "error" and out["reason"] == "resident_required" and web_handler.dumps == []


def test_an_unbuilt_webview_is_dumped_once_more(web_handler, monkeypatch):
    monkeypatch.setattr(device_mod, "_WEB_TREE_SETTLE_S", 0)
    empty = FIXTURE.read_text().replace(' chrome-role="', ' x-role="')
    first = [True]

    def fake_dump(serial, tool):
        web_handler.dumps.append(tool)
        xml = empty if first[0] else FIXTURE.read_text()
        first[0] = False
        parsed, roots = device_mod._parse_ui_xml(xml, "t")
        parsed["_tree"] = roots
        return parsed

    web_handler._dump_ui = fake_dump
    out = web_handler.adb_ui_dump({"collapse_web": True})
    assert len(web_handler.dumps) == 2 and out["output"]["web"]["web_roots"] == 1


def test_collapse_web_is_dropped_while_the_group_is_off(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")  # device-extra off
    assert "collapse_web" not in guard.validate("adb_ui_dump", {"collapse_web": True})
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")
    with pytest.raises(guard.GuardError):
        guard.validate("adb_ui_dump", {"collapse_web": "yes"})


def test_collapsed_report_keeps_each_window_its_own_elements(web_handler):
    xml = FIXTURE.read_text()
    start, end = xml.index("  <window "), xml.index("</window>") + len("</window>")
    system = ('<window id="7" type="SYSTEM" pkg="com.android.systemui" layer="1">'
              '<node index="0" text="5:11" class="android.widget.TextView" package="com.android.systemui" '
              'content-desc="" bounds="[68,22][179,126]"/></window>')
    two = xml[:start] + system + xml[start:end] + xml[end:]
    two = two.replace('windows="1"', 'windows="2"')

    def fake_dump(serial, tool):
        parsed, roots = device_mod._parse_ui_xml(two, "t")
        parsed["_tree"] = roots
        return parsed

    web_handler._dump_ui = fake_dump
    report = web_handler.adb_ui_dump({"collapse_web": True})["output"]["report"]
    system_part, _, app_part = report.partition("window 4418")
    assert 'window 7 (SYSTEM com.android.systemui)\n  TextView  "5:11"' in system_part
    assert "WebText" not in system_part and '  WebText  "# Probe heading"' in app_part
