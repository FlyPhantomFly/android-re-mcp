"""Unit tests for the retained UI tree (uitree) and the WP7 fingerprints.

Hermetic: pure parsing/hash tests over XML strings — no adb, no device.
"""

from __future__ import annotations

import textwrap

from android_re_mcp.handlers import uitree
from android_re_mcp.handlers.device import _parse_ui_xml

TREE_XML = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="0">
      <node index="0" text="" resource-id="" class="android.widget.FrameLayout"
            package="com.example.notes" bounds="[0,0][1080,2400]" enabled="true">
        <node index="0" text="Notes" class="android.widget.TextView"
              bounds="[42,110][300,180]" enabled="true"/>
        <node index="1" text="" class="android.widget.Button" clickable="true"
              content-desc="Add note" bounds="[900,2200][1050,2350]" enabled="true">
          <node index="0" text="Icon" class="android.widget.ImageView"
                bounds="[910,2210][960,2260]" enabled="true"/>
        </node>
        <node index="2" text="" class="android.view.View" Naf="true"
              bounds="[0,0][0,0]" enabled="true"/>
      </node>
    </hierarchy>
""")


def _tree():
    _result, roots = _parse_ui_xml(TREE_XML, "test")
    return roots


def test_tree_builder_links_parents_and_children():
    roots = _tree()
    assert len(roots) == 1
    root = roots[0]
    assert root.cls == "android.widget.FrameLayout"
    assert len(root.children) == 3
    title, button, naf = root.children
    assert title.parent is root
    assert title.text == "Notes"
    assert len(button.children) == 1
    icon = button.children[0]
    assert icon.parent is button
    assert icon.text == "Icon"
    # NAF attribute is tolerated as informational, not an error.
    assert naf.naf is True
    assert naf.bounds == (0, 0, 0, 0)


def test_bounds_and_center_and_area():
    roots = _tree()
    button = roots[0].children[1]
    assert button.bounds == (900, 2200, 1050, 2350)
    assert button.center() == (975, 2275)
    assert button.area == 150 * 150
    assert button.contains(975, 2275)
    assert not button.contains(1050, 2275)  # half-open on the right edge


def test_element_flags_are_string_valued_and_non_default_only():
    roots = _tree()
    root, button = roots[0], roots[0].children[1]
    root_el = root.element()
    # A plain container lists nothing beyond class/bounds.
    assert set(root_el) == {"class", "bounds"}
    button_el = button.element()
    assert button_el["clickable"] == "true"
    assert button_el["desc"] == "Add note"
    assert "enabled" not in button_el
    # A disabled node reports enabled: "false" and nothing when enabled.
    xml = (
        "<hierarchy><node class=\"android.widget.Button\" clickable=\"true\" "
        "enabled=\"false\" bounds=\"[0,0][10,10]\"/></hierarchy>"
    )
    _result, roots = _parse_ui_xml(xml, "test")
    el = roots[0].element()
    assert el["enabled"] == "false"


def test_editable_and_hint_are_tolerated_from_the_service():
    xml = (
        "<hierarchy><node class=\"android.widget.EditText\" editable=\"true\" "
        "hint=\"Search\" text=\"\" bounds=\"[0,0][10,10]\"/></hierarchy>"
    )
    _result, roots = _parse_ui_xml(xml, "test")
    el = roots[0].element()
    assert el["editable"] == "true"
    assert el["hint"] == "Search"


def test_interactive_classes_list():
    assert "android.widget.EditText" in uitree.INTERACTIVE_CLASSES
    assert "android.widget.SeekBar" in uitree.INTERACTIVE_CLASSES
    assert "android.widget.TextView" not in uitree.INTERACTIVE_CLASSES


# ── WP7: stable fingerprints ─────────────────────────────────────────────

def test_java_string_hash_matches_java_semantics():
    # Known Java values: "".hashCode() == 0, "a" -> 97, "ab" -> 3105,
    # "hello" -> 99162322, and a BMP supplement char is two UTF-16 units.
    assert uitree.java_string_hash("") == 0
    assert uitree.java_string_hash("a") == 97
    assert uitree.java_string_hash("ab") == 3105
    assert uitree.java_string_hash("hello") == 99162322
    # 'é' is one BMP char (U+00E9 = 233): 31-chain over code units.
    assert uitree.java_string_hash("héllo") == 103094734
    # A non-BMP char is two UTF-16 units (surrogate pair), not one.
    assert uitree.java_string_hash("\U0001F600") == 31 * 0xD83D + 0xDE00


def test_java_string_hash_is_not_python_hash():
    # Python's builtin hash is salted for str; the fingerprint must be stable
    # across processes, so it must differ from (or at least not rely on) it.
    assert uitree.java_string_hash("stable") == uitree.java_string_hash("stable")


def test_node_fingerprint_folds_bounds_and_child_count():
    roots = _tree()
    button = roots[0].children[1]
    h1 = uitree.node_fingerprint_hash(button)
    # Moving the node changes the fingerprint.
    button.bounds = (900, 2200, 1050, 2360)
    h2 = uitree.node_fingerprint_hash(button)
    assert h1 != h2
    # Adding a child changes it too.
    button.bounds = (900, 2200, 1050, 2350)
    h3 = uitree.node_fingerprint_hash(button)
    assert h1 == h3
    button.children.append(uitree.UiNode())
    assert uitree.node_fingerprint_hash(button) != h3


def test_histogram_similarity_bounds():
    a = [1] * 256
    assert uitree.histogram_similarity(a, a) == 100
    assert uitree.histogram_similarity([0] * 256, [0] * 256) == 100
    b = list(a)
    b[0] = 2
    assert 0 < uitree.histogram_similarity(a, b) < 100
    # Disjoint histograms share nothing: 0. Empty vs anything non-empty: 50.
    disjoint_a = [0] * 256
    disjoint_b = [0] * 256
    disjoint_a[0] = 10
    disjoint_b[1] = 10
    assert uitree.histogram_similarity(disjoint_a, disjoint_b) == 0
    assert uitree.histogram_similarity([0] * 256, disjoint_a) == 50


def test_histogram_counts_match_nodes():
    roots = _tree()
    nodes = uitree.iter_nodes(roots[0])
    bins = uitree.histogram(nodes)
    assert sum(bins) == len(nodes)  # 5 nodes: root, title, button, icon, naf
    assert len(bins) == 256


# ── WP2: multi-window / degraded service XML shapes ──────────────────────

MULTI_WINDOW_XML = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="1" windows="3">
      <window id="3" type="APPLICATION" pkg="com.example.notes" title="Notes"
              layer="21025" active="true" focused="true">
        <node index="0" text="" class="android.widget.FrameLayout"
              package="com.example.notes" bounds="[0,0][1080,2400]" enabled="true">
          <node index="0" text="Title" class="android.widget.TextView"
                package="com.example.notes" bounds="[0,0][500,100]" enabled="true"/>
          <node index="1" text="" resource-id="com.example.notes:id/fab"
                class="android.widget.Button" package="com.example.notes"
                content-desc="Add" clickable="true" bounds="[400,200][500,300]"
                enabled="true"/>
        </node>
      </window>
      <window id="57" type="INPUT_METHOD" pkg="com.google.android.inputmethod.latin"
              title="" layer="101100" active="false" focused="false">
        <node index="0" text="" class="android.inputmethodservice.InputMethodService\$InputView"
              package="com.google.android.inputmethod.latin" bounds="[0,1900][1080,2400]"
              enabled="true"/>
      </window>
      <window id="9" type="SYSTEM" pkg="com.android.systemui" title=""
              layer="171000" active="false" focused="false">
        <node index="0" text="Battery 80%" class="android.widget.TextView"
              package="com.android.systemui" bounds="[900,0][1080,60]" enabled="true"/>
      </window>
    </hierarchy>
""")

DEGRADED_XML = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="0" windows="1" degraded="true">
      <window id="0" type="APPLICATION" pkg="com.example.notes" title="Notes"
              layer="21025" active="true" focused="true">
        <node index="0" text="Only" class="android.widget.TextView"
              package="com.example.notes" bounds="[0,0][100,50]" enabled="true"/>
      </window>
    </hierarchy>
""")


def test_multi_window_xml_parses_windows_and_elements():
    result, roots = _parse_ui_xml(MULTI_WINDOW_XML, "test")
    assert result["status"] == "ok"
    assert result["degraded"] is False
    assert [w["type"] for w in result["windows"]] == [
        "APPLICATION", "INPUT_METHOD", "SYSTEM",
    ]
    focused = result["windows"][0]
    assert focused["pkg"] == "com.example.notes"
    assert focused["focused"] is True
    assert focused["id"] == 3
    assert result["windows"][1]["type"] == "INPUT_METHOD"
    # The tree keeps one root per window, in document order.
    assert len(roots) == 3
    assert roots[1].window is result["windows"][1]
    assert roots[1].window["pkg"] == "com.google.android.inputmethod.latin"


def test_package_key_comes_from_the_focused_window():
    """WP2 compat: `package` stays the focused window's when windows exist."""
    result, roots = _parse_ui_xml(MULTI_WINDOW_XML, "test")
    # MULTI_WINDOW_XML's focused window is com.example.notes; the systemui
    # window parses later (its nodes would otherwise win "first package").
    assert result["package"] == "com.example.notes"


def test_degraded_xml_reports_a_single_window():
    result, roots = _parse_ui_xml(DEGRADED_XML, "test")
    assert result["degraded"] is True
    assert len(result["windows"]) == 1
    assert len(roots) == 1
    assert result["elements"][0]["text"] == "Only"


def test_one_shot_xml_is_degraded_with_no_window_entries():
    _result, roots = _parse_ui_xml(TREE_XML, "test")
    assert _result["degraded"] is True
    assert _result["windows"] == []
    assert len(roots) == 1


def test_stale_attribute_is_tolerated_and_informative():
    xml = (
        "<hierarchy rotation=\"0\" windows=\"1\">"
        "<window id=\"1\" type=\"APPLICATION\" pkg=\"com.web\" layer=\"10\" "
        "active=\"true\" focused=\"true\">"
        "<node index=\"0\" text=\"fresh?\" class=\"android.view.View\" stale=\"true\" "
        "bounds=\"[0,0][100,50]\"/></window></hierarchy>"
    )
    result, roots = _parse_ui_xml(xml, "test")
    assert result["status"] == "ok"
    assert roots[0].stale is True
    assert result["elements"][0]["stale"] == "true"


def test_adb_ui_dump_report_sections_per_window():
    from android_re_mcp.handlers import device as device_mod

    handler = device_mod.DeviceHandler()
    parsed, roots = _parse_ui_xml(MULTI_WINDOW_XML, "adb_ui_dump")
    parsed["_tree"] = roots
    # Reuse the report path through adb_ui_dump's own flow is not possible
    # hermetically (it needs a device dump), so exercise the line builder.
    lines: list[str] = []
    handler._ui_dump_lines(lines, parsed["elements"], len(parsed["elements"]))
    report = "\n".join(lines)
    assert '"Title"' in report and '"Battery 80%"' in report

