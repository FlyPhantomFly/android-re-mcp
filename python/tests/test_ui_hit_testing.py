"""WP6 hit-testing unit tests (uitree) — the ARC scenario set, reimplemented.

Hermetic: pure tree walks over XML strings.
"""

from __future__ import annotations

import textwrap

from android_re_mcp.handlers import uitree
from android_re_mcp.handlers.device import _parse_ui_xml

HIT_XML = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="0">
      <node index="0" text="" class="android.widget.FrameLayout"
            package="com.example.notes" bounds="[0,0][1080,2400]" enabled="true">
        <node index="0" text="Scrim" class="android.view.View"
              package="com.example.notes" bounds="[0,0][1080,2400]" enabled="true"/>
        <node index="1" text="" class="android.widget.Button" clickable="true"
              content-desc="Save" package="com.example.notes"
              bounds="[400,1000][600,1100]" enabled="true"/>
        <node index="2" text="" class="android.widget.Button" clickable="true"
              content-desc="Parent click" package="com.example.notes"
              bounds="[0,1200][1080,1400]" enabled="true">
          <node index="0" text="Child click" class="android.widget.Button"
                clickable="true" package="com.example.notes"
                bounds="[400,1250][600,1350]" enabled="true"/>
        </node>
        <node index="3" text="" class="android.widget.ScrollView" scrollable="true"
              package="com.example.notes" bounds="[0,1400][1080,2000]" enabled="true"/>
        <node index="4" text="" class="android.widget.Button" clickable="true"
              content-desc="Disabled" package="com.example.notes"
              bounds="[0,2100][200,2200]" enabled="false"/>
        <node index="5" text="" class="android.widget.Button" clickable="true"
              content-desc="Covered" package="com.example.notes"
              bounds="[0,2300][200,2400]" enabled="true"/>
        <node index="6" text="Overlay" class="android.widget.Button" clickable="true"
              package="com.example.notes" bounds="[0,2300][1080,2400]" enabled="true"/>
      </node>
    </hierarchy>
""")


def _tree():
    _result, roots = _parse_ui_xml(HIT_XML, "test")
    return roots


def _node_by_desc(roots, desc):
    for root in roots:
        for node in uitree.iter_nodes(root):
            if node.desc == desc:
                return node
    raise AssertionError(f"no node with desc {desc!r}")


def test_takes_taps_flags_and_interactive_classes():
    roots = _tree()
    button = _node_by_desc(roots, "Save")
    assert uitree.takes_taps(button)
    scroll = next(n for r in roots for n in uitree.iter_nodes(r) if n.scrollable)
    # A scrollable container is listed but does not take taps itself.
    assert not uitree.takes_taps(scroll)
    disabled = _node_by_desc(roots, "Disabled")
    assert not uitree.takes_taps(disabled)


def test_tap_target_prefers_the_deepest_handler():
    roots = _tree()
    root = roots[0]
    # The full-screen scrim does not take taps, so the button under it wins.
    target = uitree.tap_target(root, 500, 1050)
    assert target is not None and target.desc == "Save"
    # A clickable child beats its clickable parent.
    target = uitree.tap_target(root, 500, 1300)
    assert target is not None and target.text == "Child click"


def test_tap_target_late_sibling_overlay_wins():
    roots = _tree()
    target = uitree.tap_target(roots[0], 100, 2350)
    # The overlay (later sibling, drawn on top, clickable) takes the tap
    # that would have hit the "Covered" button underneath.
    assert target is not None and target.text == "Overlay"


def test_tap_target_returns_none_outside_handlers():
    roots = _tree()
    # A point in the scroll container's bounds that no handler takes.
    assert uitree.tap_target(roots[0], 5, 1450) is None


def test_is_tappable_centre_reach():
    roots = _tree()
    button = _node_by_desc(roots, "Save")
    assert uitree.is_tappable(roots[0], button)
    covered = _node_by_desc(roots, "Covered")
    assert not uitree.is_tappable(roots[0], covered)


def test_bounds_are_half_open():
    roots = _tree()
    button = _node_by_desc(roots, "Save")
    assert button.contains(400, 1000)
    assert not button.contains(600, 1000)   # right edge excluded
    assert not button.contains(400, 1100)   # bottom edge excluded


def test_element_name_own_text_wins_and_descendants_join():
    roots = _tree()
    parent = _node_by_desc(roots, "Parent click")
    # Own label beats descendant text.
    assert uitree.element_name(parent) == "Parent click"
    child = parent.children[0]
    assert uitree.element_name(child) == "Child click"
    # A label-less container joins its descendants' text.
    xml = (
        "<hierarchy><node class=\"android.widget.LinearLayout\" bounds=\"[0,0][100,50]\">"
        "<node class=\"android.widget.TextView\" text=\"First\" bounds=\"[0,0][50,20]\"/>"
        "<node class=\"android.widget.TextView\" text=\"Second\" bounds=\"[0,20][50,40]\"/>"
        "</node></hierarchy>"
    )
    _result, roots = _parse_ui_xml(xml, "test")
    assert uitree.element_name(roots[0]) == "First Second"


def test_selector_matching_short_id_and_criteria():
    xml = (
        "<hierarchy>"
        "<node class=\"android.widget.Button\" resource-id=\"com.example:id/save\""
        " text=\"Save\" content-desc=\"\" bounds=\"[0,0][10,10]\"/>"
        "<node class=\"android.widget.ImageButton\" resource-id=\"com.other:id/save\""
        " text=\"\" content-desc=\"Save icon\" bounds=\"[0,10][10,20]\"/>"
        "</hierarchy>"
    )
    _result, roots = _parse_ui_xml(xml, "test")
    # Short resource-id matches both packages.
    both = uitree.find_nodes(roots, resource_id="save")
    assert len(both) == 2
    full = uitree.find_nodes(roots, resource_id="com.example:id/save")
    assert len(full) == 1
    # Criteria AND.
    one = uitree.find_nodes(roots, text="Save", resource_id="save")
    assert len(one) == 1 and one[0].cls == "android.widget.Button"
    # Contains mode is case-insensitive.
    contains = uitree.find_nodes(roots, text="AV", exact=False)
    # The text criterion keeps its text-or-desc meaning in contains mode:
    # "Save" and "Save icon" both contain "av".
    assert len(contains) == 2
    contains_desc = uitree.find_nodes(roots, desc="ICON", exact=False)
    assert len(contains_desc) == 1
    # An empty selector matches nothing.
    assert uitree.find_nodes(roots) == []


def test_class_name_accepts_full_or_short_form():
    xml = (
        "<hierarchy><node class=\"android.widget.Button\" text=\"B\""
        " bounds=\"[0,0][10,10]\"/></hierarchy>"
    )
    _result, roots = _parse_ui_xml(xml, "test")
    assert len(uitree.find_nodes(roots, class_name="android.widget.Button")) == 1
    assert len(uitree.find_nodes(roots, class_name="Button")) == 1
    assert uitree.find_nodes(roots, class_name="TextView") == []
