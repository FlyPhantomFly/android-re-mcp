"""WP6 grounding tests over committed real-shape fixtures.

Grounding = a tap point lands on-screen, inside the target's own bounds,
and is not shared with an unrelated listed element. These run hermetically
against python/tests/fixtures/ui/{settings,permission_dialog}.xml.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from android_re_mcp.handlers import uitree
from android_re_mcp.handlers.device import _parse_ui_xml

FIXTURES = Path(__file__).parent / "fixtures" / "ui"


def _roots(name: str):
    _result, roots = _parse_ui_xml((FIXTURES / name).read_text(), "test")
    return roots


def _interesting(roots):
    out = []
    for root in roots:
        out.extend(n for n in uitree.iter_nodes(root) if uitree.interesting(n))
    return out


@pytest.mark.parametrize("fixture", ["settings.xml", "permission_dialog.xml"])
def test_every_tappable_element_taps_inside_its_own_bounds(fixture):
    roots = _roots(fixture)
    for node in _interesting(roots):
        if not uitree.takes_taps(node) or node.area == 0:
            continue
        root = node
        while root.parent is not None:
            root = root.parent
        x, y = node.center()
        assert 0 <= x and 0 <= y, f"{node.desc!r} centre off-screen"
        assert node.contains(x, y), f"{node.desc!r} centre outside its bounds"
        target = uitree.tap_target(root, x, y)
        # The tap reaches the node itself or a descendant — never an
        # unrelated element above it.
        assert target is not None and (
            target is node or uitree.is_descendant(target, node)
        ), f"tap at {node.center()} went elsewhere from {node.desc or node.text!r}"


def test_settings_fixture_grounding():
    roots = _roots("settings.xml")
    battery = next(
        n for r in roots for n in uitree.iter_nodes(r) if n.text == "Battery saver"
    )
    # The battery row is disabled: it is listed but does not take taps.
    assert not uitree.takes_taps(battery)
    airplane_switch = next(
        n for r in roots for n in uitree.iter_nodes(r) if n.checkable
    )
    assert uitree.takes_taps(airplane_switch)
    root = airplane_switch
    while root.parent is not None:
        root = root.parent
    assert uitree.is_tappable(root, airplane_switch)


def test_permission_dialog_fixture_grounding():
    roots = _roots("permission_dialog.xml")
    allow = next(
        n for r in roots for n in uitree.iter_nodes(r)
        if n.resource_id.endswith("permission_allow_foreground_only_button")
    )
    root = allow
    while root.parent is not None:
        root = root.parent
    assert uitree.is_tappable(root, allow)
    # The IME window is listed; its InputView does not take taps.
    ime_root = roots[-1]
    assert ime_root.window["type"] == "INPUT_METHOD"
    assert not uitree.takes_taps(ime_root)


def test_permission_dialog_windows_are_grouped():
    result, roots = _parse_ui_xml(
        (FIXTURES / "permission_dialog.xml").read_text(), "test",
    )
    assert len(result["windows"]) == 4
    assert result["windows"][2]["focused"] is True
    assert result["windows"][2]["pkg"] == "com.google.android.permissioncontroller"
    assert result["windows"][3]["type"] == "INPUT_METHOD"
    # The focused permission-controller window owns the dialog text.
    dialog_root = roots[2]
    texts = [n.text for n in uitree.iter_nodes(dialog_root) if n.text]
    assert any("Allow Demo" in t for t in texts)
