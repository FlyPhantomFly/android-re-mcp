"""WP18 bad-input sweep over the new device-control tools.

Structural arguments (ints, enums, serials, required values) must be
refused by the guard before any subprocess runs; free-text payload
arguments (text, desc, command, …) are quoted content, so only their
structural rules (required-ness, no NUL, single-line selectors) apply —
the sweep asserts both classes separately.
"""

from __future__ import annotations

import pytest

from android_re_mcp import guard
from android_re_mcp.server import TOOL_SCHEMAS

NEW_TOOLS = (
    "adb_transport", "ui_tap_selector", "ui_wait_idle",
    "adb_send_intent", "adb_app_launch", "adb_app_stop", "adb_app_clear", "adb_app_pull", "adb_app_data", "adb_crash_log",
    "adb_app_foreground", "ui_scroll_to", "adb_shell_start",
    "adb_shell_output", "adb_shell_kill", "content_query", "frida_server",
)


@pytest.fixture(autouse=True)
def _all_groups_on(monkeypatch):
    """Group tools are refused while their group is off; turn every group on so the
    argument checks themselves are what refuses."""
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "all")

# Arguments whose value is arbitrary content (never split into flags).
FREE_TEXT_ARGS = {
    "text", "desc", "resource_id", "class_name", "command", "action",
    "data", "mime_type", "locale", "address", "extras", "extras_types",
    "flags", "wait_seconds", "timeout_s", "timeout_minutes",
}

NON_STRING_BAD = (0, -1, True, False, 1.5, [], {}, ["x"], {"x": 1})


def _props(tool: str) -> dict:
    return next(s for s in TOOL_SCHEMAS if s["name"] == tool)["inputSchema"]["properties"]


def test_required_and_structural_arguments():
    """Wrong types, empties, ranges and unknown enums are refused."""
    refusals = 0
    for tool in NEW_TOOLS:
        schema_props = _props(tool)
        # required arguments missing or empty
        for argument in schema_props.get("required", []):
            for bad in (None, ""):
                if argument == "serial":
                    continue  # serial ""/None legitimately mean unset
                with pytest.raises(guard.GuardError):
                    guard.validate(tool, {argument: bad})
                refusals += 1
        # wrong types for every argument
        for argument in schema_props:
            for bad in NON_STRING_BAD:
                if argument in FREE_TEXT_ARGS and isinstance(bad, (int, float)) \
                        and not isinstance(bad, bool):
                    continue  # numeric pacing args accept numbers
                if argument in ("process_id", "offset", "nth", "max_results",
                                "max_scrolls", "match_percentage",
                                "interval_ms", "port", "display_id"):
                    if isinstance(bad, (int, float)) and not isinstance(bad, bool) \
                            and bad is not None:
                        continue  # numbers: the range/type is checked below
                args = {argument: bad}
                try:
                    guard.validate(tool, args)
                except guard.GuardError:
                    refusals += 1
                else:
                    if argument == "serial" and bad in ("", None):
                        continue
                    raise AssertionError(
                        f"{tool}.{argument} accepted {bad!r}"
                    )
    assert refusals > 50  # the sweep actually swept


def test_sweep_range_and_enum_surfaces():
    combos = (
        ("adb_transport", {"action": "teleport"}),
        ("adb_transport", {"action": "connect", "address": "a b c  d"}),
        ("adb_transport", {"action": "mdns", "address": "host"}),
        ("adb_transport", {"action": "to_wifi", "port": 0}),
        ("adb_transport", {"action": "to_usb", "port": 5555}),
        ("adb_transport", {"action": "connect", "address": "host:99999"}),
        ("adb_send_intent", {"type": "intent"}),
        ("adb_send_intent", {"type": "activity", "extras_types": {"k": "char"}}),
        # flags NAME validation is at the handler (guard lists stay
        # structural) — covered by test_send_intent_unknown_flag_is_refused.
        ("adb_send_intent", {"type": "activity", "component": "nodot"}),
        ("adb_send_intent", {"type": "activity", "data": "no-scheme"}),
        ("ui_wait_idle", {"timeout_s": 0}),
        ("ui_wait_idle", {"timeout_s": 31}),
        ("ui_wait_idle", {"timeout_s": 5, "interval_ms": 50}),
        ("ui_wait_idle", {"timeout_s": 5, "match_percentage": 101}),
        ("ui_scroll_to", {"direction": "diagonal"}),
        ("ui_scroll_to", {"direction": "up", "max_scrolls": 11}),
        ("ui_scroll_to", {"direction": "up", "text": "a\nb"}),
        ("adb_shell_start", {"command": "x", "timeout_minutes": 0.5}),
        ("adb_shell_start", {"command": "x", "timeout_minutes": 121}),
        ("adb_shell_output", {"process_id": 0}),
        ("adb_shell_output", {"process_id": 1, "offset": -1}),
        ("adb_shell_output", {"process_id": 1, "wait_seconds": 31}),
        ("ui_tap_selector", {"text": "x", "max_results": 0}),
        ("ui_tap_selector", {"text": "a\nb"}),
        ("adb_app_launch", {"package": "bad;package"}),
        ("adb_app_stop", {}),
        ("adb_app_clear", {"package": ""}),
        ("ui_text", {"text": "", "clear": True, "serial": "-s evil"}),
        ("ui_text", {"text": ""}),
        ("ui_text", {"text": "", "clear": False}),
        ("adb_shell_kill", {}),
    )
    for tool, args in combos:
        with pytest.raises(guard.GuardError):
            guard.validate(tool, args)


def test_nul_is_always_refused():
    """NUL is refused in every new tool's string argument."""
    for tool in NEW_TOOLS:
        for argument, spec in _props(tool).items():
            if spec.get("type") != "string":
                continue
            with pytest.raises(guard.GuardError):
                guard.validate(tool, {argument: "a\x00b"})
