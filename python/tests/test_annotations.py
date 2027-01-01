"""WP16/WP18 tests: per-tool MCP annotations and description integrity.

The annotation matrix is asserted per tool so every future tool must
declare annotations (and the structural checker refuses a tool without
them).
"""

from __future__ import annotations

import re


from android_re_mcp import server as server_mod
from android_re_mcp.server import TOOL_SCHEMAS


def _by_name(name: str):
    return next(s for s in TOOL_SCHEMAS if s["name"] == name)


def test_every_tool_declares_annotations():
    for schema in TOOL_SCHEMAS:
        annotations = schema.get("annotations")
        assert isinstance(annotations, dict), schema["name"]
        assert isinstance(annotations["readOnlyHint"], bool), schema["name"]
        assert isinstance(annotations["destructiveHint"], bool), schema["name"]
        assert isinstance(annotations["idempotentHint"], bool), schema["name"]
        assert isinstance(annotations["openWorldHint"], bool), schema["name"]
        assert set(annotations) <= {
            "title", "readOnlyHint", "destructiveHint",
            "idempotentHint", "openWorldHint",
        }, schema["name"]


def test_matrix_read_only_tools():
    for name in ("adb_ui_dump", "scrcpy_screenshot", "adb_devices",
                 "adb_app_foreground", "adb_shell_output",
                 "ui_wait_for", "ui_wait_idle", "mitm_read_flows",
                 "adb_logcat_read", "memory_read", "check_tools"):
        annotations = _by_name(name)["annotations"]
        assert annotations["readOnlyHint"] is True, name
        assert annotations["destructiveHint"] is False, name


def test_matrix_action_tools():
    for name in ("adb_shell", "ui_tap", "ui_swipe", "ui_text", "ui_key",
                 "ui_tap_text", "ui_tap_id", "ui_scroll_to",
                 "adb_send_intent", "adb_app_launch", "adb_shell_start",
                 "adb_shell_kill", "mitm_start", "mitm_stop", "frida_spawn",
                 "objection_run", "rasp_bypass", "memory_write",
                 "proxypin_connect", "ssl_kill_switch", "adb_logcat_start",
                 "adb_logcat_stop"):
        annotations = _by_name(name)["annotations"]
        assert annotations["readOnlyHint"] is False, name
        assert annotations["destructiveHint"] is False, name


def test_matrix_destructive_tools():
    for name in ("adb_install", "adb_push", "mitm_install_ca",
                 "frida_server_push", "inject_gadget", "smali_patch",
                 "install_tool", "adb_app_stop", "adb_app_clear"):
        annotations = _by_name(name)["annotations"]
        assert annotations["readOnlyHint"] is False, name
        assert annotations["destructiveHint"] is True, name


def test_matrix_transport_tool_reaches_the_network():
    annotations = _by_name("adb_transport")["annotations"]
    assert annotations["readOnlyHint"] is False
    assert annotations["destructiveHint"] is False
    assert annotations["openWorldHint"] is True


def test_matrix_ui_tap_selector_per_supplement():
    annotations = _by_name("ui_tap_selector")["annotations"]
    assert annotations["readOnlyHint"] is False
    assert annotations["destructiveHint"] is False


OPEN_WORLD = {
    "adb_transport", "adb_connect", "adb_disconnect", "adb_mdns_connect", "adb_switch_transport",
    # install_tool downloads from GitHub/Maven over HTTPS and runs pip/npm.
    "install_tool",
    # mitm_replay resends a captured request from the host to its server.
    "mitm_replay",
}


def test_device_local_tools_are_open_world_false():
    # Every tool except the transport tools (WP16: they reach the network or
    # mDNS) and install_tool (downloads over the internet) is device/APK-local.
    for schema in TOOL_SCHEMAS:
        if schema["name"] in OPEN_WORLD:
            assert schema["annotations"]["openWorldHint"] is True
        else:
            assert schema["annotations"]["openWorldHint"] is False, schema["name"]


# ── WP18: description integrity ─────────────────────────────────────────

TOOL_NAMES = {s["name"] for s in TOOL_SCHEMAS}
# Tokens that are not tool references: schema properties, machine-readable
# reason codes, and concept/file names used in prose.
_NOT_TOOLS = {p for s in TOOL_SCHEMAS for p in s["inputSchema"].get("properties", {})}
_REASONS = re.compile(r"^(?:[a-z0-9]+_)*(?:failed|not_found|invalid|error|denied|"
                      r"unsupported|exhausted|gone|idle|condition|killed|"
                      r"unrepresentable|fallback|denied|limit|timeout|"
                      r"ambiguous|bounds_invalid)$")
_CONCEPTS = {
    "ssl_pinning", "frida_detection", "il2cpp_out", "smali_diagnostics",
    "dart_aot_snapshot", "dart_ffi_library", "blutter_frida", "dart_version",
    "android_re_mcp", "android_intent_action_view",
    "android_dlopen_ext",  # a bionic function native_detect_imports looks for
    "dex_dump",  # the Frida script unpack_runtime runs
}


def test_every_tool_name_mentioned_in_descriptions_exists():
    """A renamed tool must not leave stale cross-references in descriptions."""
    stale = []
    for schema in TOOL_SCHEMAS:
        for token in re.findall(
            r"\b((?:adb|ui|frida|dex|apk|mitm|proxypin|scrcpy"
            r"|resource|zip|il2cpp|dart|blutter|jni|rasp"
            r"|sosec|hermes|ssl|quark|android|mapping"
            r"|inject|smali|objection|install|check|native"
            r"|elf|rop|syscall|memory|flut)_[a-z0-9_]+)\b",
            schema["description"],
        ):
            if token in TOOL_NAMES:
                continue
            if token in _NOT_TOOLS or token in _CONCEPTS:
                continue
            if _REASONS.match(token):
                continue
            stale.append((schema["name"], token))
    assert not stale, f"descriptions name nonexistent tools: {stale}"


def test_descriptions_never_say_single_line_for_ui_text():
    """D1 removed ui_text's single-line restriction; the wording must follow."""
    text = _by_name("ui_text")["description"]
    assert "single-line" not in text.lower()
    assert "single line" not in text.lower()


def test_server_instructions_cover_the_workflow(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")
    instructions = server_mod._server_instructions()
    words = len(instructions.split())
    assert words <= 150, f"server instructions are {words} words (max 150)"
    for token in ("adb_devices", "check_tools", "adb_ui_dump",
                  "ui_tap_selector", "ui_wait_for", "ui_wait_idle",
                  "serial", "resident", "adb_send_intent", "adb_app",
                  "adb_shell_start", "rasp_identify"):
        assert token in instructions, token


def test_list_tools_sends_the_annotations_to_the_client(monkeypatch):
    """The hints live in TOOL_SCHEMAS; tools/list must carry them on the wire."""
    from mcp_calls import list_tools

    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "all")

    tools = {tool.name: tool for tool in list_tools(server_mod.create_server())}
    assert tools, "tools/list returned nothing"
    for name, tool in tools.items():
        assert tool.annotations is not None, name
        expected = _by_name(name)["annotations"]
        assert tool.annotations.read_only_hint is expected["readOnlyHint"], name
        assert tool.annotations.destructive_hint is expected["destructiveHint"], name
    assert tools["adb_app_clear"].annotations.destructive_hint is True
    assert tools["adb_ui_dump"].annotations.read_only_hint is True


# scrcpy_screenshot writes its PNG but is read-only by the WP16 decision
# (a screenshot is a read of the device).
_READ_ONLY_WRITERS_ALLOWED = {"scrcpy_screenshot"}


def test_tools_that_write_to_a_caller_path_are_not_read_only():
    """Clients auto-approve readOnlyHint tools; a file writer must not claim it."""
    offenders = []
    for schema in TOOL_SCHEMAS:
        props = schema["inputSchema"].get("properties", {})
        writes = [k for k in props if k in ("output_path", "output_dir", "output_apk", "local")]
        if writes and schema["annotations"]["readOnlyHint"] and schema["name"] not in _READ_ONLY_WRITERS_ALLOWED:
            offenders.append(schema["name"])
    assert not offenders, f"file-writing tools marked readOnlyHint: {offenders}"


def test_patch_and_rewrite_tools_are_destructive():
    for name in ("native_patch_string", "native_patch_instructions", "dex_patch",
                 "dex_swap", "zip_update", "zip_extract"):
        annotations = _by_name(name)["annotations"]
        assert annotations["readOnlyHint"] is False, name
        assert annotations["destructiveHint"] is True, name


def test_server_instructions_name_no_hidden_ui_tool(monkeypatch):
    monkeypatch.delenv("ANDROID_RE_MCP_TOOL_GROUPS", raising=False)
    instructions = server_mod._server_instructions()
    # The default loop is described; the ui group's tools are not.
    for core in ("adb_ui_dump", "ui_tap/", "ui_swipe", "ui_text", "ui_key"):
        assert core in instructions, core
    for hidden in ("ui_tap_selector", "ui_wait_for", "ui_wait_idle", "ui_scroll_to"):
        assert hidden not in instructions, hidden
    assert "tool_groups" in instructions and "ui (6 tools)" in instructions
