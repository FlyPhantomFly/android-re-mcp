#!/usr/bin/env python3
"""One-shot WP16 helper: insert `annotations` into every TOOL_SCHEMAS entry.

The matrix is explicit: the default is a read-only, non-destructive,
idempotent, device-local tool; the overrides below name every tool that
acts, changes state, or reaches the network. Idempotent re-runs follow
the checker's annotations rules (readOnlyHint is required).
"""
import ast
import sys
from pathlib import Path

DEFAULT = {"readOnlyHint": True, "destructiveHint": False,
           "idempotentHint": True, "openWorldHint": False}

# name -> full annotations dict (complete, not a delta)
MATRIX = {}
for _tool in (
    "apk_decompile", "apk_decompile_java", "apk_identify", "apk_scan_secrets",
    "apk_analyze_full", "apk_diff", "android_api_extractor",
    "android_google_services", "quark_scan", "manifest_parse", "search_strings",
    "analyze_code", "find_crypto_usage", "find_urls", "native_strings",
    "native_exports", "native_disasm", "il2cpp_dump", "so_xrefs", "rop_gadgets",
    "elf_checksec", "native_crypto_constants", "syscall_lookup",
    "native_map_address", "native_patch_string", "native_patch_instructions",
    "dex_info", "dex_extract", "dex_convert", "dex_patch", "dex_assemble",
    "dex_split", "dex_swap", "dex_read_class_outline", "mapping_lookup",
    "jni_bindings", "dex_read_pseudocode", "dex_validate", "dex_merge",
    "apk_read_signature", "zip_test", "zip_extract", "zip_update",
    "apk_build_check",
    "resource_table_list", "resource_read", "resource_xref",
    "apk_merge_splits", "flutter_version", "dart_snapshot_info",
    "blutter_extract", "hermes_decode", "apk_sign", "apk_rebuild_sign",
    "memory_read", "adb_devices", "adb_pull", "scrcpy_screenshot",
    "adb_ui_dump", "adb_logcat_read", "ui_wait_for", "ui_wait_idle",
    "adb_app_foreground", "adb_shell_output", "adb_shell_list",
    "check_tools", "rasp_identify", "frida_status", "frida_read_output",
    "frida_list_scripts", "frida_get_script", "frida_memdump",
    "frida_find_bytes", "mitm_read_flows", "mitm_export_har",
    "proxypin_status", "proxypin_tools",
):
    MATRIX[_tool] = dict(DEFAULT)

ACTION = {"readOnlyHint": False, "destructiveHint": False,
          "idempotentHint": False, "openWorldHint": False}
for _tool in (
    "adb_shell", "adb_logcat_start", "adb_logcat_stop", "adb_shell_start",
    "adb_shell_kill", "adb_send_intent", "adb_app_launch", "scrcpy_start",
    "ui_tap", "ui_swipe", "ui_text", "ui_key", "ui_tap_text", "ui_tap_id",
    "ui_clear_text", "ui_scroll_to", "mitm_start", "mitm_stop",
    "ssl_kill_switch", "memory_write", "frida_spawn", "frida_attach",
    "frida_inject", "frida_detach", "frida_run_script", "frida_spawn_hluda",
    "objection_run", "rasp_bypass", "proxypin_connect", "proxypin_call",
):
    MATRIX[_tool] = dict(ACTION)

MATRIX["ui_tap_selector"] = {
    "readOnlyHint": False, "destructiveHint": False,
    "idempotentHint": False, "openWorldHint": False,
}
MATRIX["adb_transport"] = {
    "readOnlyHint": False, "destructiveHint": False,
    "idempotentHint": False, "openWorldHint": True,
}
for _tool in ("adb_install", "adb_push", "mitm_install_ca", "frida_server_push",
              "inject_gadget", "smali_patch", "install_tool"):
    entry = dict(ACTION)
    entry["destructiveHint"] = True
    MATRIX[_tool] = entry
MATRIX["adb_app_stop"] = {
    "readOnlyHint": False, "destructiveHint": True,
    "idempotentHint": True, "openWorldHint": False,
}
MATRIX["adb_app_clear"] = {
    "readOnlyHint": False, "destructiveHint": True,
    "idempotentHint": True, "openWorldHint": False,
}


def find_repo(start: Path) -> Path:
    current = start.resolve()
    for candidate in (current, *current.parents):
        if (candidate / "python" / "src" / "android_re_mcp").is_dir():
            return candidate
    raise SystemExit(f"not an android-re-mcp checkout: {start}")


def main() -> int:
    repo = find_repo(Path(__file__).parent)
    server = repo / "python" / "src" / "android_re_mcp" / "server.py"
    source = server.read_text(encoding="utf-8")
    tree = ast.parse(source)
    schemas_node = None
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.target.id == "TOOL_SCHEMAS":
            schemas_node = node.value
            break
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "TOOL_SCHEMAS"
            for t in node.targets
        ):
            schemas_node = node.value
            break
    if schemas_node is None:
        raise SystemExit("TOOL_SCHEMAS not found")
    lines = source.splitlines(keepends=True)

    inserts: list[tuple[int, str]] = []
    names: list[str] = []
    for entry in schemas_node.elts:
        if not isinstance(entry, ast.Dict):
            continue
        keys = [ast.literal_eval(k) for k in entry.keys if k is not None]
        if "name" not in keys:
            continue
        name_index = keys.index("name")
        name_value = entry.values[name_index]
        tool = ast.literal_eval(name_value)
        names.append(tool)
        if "annotations" in keys:
            continue  # already declared
        end_line = entry.end_lineno  # the line with the closing brace
        if tool not in MATRIX:
            print(f"NO MATRIX ENTRY: {tool}", file=sys.stderr)
            return 1
        annotations = MATRIX[tool]
        body = (
            "        \"annotations\": {\n"
            f"            \"readOnlyHint\": {annotations['readOnlyHint']},\n"
            f"            \"destructiveHint\": {annotations['destructiveHint']},\n"
            f"            \"idempotentHint\": {annotations['idempotentHint']},\n"
            f"            \"openWorldHint\": {annotations['openWorldHint']},\n"
            "        },\n"
        )
        inserts.append((end_line - 1, body))

    for line_no, body in sorted(inserts, reverse=True):
        lines.insert(line_no, body)
    server.write_text("".join(lines), encoding="utf-8")
    print(f"inserted annotations for {len(inserts)} tools; "
          f"{len(names)} tools total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
