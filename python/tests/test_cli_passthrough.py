"""Jar-free CLI argv passthrough tests for the non-dex MCP tools.

Mirrors ``test_dex_passthrough.py``: each case sets one schema argument and
asserts the matching CLI fragment in the argv the handler builds, faked at the
subprocess boundary; the reverse case asserts an omitted argument emits no
fragment. A subprocess-reaching AST guard classifies every tool, so a new
tool that shells out cannot ship unclassified.
"""

from __future__ import annotations

import ast
import hashlib
import io
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from android_re_mcp import handlers as handlers_pkg
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import native as native_mod
from android_re_mcp.handlers import network as network_mod
from android_re_mcp.handlers import static as static_mod
from android_re_mcp.server import TOOL_SCHEMAS
import test_dex_passthrough as dex_passthrough

HANDLERS_DIR = Path(handlers_pkg.__file__).parent
_SUBPROCESS_CALLS = {"run", "call", "check_call", "check_output", "Popen"}

# (tool, argument, value, argv fragment) — a list fragment must appear as an
# exact subsequence; a string fragment must be a substring of one element.
# A minimal valid PNG for scrcpy_screenshot's fake capture (IHDR 4x3).
_MIN_PNG = (
    b"\x89PNG\r\n\x1a\n"
    + b"\x00\x00\x00\x0dIHDR\x00\x00\x00\x04\x00\x00\x00\x03\x08\x02\x00\x00\x00"
    + b"\x00\x00\x00\x00IEND\xaeB`\x82"
)

CASES = [
    ("adb_shell", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("adb_install", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("adb_install", "replace", False, ["install", "-t", "/x/a.apk"]),
    ("adb_install", "allow_test", False, ["install", "-r", "/x/a.apk"]),
    ("adb_install", "downgrade", True, ["install", "-r", "-t", "-d", "/x/a.apk"]),
    ("adb_install", "grant_all", True, ["install", "-r", "-t", "-g", "/x/a.apk"]),
    ("adb_pull", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("adb_push", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("adb_ui_dump", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("adb_logcat_start", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("adb_logcat_start", "filter", "crash:E *:S", ["logcat", "crash:E", "*:S"]),
    ("scrcpy_start", "serial", "emulator-5", ["--serial", "emulator-5"]),
    ("scrcpy_start", "bitrate", 8, ["--video-bit-rate=8M"]),
    ("scrcpy_start", "max_fps", 60, ["--max-fps=60"]),
    ("scrcpy_start", "record_file", "/x/rec.mp4", ["--record", "/x/rec.mp4"]),
    ("scrcpy_start", "no_display", True, ["--no-window", "--no-audio-playback"]),
    ("scrcpy_screenshot", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("scrcpy_screenshot", "display_id", 2, ["exec-out", "screencap", "-d", "2", "-p"]),
    ("ui_tap", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("ui_swipe", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("ui_swipe", "duration_ms", 150,
     ["shell", "input", "swipe", "10", "20", "30", "40", "150"]),
    ("ui_text", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("ui_key", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("ui_tap_text", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("ui_tap_id", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("ui_wait_for", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("ui_text", "clear", True, ["input", "keycombination", "113", "29"]),
    ("native_disasm", "n_instructions", 7, "pd 7 @ sym.main"),
    ("native_disasm", "mode", "graph", "agf @ sym.main"),
    ("native_disasm", "mode", "pseudocode", "pdg @ sym.main"),
    ("mitm_start", "port", 9999, ["-p", "9999"]),
    ("mitm_start", "mode", "wireguard", "wireguard:"),
    ("mitm_start", "ignore_hosts", ["^pinned\\.example$"], ["--ignore-hosts", "^pinned\\.example$"]),
    ("mitm_start", "allow_hosts", ["^api\\.example$"], ["--allow-hosts", "^api\\.example$"]),
    ("mitm_start", "modify_headers", ["/~q/X-Test/1"], ["--set", "modify_headers=/~q/X-Test/1"]),
    ("mitm_start", "modify_body", ["/~s/false/true"], ["--set", "modify_body=/~s/false/true"]),
    ("mitm_install_ca", "serial", "emulator-5", ["-s", "emulator-5"]),
    ("mitm_install_ca", "module_dir", "/data/adb/modules/other", "sha256sum /data/adb/modules/other/certs/"),
    ("mitm_install_ca", "reboot", True, "reboot"),
    ("apk_decompile", "mode", "resources_only", ["--no-src"]),
    ("apk_decompile", "mode", "smali_only", ["--no-res"]),
]

# Minimal valid arguments per tool; "{SO}" is replaced with a real .so file
# because native_disasm checks existence before building argv.
BASE = {
    "adb_shell": {"command": "pm list packages -3"},
    "adb_install": {"apk_path": "/x/a.apk"},
    "adb_pull": {"remote": "/sdcard/x", "local": "/x/x"},
    "adb_push": {"local": "/x/x", "remote": "/sdcard/x"},
    "adb_ui_dump": {},
    "adb_logcat_start": {},
    "scrcpy_start": {},
    "scrcpy_screenshot": {},
    "ui_tap": {"x": 250, "y": 600},
    "ui_swipe": {"x1": 10, "y1": 20, "x2": 30, "y2": 40},
    "ui_text": {"text": "hello world"},
    "ui_key": {"key": "KEYCODE_BACK"},
    "ui_tap_text": {"text": "Add note"},
    "ui_tap_id": {"resource_id": "com.example.notes:id/fab"},
    "ui_wait_for": {"text": "Add note"},
    "native_disasm": {"so_path": "{SO}", "target": "main"},
    "mitm_start": {},
    "mitm_install_ca": {"pem_path": "{PEM}"},
    "apk_decompile": {"apk_path": "/x/a.apk"},
}

# Required/positional arguments of the covered tools: forwarding is proven by
# the base call itself (they are always in argv) or by a dedicated test.
# pem_path: the host PEM source; the push argv carrying it is proven by
# test_mitm_install_ca.py::test_stages_the_cert_and_verifies_the_copy.
# UI tools: x/y/x1/y1/x2/y2 and text/resource_id/key are positional values whose
# rendering into `input ...` is asserted by test_ui_control.py; nth, timeout_s
# and interval_ms select behaviour (match index / polling) and never reach
# argv, proven by the same file's tap/selection and wait tests.
PROP_EXEMPT = {
    "apk_path", "command", "remote", "local", "so_path", "target", "output_path", "pem_path",
    "x", "y", "x1", "y1", "x2", "y2", "text", "key", "resource_id",
    "nth", "timeout_s", "interval_ms",
    "desc", "class_name",  # ui match criteria: they select dumps, not argv
    "wireguard_port",  # mitm_start: only with mode wireguard (this matrix sets one property at a time); test_gap30_mitm_modes.py::test_wireguard_argv pins "@<port>"
    "apk_paths",  # adb_install's split set replaces apk_path (the harness only adds to BASE): test_gap24_split_install.py pins install-multiple argv
}

# Other tools whose handler path reaches subprocess, each with the reason it
# has no parametrized cases here (the drift checker still proves every schema
# property is read).
EXEMPT_ARGV = {
    "analyze_code": "dexfile-cli through DexHandler.scan_apk; compared with androguard in test_dex_reads.py",
    "find_crypto_usage": "dexfile-cli through DexHandler.scan_apk; compared with androguard in test_dex_reads.py",
    "jni_bindings": "dexfile-cli through DexHandler.scan_apk; compared with androguard in test_dex_reads.py",
    "apk_decompile_java": "positional apk_path; engine fallback covered by test_decompile_fallback",
    "apk_identify": "required positional only; apkid integration",
    "apk_scan_secrets": "required positional only; apkleaks integration",
    "android_api_extractor": "positional paths; output_format picks an output writer, not argv",
    "search_strings": "both args required (rg -e/--); no optional flags",
    "objection_run": "positional package/command; serial (-S) is proven by "
                     "test_open_items.py::test_objection_run_names_the_device_by_serial",
    "frida_attach": "the only subprocess is the fixed `adb forward --list` read of the stealth forward's owner; proven by test_open_items.py::test_frida_serial_skips_a_stealth_forward_owned_by_another_device",
    "module_dump": "adb shell pidof/cat/dd with the package (guard: Android package name regex) and integer pid and page numbers; the module name only filters maps lines and never reaches argv; covered by test_module_dump.py",
    "vuln_sweep": "deep tier's code_checks stage runs dexfile-cli xrefs/hierarchy on the guarded apk_path with class and method names from codechecks.NEEDS (fixed in code, never from the caller); covered by test_gap1_code_checks.py",
    "unpack_runtime": "dexfile-cli `info` on dump files it wrote itself under the data dir (no caller path reaches argv), plus the fixed stealth-forward read; covered by test_unpack_runtime.py",
    "frida_run_script": "the only subprocess is the fixed `adb forward --list` read of the stealth forward's owner; proven by test_open_items.py::test_frida_serial_skips_a_stealth_forward_owned_by_another_device",
    "frida_spawn": "the only subprocess is the fixed `adb forward --list` read of the stealth forward's owner; proven by test_open_items.py::test_frida_serial_skips_a_stealth_forward_owned_by_another_device",
    "frida_spawn_hluda": "the only subprocess is the fixed `adb forward --list` read of the stealth forward's owner; proven by test_open_items.py::test_frida_serial_skips_a_stealth_forward_owned_by_another_device",
    "frida_status": "the only subprocess is the fixed `adb forward --list` read of the stealth forward's owner; proven by test_open_items.py::test_frida_serial_skips_a_stealth_forward_owned_by_another_device",
    "ssl_kill_switch": "the only subprocess is the fixed `adb forward --list` read of the stealth forward's owner; proven by test_open_items.py::test_frida_serial_skips_a_stealth_forward_owned_by_another_device",
    "frida_server_push": "abi/hluda select the binary, remote_path is an adb positional",
    "adb_uninstall": "adb shell pm path/list and cmd package uninstall with the guarded package name, -k and an integer --user; argv and the system-package refusal are pinned by test_gap24_split_install.py with emulator captures",
    "frida_server": "adb shell strings built from the guarded remote_path (absolute path regex, no '..') and integer port and pid; serial goes through adb -s; covered by test_frida_server.py with the phone's and the emulator's captured output",
    "smali_patch": "the subprocess is the R7-14.3 regex worker, not a tool CLI",
    "native_strings": "strings binary with pure-Python fallback; covered by test_native_inventory",
    "native_exports": "readelf/nm positionals; covered by test_native_inventory",
    "il2cpp_dump": "positional apk/abi; Il2CppDumper integration-gated",
    "apk_read_signature": "positional only; apksigner/openssl parsing",
    "apk_build_check": "positional smali_dir/apk_path; multi-step integration lint",
    "resource_table_list": "aapt2 positional; package/type_name filter the parsed table",
    "blutter_extract": "positional paths; requires a blutter install",
    "inject_gadget": "pure-Python zip surgery; paths select entries, not argv",
    "mitm_read_flows": "filters ride a generated mitmdump --script, not argv",
    "mitm_replay": "fixed `mitmdump -n -C <scratch> -w <new>` argv; index/flow_id/edits ride a generated "
                   "script's JSON argument, proven end to end by test_gap30_mitm_modes.py::"
                   "test_replay_sends_the_edited_request against a local HTTP server",
    "mitm_stop": "only transparent mode's undo reaches adb: `iptables -D` with the rules mitm_start recorded "
                 "and `adb reverse --remove`; proven by test_gap30_mitm_modes.py::"
                 "test_transparent_adds_and_removes_exactly_its_rules",
    "mitm_export_har": "capture/output positionals via the mitmproxy io library",
    "mitm_install_ca": "pem_path is the host PEM source; the push argv carrying it is proven by "
                       "test_mitm_install_ca.py::test_stages_the_cert_and_verifies_the_copy",
    "traffic_diagnose": "read-only adb probes (settings/reverse/proc/ls/cat/dumpsys); serial, port and "
                        "pem_path are proven by test_traffic_diagnose.py",
    "proxypin_connect": "no tool CLI: adb side calls are forward/pidof/dumpsys/monkey; MCP calls ride HTTP (test_proxypin)",
    "proxypin_status": "same bridge: adb pidof/dumpsys + MCP over HTTP (test_proxypin)",
    "proxypin_tools": "same bridge: MCP tools/list over HTTP (test_proxypin)",
    "proxypin_call": "same bridge: arguments validated against the live schema, then MCP over HTTP (test_proxypin)",
    "adb_transport": "adb argv per action (connect/disconnect/tcpip/usb/devices/mdns) is proven by "
                     "the argv-log assertions in test_adb_transport.py",
    "ui_tap_selector": "dump+tap argv proven by test_ui_control.py::test_ui_tap_selector_*; "
                       "criteria args select tree matches, not argv",
    "ui_wait_idle": "no argv beyond the shared dump command; timeout_s/match_percentage/interval_ms "
                    "pace the poll loop (behavior tests in test_ui_control.py)",
    "ui_wait_for": "the dump argv is shared with adb_ui_dump's CASE row; the new desc/class_name/nth "
                   "criteria select matches in the parsed tree (test_ui_control.py)",
    "adb_send_intent": "the am argv (quoting, extras typing, flag combining) is proven by the argv-log "
                       "assertions in test_send_intent.py",
    "adb_app_launch": "the resolve/monkey/am argv is proven by test_app_and_scroll.py",
    "adb_app_stop": "the force-stop argv is proven by test_app_and_scroll.py",
    "adb_app_clear": "the pm clear argv is proven by test_app_and_scroll.py",
    "adb_app_pull": "the pm path, dumpsys and pull argv are asserted in test_app_pull.py",
    "adb_app_data": "the su/run-as tar argv, with and without the cache excludes, is asserted in test_app_data.py",
    "adb_crash_log": "logcat, dropbox and tombstone reads are answered by argv in test_crash_log.py",
    "content_query": "the quoted `content query` shell line is asserted in test_content_query.py",
    "adb_app_foreground": "dumpsys reads only; the source preference is proven by test_app_and_scroll.py",
    "ui_scroll_to": "the direction swipe argv is asserted per direction in test_app_and_scroll.py; "
                    "criteria args select tree matches, not argv",
    "ui_scroll": "direction/amount/variance select the swipe argv, asserted per direction in test_device_extra.py",
    "ui_long_press": "the same-point swipe argv is asserted in test_device_extra.py",
    "ui_double_tap": "the one-shell double tap is asserted in test_device_extra.py",
    "ui_drag": "the draganddrop argv is asserted in test_device_extra.py",
    "adb_open_uri": "delegates to adb_send_intent (test_send_intent.py); the VIEW argv is asserted in test_device_extra.py",
    "adb_apps": "pm list packages -3/-s and the dumpsys reads are asserted in test_device_extra.py",
    "ui_open_panel": "the cmd statusbar argv per panel is asserted in test_device_extra.py",
    "ui_dismiss_keyboard": "dumpsys input_method read and the BACK keyevent are asserted in test_device_extra.py",
    "adb_power": "the wake/sleep keyevents and dismiss-keyguard are asserted in test_device_extra.py",
    "ui_screenshot_annotated": "the screencap and dump argv are scrcpy_screenshot's and adb_ui_dump's; drawing is "
                               "tested over synthetic PNGs in test_device_extra.py",
    "ui_node_screenshot": "screencap and dump argv shared with scrcpy_screenshot/adb_ui_dump; selector args pick a "
                          "tree node, cropping tested in test_device_extra.py",
    "ui_node_action": "no CLI argv beyond the resident service start; the /action query per argument is asserted "
                      "in test_device_extra.py",
    "ui_node_info": "same resident-service query path as ui_node_action (test_device_extra.py)",
    "ui_find": "argv is ui_tap_selector's dry_run dump; the argument mapping is asserted in test_device_extra.py",
    "adb_connect": "adb_transport connect's argv (test_ui_control.py); the mapping is asserted in test_device_extra.py",
    "adb_disconnect": "adb_transport disconnect's argv; the mapping is asserted in test_device_extra.py",
    "adb_mdns_connect": "no arguments; adb_transport mdns's argv",
    "adb_switch_transport": "adb_transport to_wifi/to_usb argv; the to/port mapping is asserted in test_device_extra.py",
    "rasp_identify": "positional only",
    "apk_merge_splits": "single CLI wrapper; the argv contract (-clean-meta/-validate-modules/"
                        "-extractNativeLibs/-vrd and the positional -i/-o) is proven by the "
                        "fake-_run assertions in test_apkeditor.py",
    "hermes_decode": "positional paths; decoder pipeline and function/modules selector argv tested "
                     "in test_hermes_decode.py",
    "apk_rebuild_sign": "positional smali_dir; apktool build + sign pipeline",
    "apk_sign": "positional; keystore resolved from config",
    "adb_devices": "no arguments; single adb positional",
    "runtime_monitor": "adb device-state/logcat helpers plus Frida monitor; arguments and cleanup are covered by "
                        "test_runtime_monitor.py",
}

_CLASSES = {
    "adb_shell": device_mod.DeviceHandler,
    "adb_install": device_mod.DeviceHandler,
    "adb_pull": device_mod.DeviceHandler,
    "adb_push": device_mod.DeviceHandler,
    "adb_ui_dump": device_mod.DeviceHandler,
    "adb_logcat_start": device_mod.DeviceHandler,
    "scrcpy_start": device_mod.DeviceHandler,
    "scrcpy_screenshot": device_mod.DeviceHandler,
    "ui_tap": device_mod.DeviceHandler,
    "ui_swipe": device_mod.DeviceHandler,
    "ui_text": device_mod.DeviceHandler,
    "ui_key": device_mod.DeviceHandler,
    "ui_tap_text": device_mod.DeviceHandler,
    "ui_tap_id": device_mod.DeviceHandler,
    "ui_wait_for": device_mod.DeviceHandler,
    "native_disasm": native_mod.NativeHandler,
    "mitm_start": network_mod.NetworkHandler,
    "mitm_install_ca": network_mod.NetworkHandler,
    "apk_decompile": static_mod.StaticHandler,
}


# ── subprocess-reaching analysis (the classification guard) ───────────────

def _argv_tools() -> set[str]:
    """Tools whose handler path reaches subprocess.run/call/Popen."""
    functions: dict[str, list[ast.FunctionDef]] = {}
    for path in sorted(HANDLERS_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                functions.setdefault(node.name, []).append(node)

    def calls_subprocess(fn: ast.FunctionDef) -> bool:
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in _SUBPROCESS_CALLS:
                    value = node.func.value
                    if isinstance(value, ast.Name) and value.id in ("subprocess", "sp"):
                        return True
                    if isinstance(value, ast.Attribute) and value.attr == "subprocess":
                        return True
        return False

    def callee_names(fn: ast.FunctionDef) -> set[str]:
        out: set[str] = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    out.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    out.add(node.func.attr)
        return out

    reaches = {name: any(calls_subprocess(fn) for fn in fns) for name, fns in functions.items()}
    for _ in range(10):
        changed = False
        for name, fns in functions.items():
            if reaches[name]:
                continue
            for fn in fns:
                if any(reaches.get(callee, False) for callee in callee_names(fn)):
                    reaches[name] = True
                    changed = True
        if not changed:
            break
    return {schema["name"] for schema in TOOL_SCHEMAS if reaches.get(schema["name"], False)}


# ── fakes ─────────────────────────────────────────────────────────────────

_UI_XML = (
    '<?xml version="1.0"?><hierarchy rotation="0">'
    '<node text="" resource-id="" class="android.widget.FrameLayout" '
    'package="com.example.notes" content-desc="" clickable="false" bounds="[0,0][1080,2400]">'
    '<node text="" resource-id="com.example.notes:id/fab" class="android.widget.Button" '
    'package="com.example.notes" content-desc="Add note" clickable="true" '
    'bounds="[900,2200][1050,2350]"/>'
    '</node></hierarchy>'
)


def _prepare(tool: str, monkeypatch, calls: dict) -> None:
    if tool in ("adb_shell", "adb_install", "adb_pull", "adb_push", "adb_ui_dump",
                "ui_tap", "ui_swipe", "ui_text", "ui_key",
                "ui_tap_text", "ui_tap_id", "ui_wait_for"):
        monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
        monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")

        def fake_adb(*args, serial=None, timeout=120):  # noqa: ARG001
            cmd = ["adb"] + (["-s", serial] if serial else []) + list(args)
            # Multi-call flows (ui_text clear, the two-step dump fallback)
            # concatenate: every fragment check still finds its own
            # contiguous call.
            calls["argv"] = calls.get("argv", []) + cmd
            if "dump" in args or "cat" in args:
                return SimpleNamespace(returncode=0, stdout=_UI_XML, stderr="")
            return SimpleNamespace(returncode=0, stdout="Success", stderr="")

        monkeypatch.setattr(device_mod, "_adb", fake_adb)
    elif tool == "adb_logcat_start":
        monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
        monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
        monkeypatch.setattr(device_mod.time, "sleep", lambda seconds: None)

        def fake_popen(cmd, **kwargs):
            calls["argv"] = cmd
            # alive: adb_logcat_start checks poll after the startup pause
            return SimpleNamespace(stdout=io.StringIO(""), stderr=io.StringIO(""), pid=4242,
                                   poll=lambda: None)

        monkeypatch.setattr(device_mod.subprocess, "Popen", fake_popen)
    elif tool == "scrcpy_start":
        monkeypatch.setattr(shutil, "which", lambda name: f"/fake/{name}")

        def fake_scrcpy_popen(cmd, **kwargs):
            calls["argv"] = cmd
            return SimpleNamespace(pid=4242, poll=lambda: None)  # alive: mitm_start checks poll (R7-15)

        monkeypatch.setattr(device_mod.subprocess, "Popen", fake_scrcpy_popen)
    elif tool == "scrcpy_screenshot":
        monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
        monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")

        def fake_run(cmd, **kwargs):
            calls["argv"] = cmd
            return SimpleNamespace(returncode=0, stdout=_MIN_PNG, stderr=b"")

        monkeypatch.setattr(device_mod.subprocess, "run", fake_run)
    elif tool == "native_disasm":
        monkeypatch.setattr(native_mod, "_check", lambda name: True)

        def fake_r2(cmd, **kwargs):
            calls["argv"] = cmd
            return SimpleNamespace(returncode=0, stdout="disasm", stderr="")

        monkeypatch.setattr(native_mod.subprocess, "run", fake_r2)
    elif tool == "mitm_start":
        monkeypatch.setattr(network_mod, "_check_tool", lambda name: True)
        states = iter([False, True])  # free before the start, listening after it
        monkeypatch.setattr(network_mod, "_host_port_open", lambda *a, **k: (next(states), ""))
        monkeypatch.setattr(network_mod.time, "sleep", lambda seconds: None)
        udp = iter([False, True])  # wireguard: UDP port free before the start, bound after it
        monkeypatch.setattr(network_mod, "_udp_port_taken", lambda port: next(udp, True))

        def fake_mitm_popen(cmd, **kwargs):
            calls["argv"] = cmd
            return SimpleNamespace(pid=4242, poll=lambda: None)  # alive: mitm_start checks poll (R7-15)

        monkeypatch.setattr(network_mod.subprocess, "Popen", fake_mitm_popen)
    elif tool == "mitm_install_ca":
        monkeypatch.setattr(network_mod, "_check_tool", lambda name: True)
        monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
        monkeypatch.setattr(device_mod, "_adb_bin", lambda: "adb")
        monkeypatch.setattr(network_mod.time, "sleep", lambda seconds: None)
        # several adb calls per run: record the whole history (concatenated)
        # so argv fragments from any call match; openssl is not recorded.
        state: dict = {"pem": None}

        def fake_install_adb(*args, serial=None, timeout=120):  # noqa: ARG001
            cmd = ["adb"] + (["-s", serial] if serial else []) + list(args)
            calls.setdefault("argv", []).extend(cmd)
            head = args[0] if args else ""
            joined = " ".join(args)
            if head == "push":
                state["pem"] = args[1]
                return SimpleNamespace(returncode=0, stdout="pushed", stderr="")
            if head in ("reboot", "wait-for-device"):
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if "module.prop" in joined:
                return SimpleNamespace(returncode=0, stdout="module.prop", stderr="")
            if "sha256sum" in joined:
                if state["pem"] is None:
                    return SimpleNamespace(returncode=1, stdout="", stderr="not staged")
                digest = hashlib.sha256(Path(state["pem"]).read_bytes()).hexdigest()
                return SimpleNamespace(returncode=0, stdout=f"{digest}  x", stderr="")
            if "getprop sys.boot_completed" in joined:
                return SimpleNamespace(returncode=0, stdout="1", stderr="")
            if "cp " in joined:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if "cacerts" in joined:
                return SimpleNamespace(returncode=0, stdout="staged", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_install_openssl(cmd, **kwargs):  # noqa: ARG001
            if "-subject_hash_old" in " ".join(cmd):
                return SimpleNamespace(returncode=0, stdout="c8750f0d\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="subject=CN=mitmproxy, O=mitmproxy\n", stderr="")

        monkeypatch.setattr(device_mod, "_adb", fake_install_adb)
        monkeypatch.setattr(network_mod.subprocess, "run", fake_install_openssl)
    elif tool == "apk_decompile":
        import android_re_mcp.handlers.apktoolbin as apktoolbin

        monkeypatch.setattr(
            apktoolbin, "resolve_apktool",
            lambda *a, **k: (["java", "-jar", "/fake/apktool.jar"], "2.12.1"))

        def fake_apktool(cmd, **kwargs):
            calls["argv"] = cmd
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(static_mod.subprocess, "run", fake_apktool)
    else:
        raise AssertionError(f"no fake recipe for {tool}")


@pytest.fixture
def so_file(tmp_path):
    path = tmp_path / "libtest.so"
    path.write_bytes(b"\x7fELF" + b"\x00" * 64)
    return path


@pytest.fixture
def pem_file(tmp_path):
    path = tmp_path / "ca.pem"
    path.write_bytes(b"-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n")
    return path


def _call(tool: str, args: dict, monkeypatch, so_file, pem_file) -> tuple[dict, list]:
    calls: dict = {}
    _prepare(tool, monkeypatch, calls)
    resolved = {
        key: (value.replace("{SO}", str(so_file)).replace("{PEM}", str(pem_file))
              if isinstance(value, str) else value)
        for key, value in args.items()
    }
    result = getattr(_CLASSES[tool](), tool)(resolved)
    return result, calls.get("argv", [])


def _matches(argv: list, fragment) -> bool:
    if isinstance(fragment, str):
        return any(fragment in element for element in argv)
    n = len(fragment)
    return any(list(argv[i:i + n]) == list(fragment) for i in range(len(argv) - n + 1))


# ── the passthrough matrix ────────────────────────────────────────────────

@pytest.mark.parametrize(
    "tool,arg,value,fragment",
    CASES,
    ids=[f"{tool}-{arg}" for tool, arg, _value, _fragment in CASES],
)
def test_argument_reaches_cli_argv(monkeypatch, so_file, pem_file, tool, arg, value, fragment):
    result, argv = _call(tool, {**BASE[tool], arg: value}, monkeypatch, so_file, pem_file)
    assert result.get("status") == "ok", result
    assert _matches(argv, fragment), argv


@pytest.mark.parametrize(
    "tool,arg,value,fragment",
    CASES,
    ids=[f"{tool}-{arg}" for tool, arg, _value, _fragment in CASES],
)
def test_omitted_argument_emits_no_cli_fragment(monkeypatch, so_file, pem_file,
                                                tool, arg, value, fragment):
    result, argv = _call(tool, BASE[tool], monkeypatch, so_file, pem_file)
    assert result.get("status") == "ok", result
    assert not _matches(argv, fragment), argv


def test_adb_shell_command_arrives_as_one_argument(monkeypatch):
    """R7-8: the command is ONE argv element — adb joins its shell
    arguments with spaces on the device, so splitting here loses the
    command's own quoting. The command is never shell-evaluated by the
    host; the DEVICE's shell parses the string, so device-side operators
    inside it DO evaluate on the device (documented since the 1.11.0
    change and in the Unreleased doc round)."""
    calls: dict = {}
    _prepare("adb_shell", monkeypatch, calls)
    handler = device_mod.DeviceHandler()
    result = handler.adb_shell({"command": 'pm grant "com.example app" android.permission.X'})
    assert result["status"] == "ok", result
    assert calls["argv"][1:3] == ["shell", 'pm grant "com.example app" android.permission.X']
    assert "; rm -rf /" not in calls["argv"]

    result = handler.adb_shell({"command": "echo a; b"})
    assert result["status"] == "ok", result
    assert calls["argv"][-1] == "echo a; b"  # the operator survives as data, not as syntax


# ── guards ────────────────────────────────────────────────────────────────

def test_every_covered_property_is_tested_or_exempt():
    covered = {(tool, arg) for tool, arg, *_ in CASES}
    missing = []
    for schema in TOOL_SCHEMAS:
        tool = schema["name"]
        if tool not in BASE:
            continue
        for prop in schema["inputSchema"].get("properties", {}):
            if prop not in PROP_EXEMPT and (tool, prop) not in covered:
                missing.append((tool, prop))
    assert not missing, f"untested argv-tool properties: {missing}"


def test_every_subprocess_tool_is_classified():
    """Any tool whose handler shells out must be covered or exempted here.

    The set is computed from the AST (handler call graph → subprocess), so a
    new tool that builds a CLI argv fails this guard until it is classified.
    Dex-side tools are classified by test_dex_passthrough; this file only
    stale-checks its own entries.
    """
    computed = _argv_tools()
    ours = set(BASE) | set(EXEMPT_ARGV)
    dex_side = set(dex_passthrough.BASE) | set(dex_passthrough.OUT_OF_SCOPE)
    unclassified = computed - ours - dex_side
    assert not unclassified, {"unclassified": sorted(unclassified)}
    stale = ours - computed
    assert not stale, {"stale": sorted(stale)}
