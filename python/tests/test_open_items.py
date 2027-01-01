"""Open items after 1.18.0 (reports/open-items-2026-12-21.md): one test per fixed item."""

from __future__ import annotations

from android_re_mcp.handlers import dynamic as dynamic_mod
from android_re_mcp.setup import check_tools


# ── 1: check_tools finds the frida-server file frida_server_push pushes ──────

def test_check_tools_frida_server_row_takes_the_release_file_name(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(tmp_path))
    monkeypatch.setattr(dynamic_mod, "_tools_dir", lambda: tmp_path)
    row = check_tools.check_all_tools(read_only=True)["tools"]["frida-server (host binary)"]
    assert row["available"] is False
    # the name the Frida release uses, and the only one frida_server_push accepts
    (tmp_path / "frida-server-17.32.1-android-arm64.xz").write_bytes(b"x")
    row = check_tools.check_all_tools(read_only=True)["tools"]["frida-server (host binary)"]
    assert row["available"] is True and row["path"].endswith("frida-server-17.32.1-android-arm64.xz")
    assert dynamic_mod.find_frida_server("17.32.1", "android-arm64") is not None


def test_find_frida_server_keeps_the_version_and_abi_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(dynamic_mod, "_tools_dir", lambda: tmp_path)
    (tmp_path / "frida-server").write_bytes(b"x")  # no version or ABI: never pushed
    (tmp_path / "frida-server-16.1.11-android-arm64").write_bytes(b"x")
    assert dynamic_mod.find_frida_server("16.1.1", "android-arm64") is None
    assert dynamic_mod.find_frida_server("16.1.11", "android-arm") is None
    assert dynamic_mod.find_frida_server("16.1.11", "android-arm64").name == "frida-server-16.1.11-android-arm64"
    assert dynamic_mod.find_frida_server("16.1.11", "android-arm64", hluda=True) is None


def test_find_frida_server_skips_checksum_and_signature_files(tmp_path, monkeypatch):
    monkeypatch.setattr(dynamic_mod, "_tools_dir", lambda: tmp_path)
    for name in ("frida-server-17.32.1-android-arm64.xz.asc", "frida-server-17.32.1-android-arm64.xz.sha256"):
        (tmp_path / name).write_bytes(b"x")
    assert dynamic_mod.find_frida_server("17.32.1", "android-arm64") is None  # was the .asc file
    (tmp_path / "frida-server-17.32.1-android-arm64.xz").write_bytes(b"x")
    assert dynamic_mod.find_frida_server("17.32.1", "android-arm64").name == "frida-server-17.32.1-android-arm64.xz"


# ── 2: a missing optional row does not degrade check_tools ──────────────────

def test_a_missing_optional_row_does_not_degrade_check_tools():
    rows = [check_tools.ToolStatus(name="adb", kind="binary", available=True, used_by=["adb_shell"]),
            check_tools._optional(check_tools.ToolStatus(name="medusa", kind="binary", available=False))]
    out = check_tools._rollup(rows)
    assert out["status"] == "ok"
    assert out["summary"] == {"total": 2, "available": 1, "missing": 1, "missing_optional": 1}
    assert out["tools"]["medusa"]["optional"] is True
    rows.append(check_tools.ToolStatus(name="jadx", kind="binary", available=False, used_by=["apk_decompile_java"]))
    assert check_tools._rollup(rows)["status"] == "degraded"


def test_medusa_is_the_optional_row():
    # zipalign (GAP-23) is optional too: without a -P zipalign, signing aligns libraries in Python
    rows = check_tools.check_all_tools(read_only=True)["tools"]
    assert sorted(name for name, row in rows.items() if row["optional"]) == ["medusa", "zipalign"]


# ── 5: ui_key refuses a numeric code no KeyEvent constant has ────────────────

def test_ui_key_refuses_a_numeric_code_android_does_not_have():
    from android_re_mcp.handlers.device import DeviceHandler, _normalize_keycode

    assert _normalize_keycode("66") == ("66", None)
    assert _normalize_keycode("341") == ("341", None)  # KEYCODE_CONTEXTUAL_QUERY, the last in android-37.2
    for bad in ("0", "342", "99999"):
        key, error = _normalize_keycode(bad)
        assert key is None and "1-341" in error, bad
    out = DeviceHandler().ui_key({"key": "342"})
    assert out["status"] == "error" and out["reason"] == "invalid_argument"


# ── 6: pruning finished shell jobs while another reader prunes ───────────────

def test_shell_prune_survives_a_job_pruned_by_another_reader():
    from android_re_mcp.handlers.device import DeviceHandler

    class Racing(dict):
        """items() hands out a snapshot, then another reader thread pops a job."""

        def items(self):
            snapshot = list(super().items())
            self.pop(snapshot[0][0], None)
            return snapshot

    handler = DeviceHandler()
    jobs = Racing()
    for jid in range(1, DeviceHandler._SHELL_MAX_FINISHED + 3):
        jobs[jid] = {"state": "exited", "started": float(jid)}
    handler._shell_jobs = jobs
    handler._shell_prune_finished()  # raised KeyError
    assert len(jobs) <= DeviceHandler._SHELL_MAX_FINISHED


# ── 7: newlines survive the resident dump and keep one report line ───────────

def test_the_service_writes_newlines_as_character_references():
    from pathlib import Path

    source = (Path(__file__).parents[1] / "src/android_re_mcp/assets/UiDumpService.java").read_text()
    body = source[source.index("private static String attr("):]
    for ref in ("&#10;", "&#13;", "&#9;"):
        assert ref in body
    assert "case '\\uFFFF'" in body


def test_a_text_with_a_newline_keeps_one_report_line(monkeypatch):
    from android_re_mcp.handlers import device as dev

    xml = ("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n<hierarchy rotation=\"0\" windows=\"1\">"
           "<window id=\"1\" type=\"APPLICATION\" pkg=\"com.x\" title=\"\" layer=\"0\" active=\"true\" focused=\"true\">\n"
           "<node index=\"0\" text=\"Line one&#10;Line two\" class=\"android.widget.TextView\" package=\"com.x\" "
           "content-desc=\"\" clickable=\"true\" bounds=\"[0,0][100,50]\"/>\n</window>\n</hierarchy>\n")
    parsed, tree = dev._parse_ui_xml(dev._ui_xml_text(xml), "adb_ui_dump")
    assert parsed["elements"][0]["text"] == "Line one\nLine two"
    parsed["_tree"] = tree
    handler = dev.DeviceHandler()
    monkeypatch.setattr(handler, "_dump_ui", lambda serial, tool: parsed)
    monkeypatch.setattr(handler, "_screen_info", lambda serial: "")
    report = handler.adb_ui_dump({})["output"]["report"]
    line = next(line for line in report.splitlines() if "Line one" in line)
    assert '"Line one\\nLine two"' in line


def test_the_service_attr_round_trips_through_the_dump_parser(tmp_path):
    """Compile UiDumpService.attr() as it is in the source and parse what it writes."""
    import re
    import subprocess
    from pathlib import Path

    import pytest

    from android_re_mcp.clitools import find_cli
    from android_re_mcp.handlers import device as dev

    javac, java = find_cli("javac"), find_cli("java")
    if not javac or not java:
        pytest.skip("needs a JDK")
    source = (Path(__file__).parents[1] / "src/android_re_mcp/assets/UiDumpService.java").read_text()
    method = re.search(r"    private static String attr\(String value\) \{.*?\n    \}\n", source, re.S).group(0)
    (tmp_path / "Attr.java").write_text(
        "public class Attr {\n" + method +
        "    public static void main(String[] a) throws Exception {\n"
        "        String text = \"Line one\\nLine two\\r\\tend\\uFFFF\\u0001\";\n"
        "        String xml = \"<?xml version='1.0' encoding='UTF-8' ?><hierarchy rotation=\\\"0\\\">\"\n"
        "            + \"<node index=\\\"0\\\" text=\\\"\" + attr(text) + \"\\\" class=\\\"android.widget.TextView\\\" \"\n"
        "            + \"package=\\\"com.x\\\" content-desc=\\\"\\\" bounds=\\\"[0,0][10,10]\\\"/></hierarchy>\";\n"
        "        java.nio.file.Files.write(java.nio.file.Paths.get(a[0]), xml.getBytes(\"UTF-8\"));\n"
        "    }\n}\n")
    subprocess.run([javac, "-d", str(tmp_path), str(tmp_path / "Attr.java")], check=True, capture_output=True)
    subprocess.run([java, "-cp", str(tmp_path), "Attr", str(tmp_path / "out.xml")], check=True, capture_output=True)
    xml = (tmp_path / "out.xml").read_text(encoding="utf-8")
    parsed, _tree = dev._parse_ui_xml(dev._ui_xml_text(xml), "adb_ui_dump")
    assert parsed["elements"][0]["text"] == "Line one\nLine two\r\tend\ufffd "


# ── 8: a window drawn above covers a node ────────────────────────────────────

_TWO_WINDOWS = (
    "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n<hierarchy rotation=\"0\" windows=\"2\">"
    "<window id=\"7\" type=\"1\" pkg=\"com.x\" title=\"App\" layer=\"{app}\" active=\"false\" focused=\"false\">"
    "<node index=\"0\" text=\"\" class=\"android.widget.FrameLayout\" package=\"com.x\" content-desc=\"\" "
    "clickable=\"false\" enabled=\"true\" bounds=\"[0,0][1080,2400]\">"
    "<node index=\"0\" text=\"Buy\" class=\"android.widget.Button\" package=\"com.x\" content-desc=\"\" "
    "clickable=\"true\" enabled=\"true\" bounds=\"[100,1000][980,1200]\"/></node></window>"
    "<window id=\"9\" type=\"1\" pkg=\"com.x\" title=\"Dialog\" layer=\"{dialog}\" active=\"true\" focused=\"true\">"
    "<node index=\"0\" text=\"\" class=\"android.widget.FrameLayout\" package=\"com.x\" content-desc=\"\" "
    "clickable=\"true\" enabled=\"true\" bounds=\"[50,800][1030,1600]\">"
    "<node index=\"0\" text=\"OK\" class=\"android.widget.Button\" package=\"com.x\" content-desc=\"\" "
    "clickable=\"true\" enabled=\"true\" bounds=\"[400,1400][680,1550]\"/></node></window></hierarchy>\n")


def test_a_node_under_a_dialog_window_is_not_tappable():
    from android_re_mcp.handlers import device as dev
    from android_re_mcp.handlers import uitree

    for app, dialog, expected in ((0, 1, False), (1, 0, True)):
        _parsed, tree = dev._parse_ui_xml(dev._ui_xml_text(_TWO_WINDOWS.format(app=app, dialog=dialog)), "t")
        buy = next(n for root in tree for n in uitree.iter_nodes(root) if n.text == "Buy")
        root = dev.DeviceHandler._tree_root_for(tree, buy)
        assert uitree.is_tappable(root, buy) is True  # its own window alone says yes
        assert uitree.is_tappable(root, buy, tree) is expected, (app, dialog)


def test_ui_tap_selector_dry_run_reports_a_button_under_a_dialog(monkeypatch):
    from android_re_mcp.handlers import device as dev

    parsed, tree = dev._parse_ui_xml(dev._ui_xml_text(_TWO_WINDOWS.format(app=0, dialog=1)), "ui_tap_selector")
    parsed["_tree"] = tree
    handler = dev.DeviceHandler()
    monkeypatch.setattr(handler, "_dump_ui", lambda serial, tool, **kw: parsed)
    out = handler.ui_tap_selector({"text": "Buy", "dry_run": True})
    assert out["status"] == "ok"
    assert [m["tappable"] for m in out["output"]["matches"]] == [False]


# ── 9: the one-shot dump reports an EditText as editable ─────────────────────

# A node line from a real one-shot `uiautomator dump` on f982678d (Android 16), with only the
# class (and text) changed: the one-shot dumper writes no editable attribute.
_ONE_SHOT_NODE = ('<node index="0" text="{text}" resource-id="android:id/button1" class="{cls}" '
                  'package="com.oplus.ota" content-desc="" checkable="false" checked="false" clickable="true" '
                  'enabled="{enabled}" focusable="true" focused="false" scrollable="false" long-clickable="false" '
                  'password="false" selected="false" bounds="[140,2324][1100,2478]" drawing-order="1" hint="" />')


def _one_shot(**node):
    from android_re_mcp.handlers import device as dev

    xml = ("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation=\"0\">"
           + _ONE_SHOT_NODE.format(**node) + "</hierarchy>")
    parsed, _tree = dev._parse_ui_xml(dev._ui_xml_text(xml), "adb_ui_dump")
    return parsed["elements"][0]


def test_a_one_shot_edittext_is_editable():
    assert _one_shot(text="Search", cls="android.widget.EditText", enabled="true").get("editable") == "true"
    assert _one_shot(text="q", cls="android.widget.AutoCompleteTextView", enabled="true").get("editable") == "true"
    # a disabled field, and a button, are not
    assert "editable" not in _one_shot(text="Search", cls="android.widget.EditText", enabled="false")
    assert "editable" not in _one_shot(text="Later", cls="android.widget.Button", enabled="true")


def test_the_resident_editable_attribute_still_wins():
    from android_re_mcp.handlers import device as dev

    xml = ("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation=\"0\">"
           '<node index="0" text="read only" class="android.widget.EditText" package="com.x" content-desc="" '
           'clickable="true" enabled="true" editable="false" bounds="[0,0][10,10]"/></hierarchy>')
    parsed, _tree = dev._parse_ui_xml(dev._ui_xml_text(xml), "adb_ui_dump")
    assert "editable" not in parsed["elements"][0]


# ── 18: a result that json cannot encode as is ───────────────────────────────

def test_run_tool_encodes_a_result_holding_a_path_or_bytes():
    import asyncio
    import json
    from pathlib import Path

    from android_re_mcp import server

    out = asyncio.run(server._run_tool(
        "check_tools", {}, {"check_tools": lambda args: {"status": "ok", "path": Path("/x/y"), "raw": {1, 2}}}, {}))
    body = json.loads(out.content[0].text)
    assert out.is_error is False and body["path"] == "/x/y"

    looped: dict = {"status": "ok"}
    looped["self"] = looped
    out = asyncio.run(server._run_tool("check_tools", {}, {"check_tools": lambda args: looped}, {}))
    body = json.loads(out.content[0].text)
    assert out.is_error is True and body["reason"] == "tool_exception"


# ── 14: so_xrefs resolves x86_64 [rip+disp] operands ─────────────────────────

# the encodings capstone 5.0.7 prints as the comments say (checked when this test was written)
_RIP_CODE = bytes.fromhex(
    "488d05f40f0000"   # 0x1000 lea rax, [rip + 0xff4]            -> 0x1ffb
    "488b05f0ffffff"   # 0x1007 mov rax, qword ptr [rip - 0x10]   -> 0xffe
    "ff15e20f0000"     # 0x100e call qword ptr [rip + 0xfe2]      -> 0x1ff6
    "8b0514000000")    # 0x1014 mov eax, dword ptr [rip + 0x14]   -> 0x102e


def test_so_xrefs_resolves_rip_relative_operands(tmp_path):
    import pytest

    pytest.importorskip("capstone")
    from test_sosec import _elf64

    from android_re_mcp.handlers.sosec import SoSecHandler

    so = tmp_path / "libx.so"
    so.write_bytes(_elf64([(".text", _RIP_CODE, 0x1000, 0x6)], machine=62))
    for target, insn in (("0x1ffb", "lea rax, [rip + 0xff4]"), ("0xffe", "mov rax, qword ptr [rip - 0x10]"),
                         ("0x1ff6", "call qword ptr [rip + 0xfe2]"), ("0x102e", "mov eax, dword ptr [rip + 0x14]")):
        out = SoSecHandler().so_xrefs({"so_path": str(so), "address": target})["output"]
        assert [(r["kind"], r["insn"]) for r in out["refs"]] == [("rip-relative", insn)], target


# ── 15: evidence past the 25-entry cap is reported, not dropped silently ─────

def test_findings_report_the_evidence_the_cap_left_out():
    from android_re_mcp.handlers.findings import FindingsHandler

    def entries(start, n):
        return [{"tool": "search_strings", "location": f"classes.dex @{i}", "provenance": "static_observed"}
                for i in range(start, start + n)]

    base = {"package": "com.example.cap", "title": "Hard-coded key", "masvs": ["MASVS-CRYPTO-2"],
            "severity": "high"}
    first = FindingsHandler().findings_add({**base, "evidence": entries(0, 20)})["output"]
    assert "evidence_dropped" not in first
    again = FindingsHandler().findings_add({**base, "evidence": entries(15, 10)})["output"]  # 5 known, 5 new
    assert again["duplicate"] is True and "evidence_dropped" not in again
    assert len(again["finding"]["evidence"]) == 25
    full = FindingsHandler().findings_add({**base, "evidence": entries(30, 3)})["output"]
    assert full["evidence_dropped"] == 3 and "at most 25" in full["hint"]
    upd = FindingsHandler().findings_update({"package": "com.example.cap", "finding_id": first["finding_id"],
                                             "evidence": entries(40, 2) + entries(0, 1)})["output"]
    assert upd["evidence_dropped"] == 2


# ── 16: a symbol relocation's addend is part of the pointer ──────────────────

def test_jni_table_pointers_from_abs64_relocations_keep_their_addend():
    """libjni_addend.so (build_jni_fixture.sh, NDK 27.2 aarch64 clang): readelf -r shows
    R_AARCH64_ABS64 exported_names + 4, exported_sigs + 2 and addend_fn + 0 for the one table row."""
    from pathlib import Path

    import pytest

    pytest.importorskip("elftools")
    from android_re_mcp.handlers import jni

    rows, unknowns = jni._jni_tables(Path(__file__).parent / "fixtures" / "libjni_addend.so")
    assert unknowns == []
    assert [(r["name"], r["descriptor"], r["fn_address"], r["fn_executable"]) for r in rows] == [
        ("addendName", "(I)V", 0x16e8, True)]


# ── 17: a patched .so keeps its file mode ────────────────────────────────────

def test_a_patched_library_keeps_its_mode(tmp_path):
    import os
    import stat

    from test_sosec import _elf64_phdr

    from android_re_mcp.handlers.sosec import SoSecHandler

    so = tmp_path / "libtarget.so"
    so.write_bytes(_elf64_phdr([(1, 5, b"hello\n\x00")]))
    os.chmod(so, 0o755)
    old_umask = os.umask(0o022)
    try:
        out = SoSecHandler().native_patch_string({
            "so_path": str(so), "expected_text": "hello", "replacement_text": "bye"})
        assert out["status"] == "ok", out
        assert stat.S_IMODE(so.stat().st_mode) == 0o755  # in place
        copy = tmp_path / "libcopy.so"
        out = SoSecHandler().native_patch_string({
            "so_path": str(so), "expected_text": "bye", "replacement_text": "hey", "output_path": str(copy)})
        assert out["status"] == "ok", out
        assert stat.S_IMODE(copy.stat().st_mode) == 0o755  # a new file takes the source's mode
    finally:
        os.umask(old_umask)


# ── 19: frida_detach drops the queued lines with the held-back ones ──────────

def test_frida_detach_discards_all_unread_output_and_says_so(monkeypatch):
    from android_re_mcp.handlers.dynamic import DynamicHandler

    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "2")

    class Session:
        def detach(self):
            pass

    handler = DynamicHandler()
    handler._frida_session = Session()
    for i in range(5):
        handler._output_queue.put(f"line {i}")
    assert handler.frida_read_output({})["output"]["messages"] == ["line 0", "line 1"]  # 3 held back
    handler._output_queue.put("line 5")  # arrives after the read
    out = handler.frida_detach({})["output"]
    assert out["detached"] is True and out["unread_discarded"] == 4
    assert handler.frida_read_output({})["output"]["messages"] == []  # was ["line 5"]: a tail without its head


# ── found on f982678d: Frida tools picked the first USB device ───────────────

def test_frida_tools_refuse_to_guess_between_two_usb_devices(monkeypatch):
    import sys
    import types

    from android_re_mcp.handlers.dynamic import DynamicHandler

    picked = []

    class Device:
        def __init__(self, ident):
            self.id, self.type, self.name = ident, "usb", ident

        def attach(self, target):
            picked.append(self.id)
            raise RuntimeError("stop after the device choice")

        def enumerate_processes(self):
            return []

    class Manager:
        def add_remote_device(self, endpoint, **kw):  # the stealth 127.0.0.1:31337 is not forwarded
            raise RuntimeError("unable to connect to remote frida-server")

    fake = types.ModuleType("frida")
    fake.__version__ = "17.32.1"
    fake.get_device_manager = lambda: Manager()
    # the order frida listed them on the host where this was found
    fake.enumerate_devices = lambda: [Device("emulator-5554"), Device("f982678d")]
    fake.get_usb_device = lambda timeout=0: Device("emulator-5554")
    fake.get_device = lambda ident, timeout=0: Device(ident)
    monkeypatch.setitem(sys.modules, "frida", fake)
    monkeypatch.delenv("ANDROID_RE_MCP_FRIDA_ENDPOINT", raising=False)

    out = DynamicHandler().frida_attach({"package": "com.android.settings"})
    assert out["status"] == "error" and "ambiguous_device" in out["error"] and picked == []
    DynamicHandler().frida_attach({"package": "com.android.settings", "serial": "f982678d"})
    assert picked == ["f982678d"]


def test_frida_run_script_passes_serial_to_spawn(monkeypatch):
    from android_re_mcp.handlers.dynamic import DynamicHandler

    seen = []
    handler = DynamicHandler()
    monkeypatch.setattr(handler, "frida_spawn", lambda args: seen.append(args) or {"status": "ok"})
    handler.frida_run_script({"package": "com.v7878.helloworld", "script_name": "dex_dump", "serial": "f982678d"})
    assert seen and seen[0]["serial"] == "f982678d"  # was dropped, so two devices made it unusable


def test_objection_run_names_the_device_by_serial(monkeypatch):
    from android_re_mcp.handlers import dynamic

    ran = []

    class _FakePopen:
        def __init__(self, cmd, **kw):
            ran.append(cmd)
            self.returncode = 0
            self.pid = 1

        def communicate(self, timeout=None):
            return "", ""

        def kill(self):
            pass

    monkeypatch.setattr(dynamic, "_check_tool", lambda name: True)
    monkeypatch.setattr(dynamic, "frida_endpoint", lambda: None)
    monkeypatch.setattr(dynamic.subprocess, "Popen", _FakePopen)
    dynamic.DynamicHandler().objection_run({"package": "com.example", "command": "env", "serial": "f982678d"})
    cmd = ran[0]
    assert cmd[cmd.index("-S") + 1] == "f982678d" and cmd.index("-S") < cmd.index("run")


def _stealth_fake(monkeypatch, forward_owner):
    import sys
    import types

    from android_re_mcp.handlers import device as device_mod
    from android_re_mcp.handlers import dynamic

    picked = []

    class Device:
        def __init__(self, ident):
            self.id, self.type, self.name = ident, "usb", ident

        def attach(self, target):
            picked.append(self.id)
            raise RuntimeError("stop after the device choice")

        def enumerate_processes(self):
            return []

    class Manager:
        def add_remote_device(self, endpoint, **kw):  # the forward answers, whichever device owns it
            return Device("stealth")

    fake = types.ModuleType("frida")
    fake.__version__ = "17.32.1"
    fake.get_device_manager = lambda: Manager()
    fake.enumerate_devices = lambda: [Device("emulator-5554"), Device("f982678d")]
    fake.get_usb_device = lambda timeout=0: Device("emulator-5554")
    fake.get_device = lambda ident, timeout=0: Device(ident)
    monkeypatch.setitem(sys.modules, "frida", fake)
    monkeypatch.setattr(dynamic, "frida_endpoint", lambda: None)
    monkeypatch.setattr(dynamic, "_stealth_forward_owner", dynamic._read_stealth_forward_owner)
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    listing = f"{forward_owner} tcp:31337 tcp:31337\nemulator-5554 tcp:27142 tcp:27042\n"
    monkeypatch.setattr(device_mod, "_adb", lambda *a, serial=None, timeout=None: types.SimpleNamespace(
        returncode=0, stdout=listing if a[:2] == ("forward", "--list") else "", stderr=""))
    return picked


def test_frida_serial_skips_a_stealth_forward_owned_by_another_device(monkeypatch):
    from android_re_mcp.handlers.dynamic import DynamicHandler

    picked = _stealth_fake(monkeypatch, "emulator-5554")
    DynamicHandler().frida_attach({"package": "com.android.settings", "serial": "f982678d"})
    assert picked == ["f982678d"]  # was "stealth": the emulator's server


def test_frida_serial_uses_its_own_stealth_forward(monkeypatch):
    from android_re_mcp.handlers.dynamic import DynamicHandler

    picked = _stealth_fake(monkeypatch, "f982678d")
    DynamicHandler().frida_attach({"package": "com.android.settings", "serial": "f982678d"})
    assert picked == ["stealth"]
