"""Regression tests for the 2026-12-21 review of every handler.

One test per defect; each fails when its fix is reverted. Device answers are
what `cmd display get-displays` and `dumpsys window displays` print on
Android 16, trimmed to the fields that are read.
"""

import importlib.util
import json
import os
import shutil
import stat
import time
import types
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import apiextractor, apkdiff, device, dynamic, findings, framework_strings, jni
from android_re_mcp.handlers import mapping, native, network, proxypin, rasp, runtime, sosec, static, supplychain
from android_re_mcp.handlers.apkops import ApkOpsHandler
from android_re_mcp.handlers.dex import DexHandler

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture()
def fake_adb(monkeypatch, tmp_path):
    """adb that answers by substring of its arguments and logs every call."""
    log = tmp_path / "adb.log"

    def install(answers: dict[str, str], failing: tuple[str, ...] = ()):
        folder = tmp_path / "fakebin"
        folder.mkdir(exist_ok=True)
        lines = ["#!/bin/sh", f'echo "$*" >> "{log}"', 'case "$*" in']
        for i, (pattern, text) in enumerate(answers.items()):
            (folder / f"answer{i}").write_text(text)
            code = "1" if pattern in failing else "0"
            lines.append(f'  *"{pattern}"*) cat "{folder}/answer{i}"; exit {code} ;;')
        lines += ["esac", "exit 0"]
        adb = folder / "adb"
        adb.write_text("\n".join(lines) + "\n")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{folder}:{os.environ['PATH']}")
        monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
        return log

    return install


# ── static, dex, jni, native ─────────────────────────────────────────────


def test_a_url_with_capitals_in_its_path_is_kept():
    found = static._urls_in("https://api.example.com/v1/getUser?A=B Dispatchers.IO api.example.com")
    assert "https://api.example.com/v1/getUser?A=B" in found
    assert "api.example.com" in found
    assert "Dispatchers.IO" not in found


@pytest.mark.skipif(shutil.which("rg") is None, reason="ripgrep not installed")
@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs an unreadable file")
def test_one_unreadable_file_does_not_discard_the_matches(tmp_path):
    (tmp_path / "a.txt").write_text("needle here\n")
    locked = tmp_path / "locked.txt"
    locked.write_text("needle too\n")
    locked.chmod(0)
    out = static.StaticHandler().search_strings({"path": str(tmp_path), "pattern": "needle"})
    assert out["status"] == "ok", out
    assert out["output"]["total"] == 1
    assert "locked.txt" in out["output"]["warnings"][0]


JAVA = '''public class Foo extends Bar {
    Foo(int i) {
        super(i);
        go(new Runnable() {
            public void run() {
                System.out.println("}");
            }
        });
    }
    @Override
    public final String go(int i) throws IOException {
        String s = "{" + '{';
        return go(s);
    }
    abstract int go(String s);
    int last() { return 1; }
}'''.splitlines()


def test_pseudocode_method_is_its_declaration_not_the_first_call():
    declared = DexHandler._method_declarations(JAVA, "go")
    assert [JAVA[i].strip() for i in declared] == [
        "public final String go(int i) throws IOException {", "abstract int go(String s);"]
    body = DexHandler._extract_method(JAVA, declared[0])
    assert body[-1] == "    }" and len(body) == 4  # braces in literals do not count
    assert DexHandler._extract_method(JAVA, declared[1]) == ["    abstract int go(String s);"]


def test_constructor_body_survives_a_brace_in_a_string():
    (start,) = DexHandler._method_declarations(JAVA, "Foo")
    assert len(DexHandler._extract_method(JAVA, start)) == 8


def test_jni_descriptor_check_is_linear():
    start = time.perf_counter()
    assert not jni._DESCRIPTOR.match("(" + "L" * 3000)
    assert time.perf_counter() - start < 0.5
    assert jni._DESCRIPTOR.match("(Lcom/a/B;[I[[Ljava/lang/String;JZ)V")
    assert not jni._DESCRIPTOR.match("(L;)V")
    assert not jni._DESCRIPTOR.match("(I)II")


def test_arm64_conditional_branches_are_branches():
    assert sosec._is_branch(183, {"mnemonic": "b.eq", "op_str": "#0x10", "address": 0, "size": 4})
    assert not sosec._is_branch(183, {"mnemonic": "bic", "op_str": "x0, x1, x2", "address": 0, "size": 4})


def test_blank_assembly_does_not_wipe_the_block():
    pytest.importorskip("keystone")
    so = FIXTURES / "libjni_fixture.so"
    out = sosec.SoSecHandler().native_patch_instructions({
        "so_path": str(so), "address": "0x0", "expected_hex": "7f454c46", "replacement_assembly": "// nothing"})
    assert out["status"] == "error"
    assert "no instructions" in out["error"]


@pytest.mark.skipif(shutil.which("r2") is None, reason="radare2 not installed")
def test_disasm_of_something_that_is_not_there_is_an_error():
    handler = native.NativeHandler()
    so = str(FIXTURES / "libjni_fixture.so")
    for target in ("no_such_symbol", "0x99999999"):
        out = handler.native_disasm({"so_path": so, "target": target})
        assert out["status"] == "error", out
        assert target in out["error"]
    good = handler.native_disasm({"so_path": so, "target": "jni_fixture_table"})
    assert good["status"] == "ok", good
    assert "ret" in good["output"]["disassembly"]
    assert "\x1b[" not in good["output"]["disassembly"]


def test_native_exports_are_capped(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", "2")
    monkeypatch.setattr(native.NativeHandler, "_get_exports",
                        lambda self, *a, **k: [{"name": f"f{i}"} for i in range(5)])
    so = shutil.copy(FIXTURES / "libjni_fixture.so", tmp_path / "liba.so")
    out = native.NativeHandler().native_exports({"so_path": str(so)})["output"]
    assert out["total_exports"] == 5
    assert sum(len(v) for v in out["exports"].values()) == 2
    assert out["truncated"] is True


def test_native_exports_of_the_real_fixture_are_not_marked_truncated():
    out = native.NativeHandler().native_exports({"so_path": str(FIXTURES / "libjni_fixture.so")})["output"]
    assert out["total_exports"] > 0
    assert "truncated" not in out


def test_sgmain_is_not_called_guardsquare():
    assert not any(rasp._signature_matches("lib/arm64-v8a/libsgmain.so", p)
                   for p in rasp._RASP_SIGNATURES["guardsquare"])


# ── zip_update, apk_build_check, resource_read ───────────────────────────


@pytest.fixture()
def archive(tmp_path):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("a.txt", "hello")
    return path


def _update(path, *ops, **extra):
    return ApkOpsHandler().zip_update({"zip_path": str(path), "ops": list(ops), **extra})


def test_an_entry_can_be_added_and_changed_in_one_call(archive):
    out = _update(archive, {"op": "add", "entry_path": "n", "content": "x"},
                  {"op": "replace", "entry_path": "n", "content": "yz"},
                  {"op": "patch", "entry_path": "n", "byte_offset": 1, "expected_hex": "7a", "replacement_hex": "77"})
    assert out["status"] == "ok" and "errors" not in out["output"], out
    assert zipfile.ZipFile(archive).read("n") == b"yw"


@pytest.mark.parametrize("op, message", [
    ({"byte_offset": 0, "replacement_hex": "79"}, "expected_hex"),
    ({"byte_offset": -5, "expected_hex": "68", "replacement_hex": "79"}, "negative"),
])
def test_an_unguarded_patch_is_refused_and_the_file_left_alone(archive, op, message):
    before = archive.read_bytes()
    out = _update(archive, {"op": "patch", "entry_path": "a.txt", **op})
    assert out["status"] == "warning"
    assert message in out["output"]["errors"][0]["error"]
    assert archive.read_bytes() == before
    assert not Path(str(archive) + ".bak").exists()


def test_build_check_reads_every_dex(tmp_path, monkeypatch):
    monkeypatch.setattr(ApkOpsHandler, "_run_dex_info", lambda *a, **k: {"status": "ok"})
    apk = tmp_path / "many.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 8)
        for i in range(1, 16):
            z.writestr("classes.dex" if i == 1 else f"classes{i}.dex",
                       b"broken" if i == 15 else b"dex\n035\0")
    out = ApkOpsHandler().apk_build_check({"apk_path": str(apk)})["output"]
    assert out["stats"]["dex_files_checked"] == 15
    assert "classes15.dex" in json.dumps(out["blockers"])


# ── mapping, SBOM, framework strings, sweep facts ─────────────────────────


def test_r8_inline_frames_resolve_to_the_method_in_the_dex():
    out = mapping.mapping_lookup({"mapping_path": str(FIXTURES / "r8_inline_mapping.txt"),
                                  "class_name": "com.example.a", "method_name": "a"})
    member = out["output"]["member"]
    assert member["status"] == "mapped", member
    assert member["original"]["name"] == "compute"
    parsed = mapping.parse_mapping(FIXTURES / "r8_inline_mapping.txt")
    names = {m.name for cls in parsed.classes for m in cls.methods}
    assert "com.example.Checks.positive" not in names
    inlined = [m.inlined for cls in parsed.classes for m in cls.methods if m.inlined]
    assert inlined == [["int com.example.Checks.positive(int)"]] * 2


def test_an_sbom_with_a_byte_order_mark_is_read(tmp_path):
    path = tmp_path / "bom.json"
    path.write_bytes(b'\xef\xbb\xbf{"bomFormat":"CycloneDX","components":[]}')
    assert supplychain._parse_cyclonedx(str(path), {})["valid"]


def _framework(tmp_path, **entries):
    apk = tmp_path / "f.apk"
    with zipfile.ZipFile(apk, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return framework_strings.FrameworkStringsHandler().framework_strings({"apk_path": str(apk)})["output"]


def test_a_minified_bundle_is_read_to_its_end(tmp_path):
    out = _framework(tmp_path, **{"assets/app.js": "var a=1;" * 1000 + 'fetch("http://late.example.com/deep")'})
    assert "http://late.example.com/deep" in json.dumps(out["urls"])


def test_another_abi_is_scanned_when_the_default_is_absent(tmp_path):
    out = _framework(tmp_path, **{"lib/armeabi-v7a/libflutter.so": b"\x7fELF\0",
                                  "lib/armeabi-v7a/libapp.so": b"\x7fELF\0http://native.example.com/x\0"})
    assert "http://native.example.com/x" in json.dumps(out["urls"])
    assert "armeabi-v7a" in json.dumps(out["notes"])


@pytest.mark.parametrize("target, expected", [("27", True), ("28", False), (None, True)])
def test_cleartext_default_follows_the_target_sdk(target, expected):
    apk = types.SimpleNamespace(get_target_sdk_version=lambda: target, get_min_sdk_version=lambda: "21")
    assert apkdiff._cleartext_default(apk) is expected


def test_diff_flags_use_androids_default_for_an_absent_attribute():
    attrs = {"allowBackup": "false"}
    apk = types.SimpleNamespace(get_attribute_value=lambda _tag, name: attrs.get(name))
    assert apkdiff._truthy(apk, "usesCleartextTraffic", default=True) is True
    assert apkdiff._truthy(apk, "debuggable") is False
    assert apkdiff._truthy(apk, "allowBackup", default=True) is False


def test_postman_urls_join_the_base_and_keep_absolute_ones():
    assert apiextractor._postman_url("users/{id}")["raw"] == "{{base_url}}/users/{id}"
    assert apiextractor._postman_url("/users")["raw"] == "{{base_url}}/users"
    absolute = apiextractor._postman_url("https://cdn.example.com/a/b")
    assert absolute["raw"] == "https://cdn.example.com/a/b"
    assert absolute["host"] == ["cdn.example.com"]


def test_sarif_artifact_uri_is_encoded():
    report = findings._sarif_report("com.example", [
        {"title": "t", "fingerprint": "f" * 12, "evidence": [{"artifact": "/tmp/my app #1.apk"}]}])
    text = json.dumps(report)
    assert "/tmp/my%20app%20%231.apk" in text


@pytest.mark.parametrize("value", [
    "notes-app-1a2b3.firebasestorage.app", "notes-app-1a2b3.appspot.com",
    "https://notes-app-1a2b3-default-rtdb.europe-west1.firebasedatabase.app",
    "https://notes-app-1a2b3-default-rtdb.firebaseio.com",
    "1234567890-" + "a1" * 16 + ".apps.googleusercontent.com",
])
def test_current_firebase_host_names_are_found(value, tmp_path):
    from android_re_mcp.handlers.googleservices import GoogleServicesHandler

    apk = tmp_path / "g.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"x")
        z.writestr("resources.arsc", b"\0" + value.encode() + b"\0")
    out = GoogleServicesHandler().android_google_services({"apk_path": str(apk)})
    assert value in json.dumps(out["output"])


# ── captures ──────────────────────────────────────────────────────────────


@pytest.mark.skipif(importlib.util.find_spec("mitmproxy") is None, reason="mitmproxy not installed")
def test_captures_with_bad_bodies_and_a_cut_end_are_still_read(tmp_path):
    from mitmproxy import io as mio
    from mitmproxy.test.tflow import tflow

    whole = tmp_path / "c.mitm"
    with open(whole, "wb") as fh:
        writer = mio.FlowWriter(fh)
        writer.add(tflow(resp=True))
        bad = tflow(resp=True)
        bad.response.headers["content-encoding"] = "gzip"
        bad.response.raw_content = b"notgzip"
        writer.add(bad)
        missing = tflow(resp=True)
        missing.response.raw_content = None
        writer.add(missing)
    handler = network.NetworkHandler()
    har = handler.mitm_export_har({"capture_path": str(whole), "output_path": str(tmp_path / "c.har")})
    assert har["status"] == "ok", har
    assert len(json.loads((tmp_path / "c.har").read_text())["log"]["entries"]) == 3

    cut = tmp_path / "cut.mitm"
    cut.write_bytes(whole.read_bytes()[:-200])
    for out in (handler.mitm_read_flows({"capture_path": str(cut)}),
                handler.mitm_export_har({"capture_path": str(cut), "output_path": str(tmp_path / "cut.har")})):
        assert out["status"] == "ok", out
        assert "after 2 flow(s)" in out["output"]["read_error"]
    first = handler.mitm_read_flows({"capture_path": str(whole), "max_flows": -1})["output"]
    assert len(first["flows"]) == 1 and first["truncated"] is True


def test_a_second_mitm_start_says_where_the_first_one_is(monkeypatch):
    monkeypatch.setattr(network, "_check_tool", lambda name: True)
    handler = network.NetworkHandler()
    handler._mitm_proc = types.SimpleNamespace(poll=lambda: None, pid=7)
    handler._mitm_port, handler._mitm_capture_path = 8081, "/c/flows.mitm"
    out = handler.mitm_start({"port": 9999})["output"]
    assert (out["port"], out["capture_path"]) == (8081, "/c/flows.mitm")


def test_a_finished_connection_does_not_own_the_proxypin_port(monkeypatch):
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    row = "   {n}: 0100007F:23A7 0100007F:C001 {st} 00000000:00000000 00:00000000 00000000 {uid} 0 0 1\n"
    text = header + row.format(n=0, st="06", uid=0) + row.format(n=1, st="0A", uid=10123)
    handler = proxypin.ProxyPinHandler()
    monkeypatch.setattr(handler, "_adb", lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=text, stderr=""))
    assert handler._listener_uid(9127, None) == 10123


# ── device ────────────────────────────────────────────────────────────────

DISPLAYS = ('Displays:\nDisplay id 0: DisplayInfo{"Built-in Screen", displayId 0, state ON, type INTERNAL, '
            'uniqueId "local:4630946283567114626"}\n')


def test_a_logical_display_id_is_translated_for_screencap(fake_adb):
    log = fake_adb({"get-displays": DISPLAYS})
    device.DeviceHandler().scrcpy_screenshot({"display_id": 0})
    assert "screencap -d 4630946283567114626 -p" in log.read_text()
    device.DeviceHandler().scrcpy_screenshot({"display_id": 4630946283567114626})
    assert log.read_text().count("screencap -d 4630946283567114626 -p") == 2


def test_auto_selected_display_runs_screencap_once(fake_adb):
    second = DISPLAYS.splitlines()[1].replace("id 0", "id 2").replace("local:46", "local:99")
    log = fake_adb({"SurfaceFlinger": "Display 1 (HWC display 0)\nDisplay 2 (HWC display 1)\n",
                    "get-displays": DISPLAYS + second + "\n"})
    device.DeviceHandler().scrcpy_screenshot({})
    (line,) = [x for x in log.read_text().splitlines() if "screencap" in x]
    assert line.count("screencap") == 1


def test_the_screen_rect_turns_with_the_device(fake_adb):
    fake_adb({"wm size": "Physical size: 1080x2400\n",
              "dumpsys window displays": "  mCurrentRotation=ROTATION_90\n"})
    handler = device.DeviceHandler()
    assert handler._screen_rect(None) == (0, 0, 1080, 2400)
    assert handler._screen_rect(None, "1") == (0, 0, 2400, 1080)
    assert handler._screen_rect(None, 3) == (0, 0, 2400, 1080)
    assert handler._display_rotation(None) == 1


LANDSCAPE = ('<hierarchy rotation="1"><node text="Right edge" class="android.widget.TextView" '
             'package="com.example" bounds="[1900,100][2300,200]"/></hierarchy>')


def test_selectors_see_the_right_half_of_a_landscape_screen(fake_adb):
    fake_adb({"wm size": "Physical size: 1080x2400\n", "exec-out": LANDSCAPE})
    handler = device.DeviceHandler()
    tapped = handler.ui_tap_selector({"text": "Right edge", "visible_only": True, "dry_run": True})
    assert tapped["status"] == "ok", tapped
    scrolled = handler.ui_scroll_to({"text": "Right edge", "direction": "down", "timeout_s": 5})
    assert scrolled["status"] == "ok", scrolled


def test_a_refused_swipe_is_not_called_a_small_container(fake_adb):
    xml = ('<hierarchy rotation="0"><node class="android.widget.ScrollView" scrollable="true" package="a.b" '
           'bounds="[0,200][1080,2200]"><node text="Apps" class="android.widget.TextView" package="a.b" '
           'bounds="[0,300][1080,400]"/></node></hierarchy>')
    fake_adb({"wm size": "Physical size: 1080x2400\n", "exec-out": xml, "input swipe": "no permission"},
             failing=("input swipe",))
    out = device.DeviceHandler().ui_scroll_to({"text": "Never", "direction": "down", "timeout_s": 5})
    assert out["status"] == "error"
    assert out["reason"] == "adb_input_failed" and "no permission" in out["error"]


def test_partly_typed_text_is_reported_not_typed_again(monkeypatch):
    handler = device.DeviceHandler()
    monkeypatch.setattr(device, "_check_adb", lambda: True)
    monkeypatch.setattr(handler, "_adbkeyboard_probe_sync",
                        lambda serial: ("com.android.adbkeyboard/.AdbIME", "com.android.adbkeyboard/.AdbIME", "", False))
    monkeypatch.setattr(handler, "_adbkeyboard_wait_ready_sync", lambda *a: (True, ""))
    monkeypatch.setattr(handler, "_android_api_sync", lambda serial: 36)
    monkeypatch.setattr(handler, "_adbkeyboard_restore_sync", lambda *a: None)
    monkeypatch.setattr(handler, "_clipboard_type_sync",
                        lambda *a, **k: pytest.fail("the whole text would be typed a second time"))
    answers = iter(["Broadcast completed: result=0", "refused"])
    monkeypatch.setattr(device, "_adb",
                        lambda *a, **k: types.SimpleNamespace(returncode=0, stdout=next(answers), stderr=""))
    out = handler._adbkeyboard_type_sync("é" * (device._BROADCAST_CHUNK_CODEPOINTS + 5), None)
    assert out["reason"] == "partial_text"
    assert out["output"]["typed_chars"] == device._BROADCAST_CHUNK_CODEPOINTS


def test_an_activity_name_with_a_dollar_reaches_the_device_whole(fake_adb):
    log = fake_adb({"resolve-activity": "priority=0\ncom.example/.Main$Alias\n"})
    out = device.DeviceHandler().adb_app_launch({"package": "com.example"})
    assert out["status"] == "ok", out
    assert "am start -n 'com.example/.Main$Alias'" in log.read_text()


def test_two_apps_bundles_do_not_share_a_file(tmp_path):
    paths = []
    for name in ("one", "two"):
        apk = tmp_path / f"{name}.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("assets/index.android.bundle", name)
        paths.append(device.DeviceHandler()._extract_hermes_bundle(apk))
    assert [p.read_text() for p in paths] == ["one", "two"]


def test_the_adb_override_reaches_every_adb_caller(monkeypatch, tmp_path, fake_adb):
    fake_adb({})
    adb = tmp_path / "other-adb"
    adb.write_text("#!/bin/sh\nexit 0\n")
    adb.chmod(0o755)
    monkeypatch.setenv("ANDROID_RE_MCP_ADB_PATH", str(adb))
    assert runtime._adb_prefix("S")[0] == str(adb)
    argvs = []
    monkeypatch.setattr(device.subprocess, "run", lambda cmd, **k: argvs.append(cmd) or
                        types.SimpleNamespace(returncode=0, stdout=b"", stderr=b""))
    device.DeviceHandler().scrcpy_screenshot({})
    assert argvs and all(cmd[0] == str(adb) for cmd in argvs)


# ── Frida ─────────────────────────────────────────────────────────────────


class _Script:
    def __init__(self, reply):
        self.reply = reply

    def on(self, event, callback):
        self.callback = callback

    def set_log_handler(self, handler):
        pass

    def load(self):
        pass

    def unload(self):
        pass

    def post(self, message):
        self.callback(self.reply, None)


@pytest.mark.parametrize("reply", [
    {"type": "send", "payload": {"type": "scan_complete", "matches": 0, "error": "Error: invalid match pattern"}},
    {"type": "error", "description": "Error: invalid match pattern"},
])
def test_a_failed_memory_scan_is_not_an_empty_result(reply):
    handler = dynamic.DynamicHandler()
    handler._frida_session = types.SimpleNamespace(create_script=lambda src: _Script(reply))
    out = handler.frida_find_bytes({"search_hex": "zz", "max_results": None})
    assert out["status"] == "error"
    assert "invalid match pattern" in out["error"]


def test_frida_uses_the_named_usb_device(monkeypatch):
    def no_stealth(endpoint):
        raise RuntimeError("nothing listens")

    fake = types.SimpleNamespace(
        get_device_manager=lambda: types.SimpleNamespace(add_remote_device=no_stealth),
        get_device=lambda serial, timeout: f"device {serial}", get_usb_device=lambda timeout: "first usb device")
    monkeypatch.setitem(__import__("sys").modules, "frida", fake)
    monkeypatch.setattr(dynamic, "frida_endpoint", lambda: None)
    assert dynamic._get_frida_device(serial="abc") == "device abc"
    assert dynamic._get_frida_device() == "first usb device"
