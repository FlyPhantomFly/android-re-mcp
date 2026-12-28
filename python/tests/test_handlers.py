import io

import pytest

from android_re_mcp.handlers import memory as memory_mod
from android_re_mcp.handlers import native as native_mod
from android_re_mcp.handlers import network as network_mod
from android_re_mcp.handlers import static as static_mod
from android_re_mcp.setup import install_tool as inst
from pathlib import Path


def test_memory_roundtrip_and_traversal(isolated_env):
    m = memory_mod.MemoryHandler()
    out = m.memory_write({"package": "com.example.app", "content": "hello"})
    assert out["status"] == "ok"
    assert "/.local/share/android-re-mcp/targets/com.example.app/memory.md" in out["output"]["path"]
    assert m.memory_read({"package": "com.example.app"})["output"]["content"] == "hello"
    for bad in ("../../x", "/etc", "a/b", ".hidden", "a" * 250):
        out = m.memory_read({"package": bad})
        assert out["status"] == "error", (bad, out)
        assert "package" in out["error"]


def test_memory_bad_package_is_an_error_dict_not_a_raise():
    """The handler contract says no exception escapes a tool: a package the
    guard passes but _memory_path refuses must be an error dict."""
    for fn, args in (("read", {"package": "a" * 250}),
                     ("write", {"package": "a" * 250, "content": "x"})):
        out = getattr(memory_mod.MemoryHandler(), f"memory_{fn}")(args)
        assert out["status"] == "error", (fn, out)
        assert "package" in out["error"], (fn, out)


def test_memory_size_limit():
    out = memory_mod.MemoryHandler().memory_write({"package": "a.b", "content": "x" * 300_000})
    assert out["status"] == "error"


def test_search_strings_cannot_inject_rg_options(monkeypatch):
    seen = {}

    class FakeProc:
        returncode = 0
        stdout = io.StringIO("")

        def wait(self, timeout=None):
            return 0

    def fake_popen(cmd, **kw):
        seen["cmd"] = cmd
        return FakeProc()

    monkeypatch.setattr(static_mod, "_check_tool", lambda n: True)
    monkeypatch.setattr(static_mod.subprocess, "Popen", fake_popen)
    static_mod.StaticHandler().search_strings({"pattern": "--pre=/tmp/evil.sh", "path": "/work"})
    cmd = seen["cmd"]
    assert Path(cmd[0]).name == "rg" and cmd[1] == "--json"  # resolved argv (F-06)
    assert cmd[cmd.index("-e") + 1] == "--pre=/tmp/evil.sh"
    assert cmd[-2:] == ["--", "/work"]


def test_native_disasm_blocks_injection_even_without_guard(tmp_path, monkeypatch):
    so = tmp_path / "lib.so"
    so.write_bytes(b"\x7fELF")
    called = []
    monkeypatch.setattr(native_mod, "_check", lambda n: True)
    monkeypatch.setattr(native_mod.subprocess, "run", lambda *a, **k: called.append(a))
    out = native_mod.NativeHandler().native_disasm({"so_path": str(so), "target": "main;!id"})
    assert out["status"] == "error" and not called


def test_mitm_listens_on_loopback_only(monkeypatch):
    seen = {}

    class FakeProc:
        pid = 1

        def poll(self):
            return None

    def fake_popen(cmd, **kw):
        seen["cmd"] = cmd
        return FakeProc()

    monkeypatch.setattr(network_mod, "_check_tool", lambda n: True)
    monkeypatch.setattr(network_mod.subprocess, "Popen", fake_popen)
    states = iter([False, True])  # free before the start, listening after it
    monkeypatch.setattr(network_mod, "_host_port_open", lambda *a, **k: (next(states), ""))
    monkeypatch.setattr(network_mod.time, "sleep", lambda s: None)
    out = network_mod.NetworkHandler().mitm_start({"port": 8080})
    assert out["status"] == "ok"
    cmd = seen["cmd"]
    assert cmd[cmd.index("--listen-host") + 1] == "127.0.0.1"
    assert "adb reverse" in out["output"]["proxy_hint"]


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def geturl(self):
        return "https://example.invalid/t.jar"


def test_download_requires_matching_sha256(tmp_path, monkeypatch):
    import hashlib

    data = b"payload"
    monkeypatch.setitem(inst._PINNED, "t.jar", ("https://example.invalid/t.jar", hashlib.sha256(data).hexdigest()))
    monkeypatch.setattr(inst, "_fetch", lambda url: _Resp(data))
    dest = tmp_path / "t.jar"
    inst._download("t.jar", dest)
    assert dest.read_bytes() == data

    monkeypatch.setattr(inst, "_fetch", lambda url: _Resp(b"tampered"))
    bad = tmp_path / "bad.jar"
    with pytest.raises(inst.DownloadError):
        inst._download("t.jar", bad)
    assert not bad.exists()
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".download-")] == []


def test_download_refuses_plain_http():
    with pytest.raises(inst.DownloadError):
        inst._fetch("http://example.com/x")


def test_zip_slip_is_rejected(tmp_path):
    import zipfile

    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("../../escape.txt", "x")
    with pytest.raises(inst.DownloadError):
        inst._extract_zip(z, tmp_path / "out")
    assert not (tmp_path / "escape.txt").exists()


def test_every_pin_has_a_real_sha256():
    for name, (url, digest) in inst._PINNED.items():
        assert url.startswith("https://"), name
        assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest), name


def test_frida_script_library_ships_every_catalogue_script(isolated_env):
    """F-PY-3: the package ships its 17 scripts — the library must not be empty."""
    from android_re_mcp.frida_scripts import index

    expected = {
        "ssl_pinning_universal", "root_detection_bypass", "frida_detection_bypass",
        "crypto_monitor", "memory_scan", "method_tracer", "storage_monitor",
        "network_monitor", "ssl_multiple_unpinning", "trace_class", "dex_dump",
        "intent_monitor", "webview_debug", "module_watch", "detect_probe", "ptr_walk", "jni_watch",
    }
    assert {s["name"] for s in index.SCRIPT_CATALOGUE} == expected
    on_disk = {m["name"] for m in index.list_scripts()}
    assert on_disk == expected, f"missing on disk: {sorted(expected - on_disk)}"
    for meta in index.list_scripts():
        content = index.get_script_content(meta["name"])
        assert content and content.strip(), meta["name"]


def test_user_script_override_precedence(isolated_env):
    from android_re_mcp.frida_scripts import index

    d = isolated_env / ".local" / "share" / "android-re-mcp" / "frida_scripts"
    d.mkdir(parents=True)
    (d / "crypto_monitor.js").write_text("// mine")
    assert index.get_script_content("crypto_monitor") == "// mine"  # override wins
    # ...but every other script still resolves to the shipped library
    assert index.get_script_content("ssl_pinning_universal") is not None
    assert "// mine" not in index.get_script_content("memory_scan")


def test_shipped_scripts_register_and_rearm_the_config_protocol():
    """Every script accepts {type:'config', ...}: UPPER primary, lowercase fallback."""
    from android_re_mcp.frida_scripts import index

    for meta in index.SCRIPT_CATALOGUE:
        src = index.get_script_content(meta["name"])
        # one registration + one re-arm inside the handler
        assert src.count('recv("config"') >= 2, meta["name"]
        assert "function _onConfig" in src, meta["name"]


def test_shipped_scripts_use_only_frida_17_globals():
    """D-5: the bare `process` global is gone in frida 17 (QuickJS).

    memory_scan called `process.enumerateRanges("rw-")`, which turned
    every scan into `ReferenceError: 'process' is not defined` at
    runtime — `node --check` cannot catch missing script globals, so the
    guard is a source-level scan for the lowercase pre-QuickJS names.
    """
    import re

    from android_re_mcp.frida_scripts import index

    bare = re.compile(
        r"(?<![.\w])process\.(enumerateRanges|enumerateModules|enumerateThreads|"
        r"enumerateMallocRanges|getModuleByName|findModuleByName|"
        r"isDebuggerPaused|setExceptionHandler)\b"
    )
    for meta in index.SCRIPT_CATALOGUE:
        src = index.get_script_content(meta["name"])
        assert not bare.search(src), (
            f"{meta['name']} uses the pre-frida-17 bare `process` global"
        )


def test_java_scripts_are_bundled_with_the_java_bridge():
    """D-9: frida 17 removed the `Java` global from script runtimes.

    The ten Java-bridge scripts therefore ship as frida-compile
    bundles with frida-java-bridge compiled in (see build_bundles.sh);
    a raw source using the classic `Java.perform` global would die with
    `ReferenceError: 'Java' is not defined` on every modern client.
    memory_scan is pure-native and ships as raw source.
    """
    from android_re_mcp.frida_scripts import index

    for meta in index.SCRIPT_CATALOGUE:
        src = index.get_script_content(meta["name"])
        if meta["name"] == "memory_scan":
            continue
        assert "frida-java-bridge" in src, (
            f"{meta['name']} must ship as a bundle with frida-java-bridge "
            "compiled in (frida 17 has no Java global)"
        )


def test_memory_scan_contract_for_frida_find_bytes():
    """frida_find_bytes str.replace-patches these exact lines — they must exist."""
    from android_re_mcp.frida_scripts import index

    src = index.get_script_content("memory_scan")
    assert 'var SEARCH_STRING = "";' in src
    assert 'var SEARCH_HEX = "";' in src
    assert 'var MAX_RESULTS = 50;' in src
    # ...and produces the message shapes the handler consumes
    # (pretty-printed across lines: `type: "match",` then `match: {`)
    assert 'type: "match",' in src and "match: {" in src
    assert 'type: "scan_complete"' in src
    # method_tracer's handler contract
    tracer = index.get_script_content("method_tracer")
    assert 'type: "method_trace"' in tracer


def test_signer_jar_is_never_relative(isolated_env):
    from android_re_mcp.config import signer_jar

    assert signer_jar().is_absolute()
    assert signer_jar().name == "uber-apk-signer.jar"


def test_api_extractor_names_java_not_apktool_when_java_is_missing(tmp_path, monkeypatch):
    """The pinned jar runs via `java -jar`; a FileNotFoundError from the
    subprocess is a missing java, not a missing apktool on PATH."""
    import subprocess

    from android_re_mcp.handlers.apiextractor import ApiExtractorHandler
    import android_re_mcp.handlers.apktoolbin as apktoolbin

    monkeypatch.setattr(apktoolbin, "resolve_apktool",
                        lambda *a, **k: (["java", "-jar", "/fake/apktool.jar"], "2.12.1"))
    real_run = subprocess.run

    def raising_run(cmd, *a, **kw):
        if cmd[:2] == ["java", "-jar"]:
            raise FileNotFoundError(2, "No such file or directory", "java")
        return real_run(cmd, *a, **kw)

    monkeypatch.setattr("android_re_mcp.handlers.apiextractor.subprocess.run", raising_run)
    out = ApiExtractorHandler().android_api_extractor({"apk_path": "/x/a.apk"})
    assert out["status"] == "missing_tool", out
    assert "java" in out["error"].lower(), out
    assert "apktool not found on PATH" not in out["error"], out
