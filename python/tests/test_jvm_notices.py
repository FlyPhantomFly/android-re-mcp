"""A Java tool's error shows its cause, not the JVM's "Picked up ..." notices (pass-5 F-86).

With JAVA_TOOL_OPTIONS set (proxy and IDE setups set it; this host's notice is 1.1 KB), the JVM prints
`Picked up JAVA_TOOL_OPTIONS: ...` first. android_api_extractor kept the first 500 characters of stderr, the dexfile-cli
runner 800 and its old-JVM message 300, dex_read_pseudocode's jadx error 400 and apk_read_signature's verify_error 400,
so each showed the notice and cut the real cause off; apk_decompile showed it ahead of the cause.
"""

from android_re_mcp.clitools import jvm_text
from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers.dex import DexHandler

NOTICE = "Picked up JAVA_TOOL_OPTIONS: " + "-Dhttps.proxyHost=127.0.0.1 " * 60 + "\nPicked up _JAVA_OPTIONS: -Xmx2g\n"


def test_jvm_text_drops_only_the_notices():
    assert jvm_text(NOTICE + "Exception in thread \"main\" boom\n\tat x\n") == "Exception in thread \"main\" boom\n\tat x"
    assert jvm_text(None) == "" and jvm_text("plain error") == "plain error"
    assert jvm_text("Picked up JDK_JAVA_OPTIONS: -x\n") == ""


def test_the_dexfile_cli_runner_shows_the_cause_behind_the_notice(monkeypatch):
    class Crash:
        returncode = 1
        stdout = ""
        stderr = NOTICE + "Exception in thread \"main\" java.lang.OutOfMemoryError: Java heap space\n"

    monkeypatch.setattr(dex_mod.subprocess, "run", lambda *a, **k: Crash())
    monkeypatch.setattr(DexHandler, "_require", staticmethod(lambda tool: ("/fake/dexfile-cli.jar", "/fake/java")))
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)
    out = DexHandler()._run("dex_info", ["info", "/x/a.dex"])
    assert out["status"] == "error"
    assert out["error"].startswith("Exception in thread \"main\" java.lang.OutOfMemoryError"), out["error"][:120]


def test_the_old_jvm_message_names_the_class_version_behind_the_notice(monkeypatch):
    class Old:
        returncode = 1
        stdout = ""
        stderr = NOTICE + ("Exception in thread \"main\" java.lang.UnsupportedClassVersionError: Main has been "
                           "compiled by a more recent version of the Java Runtime (class file version 61.0)\n")

    monkeypatch.setattr(dex_mod.subprocess, "run", lambda *a, **k: Old())
    monkeypatch.setattr(DexHandler, "_require", staticmethod(lambda tool: ("/fake/dexfile-cli.jar", "/fake/java")))
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)
    out = DexHandler()._run("dex_info", ["info", "/x/a.dex"])
    assert out["status"] == "missing_tool"
    assert "UnsupportedClassVersionError" in out["error"] and "Picked up" not in out["error"]
