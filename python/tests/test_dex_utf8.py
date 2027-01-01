"""B1: UTF-8 robustness of the dexfile-cli subprocess layer.

Under a C-locale host the JVM launcher decodes ARGV and encodes file
names with sun.jnu.encoding (ANSI_X3.4-1968), so non-ASCII arguments and
paths mangle or reject before the CLI's main() runs. The wrapper
mitigates in two steps: hand a detected UTF-8 locale to the child via
LC_ALL/LANG (fixes args AND paths), or — when the system has none —
route non-ASCII ARGUMENTS through the CLI's --args-file (a UTF-8 JSON
array file whose own path is ASCII). Output is always decoded as
UTF-8 with errors=replace because the 0.3.x CLI prints UTF-8
unconditionally. Non-ASCII file PATHS are not repairable; the CLI's
usage error with the locale hint passes through unchanged.

All tests here are hermetic: subprocess.run and the locale probe are
mocked, no jar or java needed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers.dex import DexHandler


@pytest.fixture
def runner(monkeypatch):
    """Fakes subprocess.run + the locale probe; records every call."""
    calls = []

    class FakeProc:
        def __init__(self, returncode=0, stdout="{}", stderr=""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(argv, **kwargs):
        calls.append({"argv": argv, "kwargs": kwargs})
        return FakeProc(stdout=json.dumps({"ok": True}))

    monkeypatch.setattr(dex_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(
        DexHandler, "_require", staticmethod(lambda tool: ("/fake/dexfile-cli.jar", "/fake/java"))
    )
    return calls


def test_run_old_jvm_stderr_is_missing_tool(runner, monkeypatch):
    """B5: a JVM older than the jar's classes dies before the CLI's main()
    runs — stderr carries UnsupportedClassVersionError / class file version
    61.0 and stdout is empty. That is missing_tool with a JDK 17+ hint, not
    kind=unexpected. No extra `java -version` call is made."""
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)

    class OldJvmProc:
        returncode = 1
        stdout = ""
        stderr = ("Exception in thread \"main\" java.lang.UnsupportedClassVersionError: "
                  "io/github/flyphantomfly/dexfilecli/Main has been compiled by a more "
                  "recent version of the Java Runtime (class file version 61.0), "
                  "this version of the Java Runtime only recognizes class file "
                  "versions up to 55.0\n")

    monkeypatch.setattr(dex_mod.subprocess, "run", lambda *a, **k: OldJvmProc())
    result = DexHandler()._run("dex_info", ["info", "/x/a.dex"])
    assert result["status"] == "missing_tool", result
    assert "too old" in (result["error"] or "")
    assert "JDK 17+" in (result["hint"] or "")
    assert all("java" not in a or a != "-version" for a in runner and []), "no version probe call"
    assert len(runner) == 0, "the old-JVM detection needs no extra probe call"


def test_run_old_jvm_short_stderr_form(runner, monkeypatch):
    """Some JVMs print the class-file-version without the exception name."""
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)

    class Proc:
        returncode = 1
        stdout = ""
        stderr = "Error: class file version 61.0 not supported\n"

    monkeypatch.setattr(dex_mod.subprocess, "run", lambda *a, **k: Proc())
    result = DexHandler()._run("dex_info", ["info", "/x/a.dex"])
    assert result["status"] == "missing_tool", result


def test_run_plain_cli_error_is_not_missing_tool(runner, monkeypatch):
    """A CLI that RAN but failed stays an error with the CLI's kind — the
    old-JVM detection must not swallow ordinary failures."""
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)

    class Proc:
        returncode = 3
        stdout = '{"error":"no readable dex magic found","kind":"not_a_dex"}'
        stderr = ""

    monkeypatch.setattr(dex_mod.subprocess, "run", lambda *a, **k: Proc())
    result = DexHandler()._run("dex_info", ["info", "/x/a.dex"])
    assert result["status"] == "error"
    assert result["kind"] == "not_a_dex"


def test_prepare_run_hands_utf8_locale_to_the_child(monkeypatch):
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: "C.utf8")
    env, argv, route = DexHandler()._prepare_run(["info", "/x/ä.dex"])
    assert env["LC_ALL"] == "C.utf8"
    assert env["LANG"] == "C.utf8"
    assert route is False, "a UTF-8 locale fixes args and paths — no args-file routing"
    assert argv == ["info", "/x/ä.dex"]


def test_prepare_run_without_locale_routes_nonascii_args(monkeypatch):
    monkeypatch.delenv("LC_ALL", raising=False)  # the macOS runner exports one; the handler must not add one
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)
    env, argv, route = DexHandler()._prepare_run(["outline", "/x/a.dex", "--class", "com.t.Ünï"])
    assert "LC_ALL" not in env, "no UTF-8 locale on the system — nothing to set"
    assert route is True
    assert argv[-1] == "com.t.Ünï"

    env, argv, route = DexHandler()._prepare_run(["info", "/x/a.dex"])
    assert route is False, "all-ASCII args survive the C launcher — no routing"


def test_prepare_run_locale_probe_failure_is_not_fatal(monkeypatch):
    def broken(self):
        raise RuntimeError("no locale binary")

    monkeypatch.delenv("LC_ALL", raising=False)  # the macOS runner exports one; the handler must not add one
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", broken)
    env, argv, route = DexHandler()._prepare_run(["outline", "/x/a.dex", "--class", "com.t.Ünï"])
    assert route is True
    assert "LC_ALL" not in env


def test_run_decodes_utf8_and_sets_env(runner, monkeypatch):
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: "C.utf8")
    result = DexHandler()._run("dex_info", ["info", "/x/a.dex"])
    assert result["status"] == "ok"
    call = runner[0]
    assert call["kwargs"]["env"]["LC_ALL"] == "C.utf8"
    assert call["kwargs"]["encoding"] == "utf-8"
    assert call["kwargs"]["errors"] == "replace"


def test_run_replacement_char_never_crashes(runner, monkeypatch):
    """The CLI's UTF-8 output decoded with errors=replace — an undecodable
    byte becomes U+FFFD instead of a UnicodeDecodeError."""
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)

    class RiddenProc:
        returncode = 0
        stdout = '{"class":"com.t.\ufffd"}'
        stderr = ""

    monkeypatch.setattr(dex_mod.subprocess, "run", lambda *a, **k: RiddenProc())
    result = DexHandler()._run("dex_info", ["info", "/x/a.dex"])
    assert result["status"] == "ok"
    assert result["result"] == {"class": "com.t.\ufffd"}


def test_run_args_file_roundtrip(runner, monkeypatch, tmp_path):
    """No UTF-8 locale + non-ASCII arg → the CLI is invoked via --args-file;
    the file holds the exact argv as a JSON array and is removed after."""
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)
    monkeypatch.setattr(dex_mod, "data_dir", lambda: tmp_path)
    argv = ["outline", "/x/a.dex", "--class", "com.t.Ünï"]
    result = DexHandler()._run("dex_outline", argv)
    assert result["status"] == "ok"

    call = runner[0]
    assert call["argv"][3] == "--args-file", call["argv"]
    args_file = Path(call["argv"][4])
    assert not args_file.exists(), "the args file must be removed after the call"
    # re-run with a capturing subprocess to inspect the file content before cleanup
    seen = {}

    def capturing_run(argv_, **kwargs):
        seen["argv"] = argv_
        path = Path(argv_[4])
        seen["content"] = json.loads(path.read_text(encoding="ascii"))
        class P:
            returncode = 0
            stdout = "{}"
            stderr = ""
        return P()

    monkeypatch.setattr(dex_mod.subprocess, "run", capturing_run)
    result = DexHandler()._run("dex_outline", argv)
    assert result["status"] == "ok"
    assert seen["content"] == argv, "the args file must carry the exact argv"


def test_run_args_file_old_jar_fallback(runner, monkeypatch, tmp_path):
    """A pre-0.3.x jar answers usage(2) 'unknown flag --args-file' → retry
    with direct argv (pre-existing behavior is the honest fallback)."""
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)
    monkeypatch.setattr(dex_mod, "data_dir", lambda: tmp_path)
    argv = ["outline", "/x/a.dex", "--class", "com.t.Ünï"]

    procs = [
        type("P", (), {"returncode": 2,
                       "stdout": '{"error":"unknown flag \'--args-file\'","kind":"usage"}',
                       "stderr": ""})(),
        type("P", (), {"returncode": 0, "stdout": '{"ok":true}', "stderr": ""})(),
    ]
    seen = []
    monkeypatch.setattr(dex_mod.subprocess, "run", lambda a, **k: (seen.append(a), procs.pop(0))[1])
    result = DexHandler()._run("dex_outline", argv)
    assert result["status"] == "ok"
    assert len(seen) == 2
    assert seen[0][3] == "--args-file"
    assert seen[1][3:] == argv, "the retry must use the direct argv"
