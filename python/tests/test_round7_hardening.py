"""Round-7 Task 14: hardening — JS splice, r2 -N, regex DoS, error leak, abi.

All five reproduced before the fix: the var-line fallback spliced a raw
f-string into JS; r2 read the user's rc files; (a+)+$ hung a 60-char
smali line (killed the repro's own timeout); the generic tool-except
returned str(exc) with absolute home paths; the guard's abi check only
ran for frida_server_push, so il2cpp_dump's filename-building abi took
'../../evil'.
"""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

from android_re_mcp.handlers.dynamic import DynamicHandler
from android_re_mcp.handlers.native import NativeHandler
from android_re_mcp.handlers.patcher import PatcherHandler
from android_re_mcp import guard


class RecordingScript:
    created: list["RecordingScript"] = []

    def __init__(self, src):
        self.src = src
        self._handlers = []
        RecordingScript.created.append(self)

    def set_log_handler(self, handler):  # noqa: ANN001
        pass

    def on(self, kind, fn):  # noqa: ANN001
        self._handlers.append(fn)

    def load(self):
        for fn in self._handlers:
            fn({"payload": {"type": "scan_complete"}}, None)

    def unload(self):
        pass

    def post(self, msg):  # noqa: ANN001
        raise RuntimeError("no post support")  # force the var-line fallback


def install_frida(monkeypatch, post_fails=True):
    session = types.SimpleNamespace()

    class S(RecordingScript):
        def post(self, msg):  # noqa: ANN001
            if post_fails:
                raise RuntimeError("no post support")

    session.create_script = lambda src: S(src)
    device = types.SimpleNamespace(attach=lambda pkg: session,
                                   enumerate_applications=lambda: [],
                                   enumerate_processes=lambda: [])
    fake = types.ModuleType("frida")

    class DM:
        def add_remote_device(self, endpoint, **kw):  # noqa: ANN001
            return device

    fake.get_device_manager = lambda: DM()
    fake.get_usb_device = lambda timeout=10: device
    monkeypatch.setitem(sys.modules, "frida", fake)
    return device


def test_find_bytes_fallback_escapes_the_search_value(monkeypatch):
    device = install_frida(monkeypatch, post_fails=True)
    RecordingScript.created.clear()
    h = DynamicHandler()
    h._frida_session = device.attach("x")  # the session the tool injects into
    h._frida_device = device
    h._output_queue = __import__("queue").Queue()
    h._pending_output = []

    evil = 'x"; console.log("PWNED"); var y = "'
    h.frida_find_bytes({"search_string": evil, "max_results": 1})
    patched = RecordingScript.created[-1].src
    var_lines = [l for l in patched.splitlines() if l.strip().startswith("var SEARCH_STRING")]
    assert var_lines, "no var line in the patched script"
    assert var_lines[0].strip() == f'var SEARCH_STRING = {json.dumps(evil)};', (
        f"the value was not json-escaped: {var_lines[0]}")


def test_r2_runs_with_no_rc_files(tmp_path, monkeypatch):
    argv_log = tmp_path / "argv.log"
    fake_r2 = tmp_path / "r2"
    fake_r2.write_text("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> "
                       + str(argv_log) + "; done\nexit 0\n")
    fake_r2.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", str(tmp_path))
    so = tmp_path / "lib.so"
    so.write_bytes(b"\x7fELF" + b"\0" * 100)
    NativeHandler().native_disasm({"so_path": str(so), "target": "foo", "n_instructions": 4})
    argv = argv_log.read_text().splitlines()
    assert "-N" in argv, f"r2 may read the user's rc files: {argv}"


def test_catastrophic_regex_is_bounded(tmp_path):
    """The call answers within the timeout. Runs in a child that
    hard-exits: the abandoned worker thread is stuck in re's C loop
    holding the GIL and would hang a normal interpreter shutdown."""
    smali = tmp_path / "smali" / "com" / "example"
    smali.mkdir(parents=True)
    # A statement after the a-run keeps `$` from matching at the run's end,
    # which is what makes `(a+)+$` catastrophic — within a method body too.
    (smali / "Foo.smali").write_text(
        ".class public Lcom/example/Foo;\n.method public run()V\n    "
        + "a" * 60 + "\n    const/4 v0, 0x0\n.end method\n")
    child = (
        "import json, os, sys, time\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from android_re_mcp.handlers.patcher import PatcherHandler\n"
        "t0 = time.time()\n"
        "r = PatcherHandler().smali_patch({'smali_dir': " + json.dumps(str(tmp_path / "smali")) + ",\n"
        "    'class_name': 'com.example.Foo', 'search': '(a+)+$', 'replace': 'X',\n"
        "    'use_regex': True, 'method_name': 'run'})\n"
        "print(json.dumps({'elapsed': time.time() - t0, 'r': r}), flush=True)\n"
        "os._exit(0)\n"  # the abandoned re worker must not block shutdown
    )
    import android_re_mcp

    src_root = Path(android_re_mcp.__file__).resolve().parent.parent
    import os

    env = {**os.environ, "PYTHONPATH": str(src_root)}  # mutations must reach the child
    t0 = time.time()
    proc = subprocess.run([sys.executable, "-c", child, str(src_root)],
                          capture_output=True, text=True, timeout=30, env=env)
    elapsed = time.time() - t0
    assert proc.returncode == 0, proc.stderr[-500:]
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["elapsed"] < 10, f"the call answered after {payload['elapsed']:.0f}s"
    assert elapsed < 30
    assert payload["r"]["status"] == "error"
    assert "regex" in payload["r"]["error"] and (
        "backtracking" in payload["r"]["error"] or "longer" in payload["r"]["error"])


def test_normal_regex_still_patches(tmp_path):
    smali = tmp_path / "smali" / "com" / "example"
    smali.mkdir(parents=True)
    (smali / "Bar.smali").write_text(
        ".class public Lcom/example/Bar;\n.method public run()V\n    const v0, 7\n    return\n.end method\n")
    out = PatcherHandler().smali_patch({"smali_dir": str(tmp_path / "smali"),
                                        "class_name": "com.example.Bar",
                                        "search": r"const v0, \d+", "replace": "const v0, 8",
                                        "use_regex": True, "method_name": "run"})
    assert out["status"] == "ok"
    assert "const v0, 8" in (smali / "Bar.smali").read_text()


def test_sanitize_error_elides_home_paths(tmp_path, monkeypatch):
    from android_re_mcp.server import _sanitize_error

    monkeypatch.setattr("android_re_mcp.server.Path.home", lambda: tmp_path)
    exc = RuntimeError(f"cannot read {tmp_path}/.android/adbkey")
    sanitized = _sanitize_error(exc)
    assert str(tmp_path) not in sanitized, "the absolute home path leaked"
    assert "~" in sanitized
    assert sanitized.startswith("RuntimeError:")


def test_il2cpp_dump_abi_is_guarded():
    with pytest.raises(guard.GuardError):
        guard.validate("il2cpp_dump", {"apk_path": "/x/a.apk", "abi": "../../evil"})
    guard.validate("il2cpp_dump", {"apk_path": "/x/a.apk", "abi": "arm64-v8a"})
