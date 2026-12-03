"""Round-7 Task 1: script logs and child stdin never touch the stdio pipe.

frida's default log handler prints `console.log` output (level `info`)
to stdout, which the stdio transport uses as the JSON-RPC stream; and
every subprocess that inherits the server's stdin can swallow the next
MCP request. Jar-free: fakes only.
"""

from __future__ import annotations

import pytest

import ast
import queue
import sys
from pathlib import Path

from android_re_mcp.handlers.dynamic import attach_log_handler, quiet_log_handler

_SRC = Path(__file__).resolve().parent.parent / "src" / "android_re_mcp"


# ── script log handler ───────────────────────────────────────────────────

class _FakeScript:
    def __init__(self):
        self.handler = None

    def set_log_handler(self, handler):  # noqa: ANN001
        self.handler = handler


def test_set_log_handler_is_called_on_attach(capsys):
    script = _FakeScript()
    attach_log_handler(script)
    assert script.handler is not None, "set_log_handler was not called"


def test_handler_sends_nothing_to_stdout(capsys):
    q: queue.Queue = queue.Queue()
    handler = quiet_log_handler(q)
    handler("info", "hello from console.log")
    captured = capsys.readouterr()
    assert captured.out == "", "script log reached stdout (the JSON-RPC stream)"
    assert q.get_nowait() == "[console.info] hello from console.log"


def test_handler_without_queue_writes_stderr_not_stdout(capsys):
    handler = quiet_log_handler()
    handler("info", "on stderr")
    captured = capsys.readouterr()
    assert captured.out == "", "script log reached stdout (the JSON-RPC stream)"
    assert "on stderr" in captured.err


def test_frida_default_handler_reaches_stdout_but_ours_does_not(capsys):
    """The reason the helper exists: frida's own default handler prints
    `info` to stdout (verified against the installed frida source).

    frida is an OPTIONAL extra (not in [dev]), so CI does not install it;
    skip honestly instead of failing the matrix job (round-10 container
    run found this failing with ModuleNotFoundError under the CI install).
    """
    frida = pytest.importorskip("frida")

    source = __import__("inspect").getsource(frida.core.Script.default_log_handler)
    assert "sys.stdout" in source
    script = _FakeScript()
    attach_log_handler(script)
    script.handler("info", "captured")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert script.handler is not None


# ── every subprocess call is detached from the server's stdin ────────────

# Deliberate stdin pipes, with reasons:
_ALLOW_INPUT = {
    # openssl pkcs7 -print_certs reads the DER certificate from stdin;
    # subprocess.run(input=...) implies stdin=PIPE — that IS the pipe.
    ("apkops.py", "_openssl_cert_details"),
    # the R7-14.3 regex workers feed the smali text on a stdin pipe;
    # stdin=DEVNULL would break them (input= is the deliberate pipe).
    ("patcher.py", "_do_replace"),
    ("patcher.py", "_bounded_count"),
}

_SUBPROCESS_FUNCTIONS = ("run", "Popen", "check_output", "call", "check_call")
# input= is a valid keyword only for run and check_output (R8-2); Popen,
# call and check_call take stdin= only.
_INPUT_OK = {"run", "check_output"}


def _subprocess_names(tree):
    """Names bound to the subprocess module or to its functions — imports
    anywhere in the module (function-level imports included).
    `from subprocess import *` is out of scope. Returns (module aliases,
    {bound name: subprocess function})."""
    module_aliases = set()
    function_map = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    module_aliases.add(alias.asname or "subprocess")
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name == "*":
                    continue
                if alias.name in _SUBPROCESS_FUNCTIONS:
                    function_map[alias.asname or alias.name] = alias.name
    return module_aliases, function_map


def _call_fn_name(node, function_map):
    """The subprocess function a call invokes through a bound name, or None."""
    if not isinstance(node, ast.Call):
        return None
    if isinstance(node.func, ast.Attribute) and node.func.attr in _SUBPROCESS_FUNCTIONS:
        if isinstance(node.func.value, ast.Name):
            return node.func.attr  # resolved by the caller against module aliases
    if isinstance(node.func, ast.Name) and node.func.id in function_map:
        return function_map[node.func.id]  # a from-import binding (possibly aliased)
    return None


def _stdin_less_calls(tree, path_name: str) -> list[tuple[str, int, str]]:
    """subprocess run/Popen/check_output/call/check_call sites whose stdin
    is not detached: no stdin=, and input= only where it is a valid
    keyword (run/check_output). Module aliases and from-imports count;
    `import subprocess as sp; sp.run(...)` is caught (the round-7 scan
    missed it — mutation M8 survived)."""
    module_aliases, function_map = _subprocess_names(tree)
    offenders = []
    for node in ast.walk(tree):
        fn_name = _call_fn_name(node, function_map)
        if fn_name is None:
            continue
        if isinstance(node.func, ast.Attribute):
            if node.func.value.id not in module_aliases:
                continue
        elif node.func.id not in function_map:
            continue
        has_stdin = any(kw.arg == "stdin" for kw in node.keywords)
        has_input = any(kw.arg == "input" for kw in node.keywords)
        if has_stdin or (has_input and fn_name in _INPUT_OK):
            continue
        enclosing = [n.name for n in ast.walk(tree)
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and n.lineno <= node.lineno <= n.end_lineno]
        fn = enclosing[-1] if enclosing else "<module>"
        offenders.append((path_name, node.lineno, fn))
    return offenders


def test_every_subprocess_call_detaches_stdin():
    offenders = []
    for path in sorted(_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for _file_name, lineno, fn in _stdin_less_calls(tree, path.name):
            if (path.name, fn) in _ALLOW_INPUT:
                continue
            offenders.append(f"{path.name}:{lineno} in {fn}")
    assert offenders == [], (
        "subprocess calls without stdin= (a child can steal the next MCP "
        "request from the stdio pipe) and without input= (deliberate pipes "
        f"are allow-listed with a reason): {offenders}")


def _text_decode_less_calls(tree, path_name: str) -> list[tuple[str, int, str]]:
    """subprocess call sites with text=True but no errors=/encoding=: one
    truncated multibyte byte in the child's output used to kill the whole
    capture (the logcat reader died on a single invalid byte)."""
    module_aliases, function_map = _subprocess_names(tree)
    offenders = []
    for node in ast.walk(tree):
        fn_name = _call_fn_name(node, function_map)
        if fn_name is None:
            continue
        if isinstance(node.func, ast.Attribute):
            if node.func.value.id not in module_aliases:
                continue
        elif node.func.id not in function_map:
            continue
        has_text = any(kw.arg == "text" and _kw_true(kw) for kw in node.keywords)
        if not has_text:
            continue
        if any(kw.arg in ("errors", "encoding") for kw in node.keywords):
            continue
        enclosing = [n.name for n in ast.walk(tree)
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and n.lineno <= node.lineno <= n.end_lineno]
        fn = enclosing[-1] if enclosing else "<module>"
        offenders.append((path_name, node.lineno, fn))
    return offenders


def _kw_true(kw) -> bool:
    """text=True (an ast.Constant True); `text=text` variables are assumed
    deliberate and skipped."""
    return isinstance(kw.value, ast.Constant) and kw.value.value is True


def test_every_text_subprocess_decodes_with_errors_or_encoding():
    offenders = []
    for path in sorted(_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for file_name, lineno, fn in _text_decode_less_calls(tree, path.name):
            offenders.append(f"{file_name}:{lineno} in {fn}")
    assert offenders == [], (
        "text=True subprocess calls without errors=/encoding= die on the "
        f"first invalid byte in the child's output: {offenders}")


def test_the_decode_scan_catches_a_new_offender(tmp_path):
    """The scanner actually fires (it is the guard, so it must not rot)."""
    bad = tmp_path / "badmod.py"
    bad.write_text("import subprocess\n"
                   "def f():\n"
                   "    subprocess.run(['ls'], text=True)\n")
    tree = ast.parse(bad.read_text())
    assert _text_decode_less_calls(tree, "badmod.py")
    good = tmp_path / "goodmod.py"
    good.write_text("import subprocess\n"
                    "def f():\n"
                    "    subprocess.run(['ls'], text=True, errors='replace')\n")
    tree = ast.parse(good.read_text())
    assert _text_decode_less_calls(tree, "goodmod.py") == []


def test_every_create_script_attaches_a_log_handler():
    """Pin the call sites: every `X.create_script(...)` result must be
    wrapped in attach_log_handler(...) (or set_log_handler called on it)
    before anything else touches the script."""
    offenders = []
    for path in sorted(_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            value = node.value
            is_bare = (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                       and value.func.attr == "create_script")
            if not is_bare:
                continue
            wrapped = (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
                       and value.func.id == "attach_log_handler"
                       and isinstance(value.args[0], ast.Call)
                       and isinstance(value.args[0].func, ast.Attribute)
                       and value.args[0].func.attr == "create_script")
            if not wrapped:
                offenders.append(f"{path.name}:{node.lineno}: {ast.unparse(node)[:90]}")
    assert offenders == [], (
        "create_script without a log handler — frida's default prints "
        f"console.log to stdout (the JSON-RPC stream under stdio): {offenders}")


def test_scan_recognizes_every_import_form():
    """R8-2: plain, aliased module, from-imports (with and without as),
    and function-level imports — each form flags a stdin-less call and
    accepts a detached one."""
    cases = [
        ("plain",
         "import subprocess\nsubprocess.run(['true'])\n"),
        ("aliased-module",
         "import subprocess as sp\nsp.run(['true'])\n"),
        ("from-import-run",
         "from subprocess import run\nrun(['true'])\n"),
        ("from-import-aliased",
         "from subprocess import Popen as P\nP(['true'])\n"),
        ("inside-function",
         "import subprocess as sp\ndef f():\n    sp.run(['true'])\n"),
        ("from-inside-function",
         "def f():\n    from subprocess import check_output\n    check_output(['true'])\n"),
    ]
    for name, source in cases:
        tree = ast.parse(source)
        assert _stdin_less_calls(tree, name), f"{name}: a stdin-less call was not flagged"
        # the same call with input= (valid only for run/check_output)
        if "Popen" not in source:
            tree2 = ast.parse(source.replace("(['true'])", "(['true'], input=b'x')"))
            assert not _stdin_less_calls(tree2, name), f"{name}: input= did not satisfy the rule"
        # the same call detached with stdin=
        tree3 = ast.parse(source.replace("(['true'])", "(['true'], stdin=None)"))
        assert not _stdin_less_calls(tree3, name), f"{name}: stdin= did not satisfy the rule"


def test_scan_rejects_input_for_popen_and_call():
    """input= is only a valid keyword for run/check_output; Popen, call
    and check_call need stdin= even when input= is present (which would
    be a TypeError anyway)."""
    for form in ("from subprocess import call\ncall(['true'], input=b'x')\n",
                 "from subprocess import Popen\nPopen(['true'], input=b'x')\n",
                 "import subprocess\nsubprocess.check_call(['true'], input=b'x')\n"):
        tree = ast.parse(form)
        assert _stdin_less_calls(tree, "x"), "input= satisfied the rule for a non-run function"


def test_star_import_is_out_of_scope():
    """`from subprocess import *` resolves nothing: a bare run() after a
    star import is not flagged (documented limitation)."""
    tree = ast.parse("from subprocess import *\nrun(['true'])\n")
    assert _stdin_less_calls(tree, "star") == []


def test_no_except_handler_returns_raw_str_exc():
    """Pin the wiring: the tool-call except must build its error through
    _sanitize_error — a raw 'error': str(exc) leaks host paths."""
    server_src = (_SRC / "server.py").read_text(encoding="utf-8")
    tree = ast.parse(server_src)
    offenders = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        for sub in ast.walk(node):
            if (isinstance(sub, ast.Dict)
                    and any(isinstance(k, ast.Constant) and k.value == "error" for k in sub.keys)):
                for v in sub.values:
                    if (isinstance(v, ast.Call) and isinstance(v.func, ast.Name)
                            and v.func.id == "str"
                            and isinstance(v.args[0], ast.Name) and v.args[0].id == "exc"):
                        offenders.append(f"server.py:{sub.lineno}")
    assert offenders == [], f"'error': str(exc) in an except handler leaks host paths: {offenders}"
    assert "_sanitize_error(exc)" in server_src, "the sanitizer is not wired into the handler"


def _input_pipe_sites(tree, path_name: str) -> list[tuple[str, int, str]]:
    """Sites that pipe stdin via input= (valid only for run/check_output) —
    the allow-list's population."""
    module_aliases, function_map = _subprocess_names(tree)
    sites = []
    for node in ast.walk(tree):
        fn_name = _call_fn_name(node, function_map)
        if fn_name is None:
            continue
        if isinstance(node.func, ast.Attribute):
            if node.func.value.id not in module_aliases:
                continue
        elif node.func.id not in function_map:
            continue
        if fn_name not in _INPUT_OK:
            continue
        has_stdin = any(kw.arg == "stdin" for kw in node.keywords)
        has_input = any(kw.arg == "input" for kw in node.keywords)
        if has_stdin or not has_input:
            continue
        enclosing = [n.name for n in ast.walk(tree)
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and n.lineno <= node.lineno <= n.end_lineno]
        fn = enclosing[-1] if enclosing else "<module>"
        sites.append((path_name, node.lineno, fn))
    return sites


def test_the_allow_list_stays_honest():
    """Every allow-listed site must still exist and still use input=; every
    input= site (any import form) must be allow-listed with a reason."""
    found = set()
    for path in sorted(_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for path_name, lineno, fn in _input_pipe_sites(tree, path.name):
            assert (path_name, fn) in _ALLOW_INPUT, (
                f"{path_name}:{lineno} in {fn} pipes stdin via input= "
                "but is not in the allow list with a reason")
            found.add((path_name, fn))
    listed = set(_ALLOW_INPUT)
    assert found == listed, {
        "sites_not_listed": sorted(found - listed),
        "stale_entries": sorted(listed - found),
    }


def test_the_real_pipe_survives_a_child_with_devnull():
    """End to end: a detached child cannot steal the next request."""
    import os
    import subprocess

    r, w = os.pipe()
    os.write(w, b"req-1\nreq-2\n")
    os.close(w)
    os.dup2(r, 0)
    os.close(r)
    first = os.read(0, 6)
    subprocess.run([sys.executable, "-c", "import os; os.read(0, 1 << 20)"],
                   capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
    os.set_blocking(0, False)
    try:
        second = os.read(0, 6)
    except BlockingIOError:
        second = b"(would block)"
    assert first == b"req-1\n"
    assert second == b"req-2\n", f"the child consumed the next request: {second!r}"
