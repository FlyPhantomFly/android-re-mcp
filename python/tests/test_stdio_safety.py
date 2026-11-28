"""Round-7 Task 1: script logs and child stdin never touch the stdio pipe.

frida's default log handler prints `console.log` output (level `info`)
to stdout, which the stdio transport uses as the JSON-RPC stream; and
every subprocess that inherits the server's stdin can swallow the next
MCP request. Jar-free: fakes only.
"""

from __future__ import annotations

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
    `info` to stdout (verified against the installed frida source)."""
    import frida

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
}

def _stdin_less_calls(tree, path_name: str) -> list[tuple[str, int, str]]:
    """subprocess.run/Popen/check_output/call sites with neither stdin= nor input=."""
    offenders = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("run", "Popen", "check_output", "call")
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"):
            continue
        if any(kw.arg in ("stdin", "input") for kw in node.keywords):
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


def test_the_allow_list_stays_honest():
    """Every allow-listed site must still exist and still use input=."""
    found = 0
    for path in sorted(_SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("run", "Popen", "check_output", "call")
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "subprocess"
                    and any(kw.arg == "input" for kw in node.keywords)
                    and not any(kw.arg == "stdin" for kw in node.keywords)):
                enclosing = [n.name for n in ast.walk(tree)
                             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                             and n.lineno <= node.lineno <= n.end_lineno]
                fn = enclosing[-1] if enclosing else "<module>"
                assert (path.name, fn) in _ALLOW_INPUT, (
                    f"{path.name}:{node.lineno} in {fn} pipes stdin via input= "
                    "but is not in the allow list with a reason")
                found += 1
    assert found == len(_ALLOW_INPUT), (
        f"allow list has {len(_ALLOW_INPUT)} entries but {found} exist in src — stale entries")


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
