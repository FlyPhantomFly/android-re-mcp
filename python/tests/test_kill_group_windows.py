"""_kill_process_group must not crash where os.killpg does not exist (Windows).

It called os.killpg(pid, signal.SIGKILL) unconditionally; on Windows both names are missing, so the AttributeError escaped
and adb_shell_kill / a dump timeout crashed instead of killing the adb client (seen on the windows-latest CI job).
"""

import os

from android_re_mcp.handlers import device


class _Proc:
    pid = 4242
    returncode = None

    def __init__(self):
        self.killed = False

    def kill(self):
        self.killed = True


def test_kill_falls_back_to_proc_kill_without_killpg(monkeypatch):
    monkeypatch.delattr(os, "killpg", raising=False)
    proc = _Proc()
    device._kill_process_group(proc)
    assert proc.killed


def test_kill_uses_the_group_where_killpg_exists(monkeypatch):
    calls = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: calls.append(pid), raising=False)
    proc = _Proc()
    device._kill_process_group(proc)
    assert calls == [4242] and not proc.killed
