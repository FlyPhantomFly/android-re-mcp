"""Per-target notes: a process-qualified name gets its own folder, and writes replace the file whole
(pass-6 F-97). com.app:svc used to be stored as com.app_svc/, the folder of the package com.app_svc."""

from __future__ import annotations

from android_re_mcp.handlers import memory as memory_mod
from android_re_mcp.handlers.memory import MemoryHandler


def test_a_process_name_and_a_lookalike_package_keep_separate_notes():
    h = MemoryHandler()
    a = h.memory_write({"package": "com.app:svc", "content": "process notes"})
    b = h.memory_write({"package": "com.app_svc", "content": "package notes"})
    assert a["output"]["path"] != b["output"]["path"]
    assert h.memory_read({"package": "com.app:svc"})["output"]["content"] == "process notes"
    assert h.memory_read({"package": "com.app_svc"})["output"]["content"] == "package notes"


def test_a_failed_write_leaves_the_old_notes_and_no_temp_file(monkeypatch):
    h = MemoryHandler()
    path = h.memory_write({"package": "com.example", "content": "keep me"})["output"]["path"]

    def boom(src, dst):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(memory_mod.os, "replace", boom)
        try:
            h.memory_write({"package": "com.example", "content": "new"})
        except OSError:
            pass
    assert h.memory_read({"package": "com.example"})["output"]["content"] == "keep me"
    from pathlib import Path
    assert [p.name for p in Path(path).parent.iterdir()] == ["memory.md"]
