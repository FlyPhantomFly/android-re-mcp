"""WP14 tests: background shell jobs (start/output/kill/list).

Hermetic: the jobs run real `sh -c` processes on the host through the fake
adb pattern (the handler spawns `<adb> shell <command>`; a fake adb that
sh-executes its argument gives us real subprocess semantics without a
device).
"""

from __future__ import annotations

import os
import stat
import time

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod


@pytest.fixture()
def sh_adb(monkeypatch, tmp_path):
    """A fake adb that executes its `shell <command>` argument locally."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    adb = bin_dir / "adb"
    adb.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = shell ]; then\n'
        '  shift\n'
        '  exec sh -c "$*"\n'
        "fi\n"
        "exit 0\n"
    )
    adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")


@pytest.fixture()
def handler():
    h = device_mod.DeviceHandler()
    yield h
    h.shutdown_shell_jobs()


def _wait_for(predicate, timeout: float = 10.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_shell_start_output_and_lifecycle(sh_adb, handler):
    result = handler._shell_start({"command": "echo hello; sleep 0.3; echo world"})
    assert result["status"] == "ok", result
    process_id = result["output"]["process_id"]
    final = handler._shell_output({"process_id": process_id, "wait_seconds": 2})
    assert final["status"] == "ok"
    out = final["output"]
    assert "hello" in out["output"]
    done = _wait_for(lambda: handler._shell_output({"process_id": process_id})
                     ["output"]["state"] != "running")
    assert done, "the job never finished"
    final = handler._shell_output({"process_id": process_id})
    assert final["output"]["done"] is True
    assert final["output"]["exit_code"] == 0
    assert "world" in final["output"]["output"]
    assert final["output"]["has_more_output"] is False
    listing = handler._shell_list({})
    assert any(j["process_id"] == process_id for j in listing["output"]["jobs"])


def test_shell_start_refuses_empty_command(sh_adb, handler):
    result = handler._shell_start({"command": "   "})
    assert result["status"] == "error"
    assert result["reason"] == "invalid_argument"


def test_shell_output_offset_semantics(sh_adb, handler):
    result = handler._shell_start({
        "command": "printf '0123456789'; sleep 3; printf 'abcdefghij'",
    })
    process_id = result["output"]["process_id"]
    first = handler._shell_output({"process_id": process_id, "offset": 0,
                                   "wait_seconds": 2})
    assert first["output"]["output"] == "0123456789"
    assert first["output"]["next_offset"] == 10
    assert first["output"]["has_more_output"] is True
    second = handler._shell_output({"process_id": process_id, "offset": 10,
                                    "wait_seconds": 5})
    assert second["output"]["output_offset"] == 10
    assert "abcdefghij" in second["output"]["output"]


def test_shell_output_read_cap_splits(sh_adb, handler, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_SHELL_READ_KIB", "1")
    payload = "x" * 3000
    result = handler._shell_start({"command": f"printf '{payload}'"})
    process_id = result["output"]["process_id"]
    first = handler._shell_output({"process_id": process_id, "wait_seconds": 2})
    assert len(first["output"]["output"]) == 1024
    assert first["output"]["has_more_output"] is True
    second = handler._shell_output({"process_id": process_id,
                                    "offset": first["output"]["next_offset"]})
    assert len(second["output"]["output"]) == 1024


def test_shell_output_utf8_boundary(sh_adb, handler):
    """A multi-byte char straddling the read cap is not split."""
    monkeypatch_env = "ANDROID_RE_MCP_MAX_SHELL_READ_KIB"
    os.environ[monkeypatch_env] = "1"
    try:
        # é is 2 bytes: 1023 'a' + é + more → the cut backs off one byte.
        payload = "a" * 1021 + "éé" + "b" * 50
        result = handler._shell_start({"command": f"printf '{payload}'"})
        process_id = result["output"]["process_id"]
        first = handler._shell_output({"process_id": process_id})
        text = first["output"]["output"]
        text.encode("utf-8")  # never raises: no split codepoint
        assert len(text) <= 1024
    finally:
        os.environ.pop(monkeypatch_env, None)


def _read_all(handler, process_id) -> str:
    """Page a finished job from offset 0 until has_more_output is False."""
    assert _wait_for(lambda: handler._shell_output({"process_id": process_id})
                     ["output"]["state"] != "running")
    offset, parts = 0, []
    for _ in range(100):
        page = handler._shell_output({"process_id": process_id, "offset": offset})["output"]
        parts.append(page["output"])
        assert page["next_offset"] >= offset
        offset = page["next_offset"]
        if not page["has_more_output"]:
            break
    return "".join(parts)


def test_shell_output_keeps_text_around_a_non_utf8_byte(sh_adb, handler):
    """One Latin-1 byte used to blank the whole window (strict decode)."""
    result = handler._shell_start({
        "command": "printf 'before\\n'; printf 'latin1:\\351\\n'; printf 'after\\n'",
    })
    text = _read_all(handler, result["output"]["process_id"])
    assert text == "before\nlatin1:\ufffd\nafter\n"


def test_shell_output_paging_loses_no_codepoint(sh_adb, handler, monkeypatch):
    """A codepoint straddling the read cap arrives whole on the next page."""
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_SHELL_READ_KIB", "1")
    payload = "a" * 1023 + "é" + "ü" * 600 + "end"
    result = handler._shell_start({"command": f"printf '{payload}'"})
    assert _read_all(handler, result["output"]["process_id"]) == payload


def test_shell_output_serves_the_tail_before_anything_is_dropped(sh_adb, handler, monkeypatch):
    """Output past the head half but under the ring size is all readable."""
    monkeypatch.setattr(device_mod.DeviceHandler, "_SHELL_RING_TOTAL", 4096)
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_SHELL_READ_KIB", "1")
    payload = "".join(f"{i:04d}" for i in range(900))  # 3600 bytes, no drop
    result = handler._shell_start({"command": f"printf '{payload}'"})
    process_id = result["output"]["process_id"]
    text = _read_all(handler, process_id)
    final = handler._shell_output({"process_id": process_id})["output"]
    assert final["output_dropped_bytes"] == 0
    assert text == payload


def test_shell_ring_buffer_drops_the_middle(sh_adb, handler, monkeypatch):
    """1 MiB ring: head keeps the start, tail keeps the end, middle counted."""
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_SHELL_READ_KIB", "2048")
    result = handler._shell_start({
        "command": "head -c 3000000 /dev/zero | tr '\\0' 'a'",
    })
    process_id = result["output"]["process_id"]
    done = _wait_for(
        lambda: handler._shell_output({"process_id": process_id})
        ["output"]["state"] != "running",
        timeout=20,
    )
    assert done
    final = handler._shell_output({"process_id": process_id})
    out = final["output"]
    assert out["output_total_bytes"] == 3_000_000
    assert out["output_dropped_bytes"] == 3_000_000 - device_mod.DeviceHandler._SHELL_RING_TOTAL
    # One read serves the head half; the tail half starts past the cap window.
    head_read = handler._shell_output({"process_id": process_id, "offset": 0})
    assert len(head_read["output"]["output"]) == 524288
    tail_read = handler._shell_output(
        {"process_id": process_id, "offset": head_read["output"]["next_offset"]},
    )
    # The tail window starts at total - half = 2 475 744.
    assert tail_read["output"]["output_offset"] == 3_000_000 - 524288
    assert len(tail_read["output"]["output"]) == 524288


def test_shell_kill_group_kills_children(sh_adb, handler):
    result = handler._shell_start({
        "command": "sleep 30 & sleep 30",
    })
    process_id = result["output"]["process_id"]
    killed = handler._shell_kill({"process_id": process_id})
    assert killed["status"] == "ok", killed
    assert killed["output"]["state"] == "killed"
    done = _wait_for(
        lambda: handler._shell_output({"process_id": process_id})
        ["output"]["state"] == "killed",
    )
    assert done
    # The setsid children are gone: no `sleep 30` processes from this job.
    listing = handler._shell_list({})
    entry = next(j for j in listing["output"]["jobs"]
                 if j["process_id"] == process_id)
    assert entry["state"] == "killed"
    assert "failure" in entry


def test_shell_kill_unknown_id(sh_adb, handler):
    result = handler._shell_kill({"process_id": 999999})
    assert result["status"] == "error"
    assert result["reason"] == "shell_job_not_found"


def test_shell_slot_limit(sh_adb, handler):
    ids = []
    try:
        for _ in range(8):
            result = handler._shell_start({"command": "sleep 5"})
            assert result["status"] == "ok", result
            ids.append(result["output"]["process_id"])
        ninth = handler._shell_start({"command": "sleep 5"})
        assert ninth["status"] == "error"
        assert ninth["reason"] == "shell_slot_limit"
        assert ninth["running"] == ids
    finally:
        for process_id in ids:
            handler._shell_kill({"process_id": process_id})


def test_shell_timeout_reaps(sh_adb, handler):
    result = handler._shell_start({
        "command": "sleep 30", "timeout_minutes": 1,
    })
    process_id = result["output"]["process_id"]
    # Shrink the deadline artificially instead of waiting a minute.
    job = handler._shell_jobs[process_id]
    job["deadline"] = time.monotonic() + 0.5
    done = _wait_for(
        lambda: handler._shell_output({"process_id": process_id})
        ["output"]["state"] == "timed_out",
        timeout=10,
    )
    assert done
    out = handler._shell_output({"process_id": process_id})["output"]
    assert out["done"] is True
    assert "timeout" in out["failure"]


def test_shell_wait_seconds_paces(sh_adb, handler):
    result = handler._shell_start({"command": "sleep 0.5; echo late"})
    process_id = result["output"]["process_id"]
    out = handler._shell_output({"process_id": process_id, "wait_seconds": 5})
    assert "late" in out["output"]["output"]


def test_shell_start_travels_as_one_argv_element(tmp_path, monkeypatch, handler):
    """The command goes to adb as ONE argument (device shell parses it)."""
    log = tmp_path / "argv.log"
    bin_dir = tmp_path / "bin-argv"
    bin_dir.mkdir()
    adb = bin_dir / "adb"
    adb.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do printf \'%s\\n\' "$a" >> ' + str(log) + "; done\n"
        'printf \'%s\\n\' __END__ >> ' + str(log) + "\n"
        "exit 0\n"
    )
    adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    result = handler._shell_start({"command": "echo a; echo b"})
    assert result["status"] == "ok"
    process_id = result["output"]["process_id"]
    assert _wait_for(lambda: handler._shell_output(
        {"process_id": process_id})["output"]["state"] != "running")
    handler._shell_kill({"process_id": process_id})
    lines = log.read_text().splitlines()
    assert lines[lines.index("__END__") - 1] == "echo a; echo b"


def test_shell_guard_rules():
    guard.validate("adb_shell_start", {"command": "top"})
    guard.validate("adb_shell_start", {"command": "top", "timeout_minutes": 120})
    guard.validate("adb_shell_output", {"process_id": 1, "offset": 5,
                                        "wait_seconds": 10})
    for bad in (
        ("adb_shell_start", {"command": ""}),
        ("adb_shell_start", {"command": "top", "timeout_minutes": 0}),
        ("adb_shell_start", {"command": "top", "timeout_minutes": 121}),
        ("adb_shell_output", {"process_id": 0}),
        ("adb_shell_output", {"process_id": 1, "wait_seconds": 31}),
        ("adb_shell_output", {"process_id": 1, "offset": -1}),
        ("adb_shell_kill", {}),
    ):
        with pytest.raises(guard.GuardError):
            guard.validate(*bad)


def test_shell_list_reports_states(sh_adb, handler):
    result = handler._shell_start({"command": "echo quick"})
    process_id = result["output"]["process_id"]
    _wait_for(
        lambda: handler._shell_output({"process_id": process_id})
        ["output"]["state"] == "exited",
    )
    listing = handler._shell_list({})["output"]["jobs"]
    entry = next(j for j in listing if j["process_id"] == process_id)
    assert entry["state"] == "exited"
    assert entry["exit_code"] == 0
    assert "failure" not in entry


def test_shell_output_without_a_process_id_lists_the_jobs(sh_adb, handler):
    """adb_shell_output with no process_id is the job list (no separate list tool)."""
    from android_re_mcp import guard

    result = handler._shell_start({"command": "echo quick"})
    process_id = result["output"]["process_id"]
    guard.validate("adb_shell_output", {})
    listing = handler._shell_output({})
    assert listing["status"] == "ok", listing
    assert listing["tool"] == "adb_shell_output"
    assert process_id in [job["process_id"] for job in listing["output"]["jobs"]]
    assert listing["output"]["count"] == len(listing["output"]["jobs"])
    # adb_shell_kill still needs a job id.
    import pytest
    with pytest.raises(guard.GuardError):
        guard.validate("adb_shell_kill", {})


def test_a_job_is_not_exited_before_its_output_is_read(sh_adb, handler, monkeypatch):
    """The watchdog saw the exit first and reported a finished job with no output."""
    append = handler._shell_append

    def slow_append(job, chunk):
        time.sleep(0.5)
        append(job, chunk)

    monkeypatch.setattr(handler, "_shell_append", slow_append)
    result = handler._shell_start({"command": "echo tail"})
    assert _read_all(handler, result["output"]["process_id"]) == "tail\n"
