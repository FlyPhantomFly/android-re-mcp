"""Concurrency regression tests for the F-PY-4 non-blocking dispatch.

_run_tool must free the event loop while a slow sync handler runs, and
must queue concurrent calls to stateful handler classes instead of
letting them race on shared state.
"""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from android_re_mcp.handlers.device import DeviceHandler, HermesHandler
from android_re_mcp.handlers.dynamic import DynamicHandler
from android_re_mcp.handlers.network import NetworkHandler
from android_re_mcp.server import _run_tool
from mcp.types import CallToolResult

pytest.importorskip("mcp")


class _StatefulHandler:
    """Stands in for Dynamic/Network/Device: holds nominally shared state."""

    _SERIALIZE = True

    def __init__(self) -> None:
        self.log: list[tuple[float, float]] = []

    def work(self, args: dict) -> dict:
        start = time.monotonic()
        time.sleep(args["sleep"])
        self.log.append((start, time.monotonic()))
        return {"status": "ok"}


class _SlowHandler:
    """Stateless: two methods — one slow, one instant."""

    def __init__(self) -> None:
        self.done: list[tuple[str, float]] = []

    def slow(self, args: dict) -> dict:
        time.sleep(args["sleep"])
        self.done.append(("slow", time.monotonic()))
        return {"status": "ok", "who": "slow"}

    def fast(self, args: dict) -> dict:
        self.done.append(("fast", time.monotonic()))
        return {"status": "ok", "who": "fast"}


def _result(res: CallToolResult) -> dict:
    import json

    return json.loads(res.content[0].text)


def test_stateless_slow_handler_does_not_block_the_loop():
    """A slow sync handler must not stall the loop (F-PY-4).

    'slow' is scheduled FIRST: inline dispatch would block the loop for
    its whole run, so 'fast' could only finish after it. Under to_thread
    the loop stays free and 'fast' completes while 'slow' still sleeps.
    """
    slow = _SlowHandler()
    dispatch = {"slow": slow.slow, "fast": slow.fast}
    pools = {}

    async def go():
        slow_task = asyncio.create_task(_run_tool("slow", {"sleep": 0.3}, dispatch, pools))
        fast_task = asyncio.create_task(_run_tool("fast", {}, dispatch, pools))
        return await asyncio.gather(slow_task, fast_task)

    slow_res, fast_res = asyncio.run(go())
    marks = {who: t for who, t in slow.done}
    assert [who for who, _t in slow.done] == ["fast", "slow"]
    assert marks["fast"] < marks["slow"], marks
    assert _result(slow_res)["who"] == "slow"
    assert _result(fast_res)["who"] == "fast"


def test_stateful_handlers_never_overlap():
    stateful = _StatefulHandler()
    dispatch = {"a": stateful.work, "b": stateful.work}
    pools = {}

    async def go():
        return await asyncio.gather(
            _run_tool("a", {"sleep": 0.25}, dispatch, pools),
            _run_tool("b", {"sleep": 0.25}, dispatch, pools),
        )

    asyncio.run(go())
    intervals = sorted(stateful.log)
    assert len(intervals) == 2
    # queueing, not racing: later start is not before earlier end
    assert intervals[1][0] >= intervals[0][1] - 0.05


def test_stateful_flag_is_set_on_the_stateful_classes_and_lambdas_are_free():
    # Semantics flags (the wiring _run_tool keys on)
    assert DynamicHandler._SERIALIZE is True
    assert NetworkHandler._SERIALIZE is True
    assert DeviceHandler._SERIALIZE is True
    assert HermesHandler._SERIALIZE is True
    # plain function/lambda dispatches have no bound _SERIALIZE
    assert getattr(lambda _a: {}, "_SERIALIZE", False) is False


def test_unknown_tool_and_guard_paths_look_the_same():
    dispatch = {"echo": lambda args: {"status": "ok"}}
    res = asyncio.run(_run_tool("nope", {}, dispatch, {}))
    # Unknown tool is a normal structured tool result, not a protocol error.
    assert res.isError is True
    body = _result(res)
    assert body["status"] == "error"
    assert body["reason"] == "unknown_tool"
    assert "reason=unknown_tool" in body["error"]
    assert res.structuredContent == {"status": "error", "reason": "unknown_tool"}

    # guard refusal (install_tool is off by default) → isError + structured body
    res = asyncio.run(_run_tool("install_tool", {"tool_name": "jadx"}, {"echo": lambda a: {}}, {}))
    assert res.isError is True
    assert "refused" in _result(res)["error"]
    assert res.structuredContent == {"status": "error", "reason": "guard_refused"}


def test_handler_exception_is_reported_not_raised():
    def boom(args: dict) -> dict:
        raise RuntimeError("kaboom")

    res = asyncio.run(_run_tool("boom", {}, {"boom": boom}, {}))
    assert res.isError is True
    body = _result(res)
    assert body["status"] == "error"
    assert body["reason"] == "tool_exception"
    assert "RuntimeError: kaboom" in body["error"]
    assert res.structuredContent == {"status": "error", "reason": "tool_exception"}


def test_hermes_decode_does_not_block_device_mcp_tools(monkeypatch, tmp_path):
    """A long hermes_decode must not head-of-line block adb/logcat/UI tools."""
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")
    from mcp import types

    from android_re_mcp.server import create_server

    monkeypatch.delenv("ANDROID_RE_MCP_ALLOWED_DIRS", raising=False)
    started = threading.Event()
    release = threading.Event()

    def slow_hermes_decode(self, args: dict) -> dict:
        started.set()
        assert release.wait(5.0), "test never released slow hermes_decode"
        return {
            "status": "ok",
            "tool": "hermes_decode",
            "output": {"decoder": "slow-stub"},
        }

    def fast_adb_shell(self, args: dict) -> dict:
        return {"status": "ok", "tool": "adb", "output": {"stdout": "ok\n", "stderr": ""}}

    def fast_logcat_read(self, args: dict) -> dict:
        return {"status": "ok", "tool": "adb", "output": {"lines": [], "count": 0}}

    def fast_ui_dump(self, args: dict) -> dict:
        return {"status": "ok", "tool": "adb_ui_dump", "output": {"element_count": 0}}

    monkeypatch.setattr(DeviceHandler, "hermes_decode", slow_hermes_decode)
    monkeypatch.setattr(DeviceHandler, "adb_shell", fast_adb_shell)
    monkeypatch.setattr(DeviceHandler, "adb_logcat_read", fast_logcat_read)
    monkeypatch.setattr(DeviceHandler, "adb_ui_dump", fast_ui_dump)

    server = create_server()
    caller = server.request_handlers[types.CallToolRequest]

    def request(name: str, args: dict):
        return types.CallToolRequest(
            method="tools/call",
            params=types.CallToolRequestParams(name=name, arguments=args),
        )

    async def go():
        decode_task = asyncio.create_task(
            caller(request("hermes_decode", {"bundle_path": str(tmp_path / "bundle.hbc")}))
        )
        try:
            deadline = time.monotonic() + 2.0
            while not started.is_set() and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            assert started.is_set(), "slow hermes_decode never started"

            calls = [
                ("adb_shell", {"command": "true", "serial": "test-serial"}),
                ("adb_logcat_read", {"lines": 5}),
                ("adb_ui_dump", {"serial": "test-serial"}),
            ]
            results = []
            call_started = time.monotonic()
            for name, args in calls:
                res = await asyncio.wait_for(caller(request(name, args)), timeout=1.0)
                results.append((name, res.root))
            elapsed = time.monotonic() - call_started
            assert not decode_task.done(), "slow decode finished before device calls"
            assert elapsed < 1.0, f"device MCP tools blocked behind hermes_decode: {elapsed:.2f}s"

            release.set()
            decode_res = (await asyncio.wait_for(decode_task, timeout=2.0)).root
            return elapsed, results, decode_res
        finally:
            release.set()

    elapsed, results, decode_res = asyncio.run(go())
    assert elapsed < 1.0
    for name, result in results:
        assert result.isError is False, (name, result)
        assert _result(result)["status"] == "ok"
    assert decode_res.isError is False
    assert _result(decode_res) == {
        "status": "ok",
        "tool": "hermes_decode",
        "output": {"decoder": "slow-stub"},
    }


def test_hermes_decode_jobs_serialize_on_their_own_queue(monkeypatch, tmp_path):
    """Two decompiles serialize with each other, but not with device tools."""
    monkeypatch.delenv("ANDROID_RE_MCP_ALLOWED_DIRS", raising=False)
    intervals: list[tuple[float, float]] = []
    active = 0
    lock = threading.Lock()

    def slow_hermes_decode(self, args: dict) -> dict:
        nonlocal active
        with lock:
            active += 1
            assert active == 1, "hermes_decode jobs overlapped"
            start = time.monotonic()
        time.sleep(0.25)
        with lock:
            end = time.monotonic()
            intervals.append((start, end))
            active -= 1
        return {"status": "ok", "tool": "hermes_decode", "output": {"ok": True}}

    def fast_adb_shell(self, args: dict) -> dict:
        return {"status": "ok", "tool": "adb", "output": {"stdout": "ok\n", "stderr": ""}}

    monkeypatch.setattr(DeviceHandler, "hermes_decode", slow_hermes_decode)
    monkeypatch.setattr(DeviceHandler, "adb_shell", fast_adb_shell)

    device = DeviceHandler()
    hermes = HermesHandler(device)
    dispatch = {
        "hermes_decode": hermes.hermes_decode,
        "adb_shell": device.adb_shell,
    }
    pools: dict = {}

    async def go():
        first = asyncio.create_task(
            _run_tool("hermes_decode", {"bundle_path": str(tmp_path / "a.hbc")}, dispatch, pools)
        )
        await asyncio.sleep(0.05)
        second = asyncio.create_task(
            _run_tool("hermes_decode", {"bundle_path": str(tmp_path / "b.hbc")}, dispatch, pools)
        )
        await asyncio.sleep(0.05)
        adb_started = time.monotonic()
        adb_res = await asyncio.wait_for(
            _run_tool("adb_shell", {"command": "true"}, dispatch, pools), timeout=0.5
        )
        adb_elapsed = time.monotonic() - adb_started
        first_res, second_res = await asyncio.wait_for(
            asyncio.gather(first, second), timeout=2.0
        )
        return adb_elapsed, adb_res, first_res, second_res

    adb_elapsed, adb_res, first_res, second_res = asyncio.run(go())
    assert adb_elapsed < 0.2, f"adb blocked behind decompiles: {adb_elapsed:.2f}s"
    assert adb_res.isError is False and _result(adb_res)["status"] == "ok"
    assert first_res.isError is False and second_res.isError is False
    assert len(intervals) == 2
    ordered = sorted(intervals)
    assert ordered[1][0] >= ordered[0][1] - 0.02, intervals
