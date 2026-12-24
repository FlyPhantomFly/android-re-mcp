"""The server on the wire: raw JSON-RPC over stdio, one process per test.

Protocol 2026-07-28 has no initialize: every request carries its version in
``_meta``. Older versions keep the handshake. The messages are written by hand
so that a change in the mcp library's client cannot hide one in the server.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from android_re_mcp import guard

SRC = Path(__file__).resolve().parents[1] / "src"
HANDSHAKE_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]
MODERN = "2026-07-28"
META = {
    "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
}


class Wire:
    """One server process and the messages it sent."""

    def __init__(self, version: str, home: Path):
        self.version = version
        env = dict(os.environ, PYTHONPATH=str(SRC), HOME=str(home))
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "android_re_mcp"], env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self._inbox: queue.Queue = queue.Queue()
        self.seen: list[dict] = []
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        for line in self.proc.stdout:
            self._inbox.put(json.loads(line))

    def send(self, message: dict) -> None:
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
        self.proc.stdin.flush()

    def wait(self, wanted) -> dict:
        """The next message ``wanted`` accepts; the others stay in ``seen``."""
        while True:
            message = self._inbox.get(timeout=30)
            self.seen.append(message)
            if wanted(message):
                return message

    def start(self, request_id: int, method: str, **params) -> None:
        if self.version == MODERN:
            params["_meta"] = META
        self.send({"id": request_id, "method": method, "params": params})

    def ask(self, request_id: int, method: str, **params) -> dict:
        self.start(request_id, method, **params)
        return self.wait(lambda m: m.get("id") == request_id)

    def initialize(self) -> dict:
        reply = self.ask(0, "initialize", protocolVersion=self.version, capabilities={},
                         clientInfo={"name": "test", "version": "1"})
        self.send({"method": "notifications/initialized"})
        return reply["result"]

    def notifications(self, method: str) -> list[dict]:
        return [m for m in self.seen if m.get("method") == method]


@pytest.fixture
def wire(isolated_env):
    opened: list[Wire] = []

    def connect(version: str) -> Wire:
        opened.append(Wire(version, isolated_env))
        if version != MODERN:
            assert opened[-1].initialize()["protocolVersion"] == version
        return opened[-1]

    yield connect
    for item in opened:
        item.proc.kill()
        item.proc.wait()


@pytest.mark.parametrize("version", [*HANDSHAKE_VERSIONS, MODERN])
def test_every_version_lists_and_calls_tools(wire, version):
    server = wire(version)
    names = {t["name"] for t in server.ask(1, "tools/list")["result"]["tools"]}
    assert "tool_groups" in names and "adb_devices" in names
    result = server.ask(2, "tools/call", name="syscall_lookup", arguments={"name": "openat"})["result"]
    assert not result.get("isError") and json.loads(result["content"][0]["text"])["status"] == "ok"


def test_discover_carries_the_instructions_and_only_promises_tool_changes(wire):
    server = wire(MODERN)
    result = server.ask(1, "server/discover")["result"]
    assert result["supportedVersions"] == [MODERN]
    assert result["instructions"].startswith("Android RE server") and "vuln (" in result["instructions"]
    assert result["capabilities"]["tools"]["listChanged"] is True
    assert not result["capabilities"]["resources"].get("listChanged")
    assert not result["capabilities"]["resources"].get("subscribe")
    assert not result["capabilities"]["prompts"].get("listChanged")
    # the instructions follow the groups
    server.ask(2, "tools/call", name="tool_groups", arguments={"action": "enable", "groups": ["vuln"]})
    assert "vuln (" not in server.ask(3, "server/discover")["result"]["instructions"]


def test_tool_groups_notifies_a_subscribed_client(wire):
    server = wire(MODERN)
    server.start(1, "subscriptions/listen", notifications={"toolsListChanged": True})
    server.wait(lambda m: m.get("method") == "notifications/subscriptions/acknowledged")
    body = server.ask(2, "tools/call", name="tool_groups", arguments={"action": "enable", "groups": ["vuln"]})
    assert "could not notify" not in body["result"]["content"][0]["text"]
    method = "notifications/tools/list_changed"
    if not server.notifications(method):
        server.wait(lambda m: m.get("method") == method)
    names = {t["name"] for t in server.ask(3, "tools/list")["result"]["tools"]}
    assert set(guard.TOOL_GROUPS["vuln"]) <= names
    assert len(server.notifications(method)) == 1


def test_tool_groups_notifies_a_handshake_client_once(wire):
    server = wire("2025-11-25")
    server.ask(1, "tools/call", name="tool_groups", arguments={"action": "enable", "groups": ["vuln"]})
    server.ask(2, "ping")
    assert len(server.notifications("notifications/tools/list_changed")) == 1


@pytest.mark.parametrize("version", ["2025-11-25", MODERN])
def test_errors_name_what_was_wrong(wire, version):
    server = wire(version)
    error = server.ask(1, "resources/read", uri="nope://x")["error"]
    assert error["code"] == -32602 and error["message"] == "Unknown resource URI: nope://x"
    error = server.ask(2, "prompts/get", name="nope")["error"]
    assert error["code"] == -32602 and error["message"] == "Unknown prompt: nope"
    result = server.ask(3, "tools/call", name="adb_logcat_read", arguments={"lines": "many"})["result"]
    assert result["isError"] is True
    assert result["content"][0]["text"] == "Input validation error: 'many' is not of type 'integer'"
    result = server.ask(4, "tools/call", name="no_such_tool", arguments={})["result"]
    assert result["isError"] is True and "no_such_tool" in result["content"][0]["text"]


def test_a_listed_group_property_is_checked_once_its_group_is_on(wire):
    """The check follows the group switch, as tools/list does."""
    server = wire(MODERN)
    call = {"name": "adb_ui_dump", "arguments": {"page_size": "many"}}
    server.ask(1, "tools/call", name="tool_groups", arguments={"action": "enable", "groups": ["device-extra"]})
    text = server.ask(2, "tools/call", **call)["result"]["content"][0]["text"]
    assert text == "Input validation error: 'many' is not of type 'integer'"


@pytest.mark.parametrize("version", ["2025-11-25", MODERN])
def test_a_slow_tool_does_not_hold_up_the_next_request(wire, version):
    server = wire(version)
    server.ask(1, "tools/call", name="tool_groups", arguments={"action": "enable", "groups": ["ui", "device-extra"]})
    server.start(2, "tools/call", name="ui_batch",
                 arguments={"steps": [{"tool": "delay", "args": {"milliseconds": 1500}}]})
    server.ask(3, "tools/list")
    assert not [m for m in server.seen if m.get("id") == 2], "the list waited for the batch"
    server.wait(lambda m: m.get("id") == 2)
