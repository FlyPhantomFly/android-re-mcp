import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def _session_run(env, fn):
    params = StdioServerParameters(command=sys.executable, args=["-m", "android_re_mcp"], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            return await fn(s)


def _env(tmp_path, **extra):
    import os

    env = dict(os.environ)
    env.update({"HOME": str(tmp_path), "ANDROID_RE_MCP_HOME": str(tmp_path / "data")})
    env.update(extra)
    return env


def test_lists_tools_and_hides_install_tool(tmp_path):
    async def go(s):
        return [t.name for t in (await s.list_tools()).tools]

    names = asyncio.run(_session_run(_env(tmp_path), go))
    assert len(names) >= 50
    assert "native_disasm" in names and "adb_shell" in names
    assert "install_tool" not in names


def test_disable_env_hides_tools(tmp_path):
    async def go(s):
        return [t.name for t in (await s.list_tools()).tools]

    names = asyncio.run(_session_run(_env(tmp_path, ANDROID_RE_MCP_DISABLE_TOOLS="adb_shell"), go))
    assert "adb_shell" not in names and "adb_devices" in names


def test_injection_attempt_is_refused_over_mcp(tmp_path):
    async def go(s):
        return await s.call_tool("native_disasm", {"so_path": "/x/lib.so", "target": "main;!id"})

    res = asyncio.run(_session_run(_env(tmp_path), go))
    assert res.isError
    assert "refused" in json.loads(res.content[0].text)["error"]


def test_check_tools_runs(tmp_path):
    async def go(s):
        return await s.call_tool("check_tools", {})

    res = asyncio.run(_session_run(_env(tmp_path), go))
    assert not res.isError
    assert "tools" in json.loads(res.content[0].text)


def test_resources_and_prompts(tmp_path):
    async def go(s):
        return (await s.list_resources()).resources, (await s.list_prompts()).prompts

    resources, prompts = asyncio.run(_session_run(_env(tmp_path), go))
    assert resources and prompts


def test_stdio_stdout_is_protocol_only_and_logs_go_to_stderr(tmp_path):
    import subprocess

    env = _env(tmp_path)
    proc = subprocess.Popen(
        [sys.executable, "-m", "android_re_mcp", "--log-level", "INFO"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env,
    )
    try:
        proc.stdin.write(json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "stdio-hygiene", "version": "1"},
            },
        }) + "\n")
        proc.stdin.flush()
        first = json.loads(proc.stdout.readline())
        assert first["id"] == 1 and first["jsonrpc"] == "2.0"

        proc.stdin.write(json.dumps({
            "jsonrpc": "2.0", "method": "notifications/initialized", "params": {},
        }) + "\n")
        proc.stdin.write(json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {},
        }) + "\n")
        proc.stdin.flush()
        second = json.loads(proc.stdout.readline())
        assert second["id"] == 2 and second["result"]["tools"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    stdout_rest = proc.stdout.read()
    stderr = proc.stderr.read()
    for line in stdout_rest.splitlines():
        if line.strip():
            assert json.loads(line)["jsonrpc"] == "2.0"
    assert "Starting android-re-mcp over stdio" in stderr


def test_unknown_tool_and_handler_exception_are_structured_tool_errors():
    from android_re_mcp.server import _run_tool

    def boom(_args):
        raise RuntimeError("handler exploded")

    unknown = asyncio.run(_run_tool("no_such_tool", {}, {}, {}))
    assert unknown.isError is True
    assert unknown.structuredContent == {
        "status": "error", "reason": "unknown_tool",
    }
    unknown_body = json.loads(unknown.content[0].text)
    assert "reason=unknown_tool" in unknown_body["error"]

    failed = asyncio.run(_run_tool("explode", {}, {"explode": boom}, {}))
    assert failed.isError is True
    assert failed.structuredContent == {
        "status": "error", "reason": "tool_exception",
    }
    failed_body = json.loads(failed.content[0].text)
    assert "reason=tool_exception" in failed_body["error"]
