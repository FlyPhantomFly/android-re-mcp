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
    assert res.is_error
    assert "refused" in json.loads(res.content[0].text)["error"]


def test_check_tools_runs(tmp_path):
    async def go(s):
        return await s.call_tool("check_tools", {})

    res = asyncio.run(_session_run(_env(tmp_path), go))
    assert not res.is_error
    assert "tools" in json.loads(res.content[0].text)


def test_resources_and_prompts(tmp_path):
    async def go(s):
        return (await s.list_resources()).resources, (await s.list_prompts()).prompts

    resources, prompts = asyncio.run(_session_run(_env(tmp_path), go))
    assert resources and prompts


def test_knowledge_files_and_vuln_sweep_surface(tmp_path):
    from android_re_mcp.server import KNOWLEDGE_DIR, PROMPT_DEFS, RESOURCE_DEFS

    for _uri, filename, _desc in RESOURCE_DEFS:
        path = KNOWLEDGE_DIR / filename
        assert path.is_file() and path.read_text(encoding="utf-8").strip()
    for _name, _desc, filename in PROMPT_DEFS:
        path = KNOWLEDGE_DIR / filename
        assert path.is_file() and path.read_text(encoding="utf-8").strip()

    async def go(s):
        resources = [(str(r.uri), r.description or "") for r in (await s.list_resources()).resources]
        prompts = {p.name for p in (await s.list_prompts()).prompts}
        resource = await s.read_resource("knowledge://vuln-sweep")
        prompt = await s.get_prompt("vuln-sweep")
        return resources, prompts, resource, prompt

    resources, prompts, resource, prompt = asyncio.run(_session_run(_env(tmp_path), go))
    assert any(
        uri == "knowledge://vuln-sweep" and "OWASP MAS" in desc
        for uri, desc in resources
    )
    assert "vuln-sweep" in prompts
    text = resource.contents[0].text
    assert prompt.messages[0].content.text == text
    assert "MASVS v2.1.0" in text and "MASWE v1.0.0" in text and "MASTG v2.0.0" in text
    assert "2024" not in text and "Mobile Top 10" not in text
    for category in (
        "### MASVS-STORAGE",
        "### MASVS-CRYPTO",
        "### MASVS-AUTH",
        "### MASVS-NETWORK",
        "### MASVS-PLATFORM",
        "### MASVS-CODE",
        "### MASVS-RESILIENCE",
        "### MASVS-PRIVACY",
    ):
        assert category in text
    assert "MASWE-0004" in text and "MASTG-TEST-0364" in text
    assert "find_crypto_usage" in text and "elf_checksec" in text and "storage_monitor" in text


def test_new_sweep_findings_runtime_supply_tools_over_mcp(tmp_path):
    async def go(s):
        names = {t.name for t in (await s.list_tools()).tools}
        added = await s.call_tool("findings_add", {
            "package": "com.example.app", "title": "MCP roundtrip finding",
            "masvs": ["MASVS-STORAGE-1"], "severity": "low",
        })
        listed = await s.call_tool("findings_list", {"package": "com.example.app"})
        reported = await s.call_tool("findings_report", {
            "package": "com.example.app", "format": "sarif"})
        bad = await s.call_tool("runtime_monitor", {
            "package": "com.example.app", "script_name": "storage_monitor", "duration_s": 0})
        return names, added, listed, reported, bad

    names, added, listed, reported, bad = asyncio.run(_session_run(_env(tmp_path, ANDROID_RE_MCP_TOOL_GROUPS="vuln"), go))
    assert {
        "vuln_sweep", "framework_strings", "findings_add", "findings_list",
        "findings_update", "findings_report", "runtime_monitor", "supply_chain_audit",
    } <= names
    assert not added.is_error and json.loads(added.content[0].text)["status"] == "ok"
    assert not listed.is_error and json.loads(listed.content[0].text)["output"]["total"] == 1
    assert not reported.is_error
    sarif = json.loads(reported.content[0].text)["output"]["report"]
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    assert bad.is_error and "refused" in json.loads(bad.content[0].text)["error"]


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
    assert unknown.is_error is True
    assert unknown.structured_content == {
        "status": "error", "reason": "unknown_tool",
    }
    unknown_body = json.loads(unknown.content[0].text)
    assert "reason=unknown_tool" in unknown_body["error"]

    failed = asyncio.run(_run_tool("explode", {}, {"explode": boom}, {}))
    assert failed.is_error is True
    assert failed.structured_content == {
        "status": "error", "reason": "tool_exception",
    }
    failed_body = json.loads(failed.content[0].text)
    assert "reason=tool_exception" in failed_body["error"]


def test_evidence_hygiene_resource_is_served(tmp_path):
    async def go(s):
        listed = {str(r.uri) for r in (await s.list_resources()).resources}
        return listed, await s.read_resource("knowledge://evidence-hygiene")

    listed, resource = asyncio.run(_session_run(_env(tmp_path), go))
    assert "knowledge://evidence-hygiene" in listed
    text = resource.contents[0].text
    assert text.startswith("# Evidence Hygiene")
    assert sum(1 for line in text.splitlines() if line.startswith("## ") and line[3].isdigit()) == 9
    assert "crypto_evidence" in text and "native_map_address" in text
