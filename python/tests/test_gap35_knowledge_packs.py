"""GAP-35: the unpacking, native-re and repackaging packs, prompt arguments, and tool names the packs cite."""

from __future__ import annotations

import asyncio
import re

import pytest
from mcp.shared.exceptions import MCPError

from android_re_mcp.frida_scripts.index import SCRIPT_CATALOGUE
from android_re_mcp.server import (
    KNOWLEDGE_DIR,
    PROMPT_ARGUMENTS,
    PROMPT_DEFS,
    RESOURCE_DEFS,
    TOOL_SCHEMAS,
    render_pack,
)
from test_server import _env, _session_run

NEW_PACKS = ("unpacking", "native-re", "repackaging")
# Output fields the packs name in backticks that share a prefix with a tool.
OUTPUT_FIELDS = {"tool_statuses"}


def test_new_packs_are_served_as_resources_and_prompts():
    uris = {uri: filename for uri, filename, _desc in RESOURCE_DEFS}
    prompts = {name: filename for name, _desc, filename in PROMPT_DEFS}
    for pack in NEW_PACKS:
        assert uris[f"knowledge://{pack}"] == f"{pack}.md"
        assert prompts[pack] == f"{pack}.md"
        assert (KNOWLEDGE_DIR / f"{pack}.md").is_file()


@pytest.mark.parametrize("router", ["first-look.md", "master-agent-workflow.md", "stuck.md"])
def test_routing_packs_point_at_the_new_packs(router):
    text = (KNOWLEDGE_DIR / router).read_text(encoding="utf-8")
    for pack in NEW_PACKS:
        if router == "stuck.md" and pack == "unpacking":
            assert "knowledge://unpacking" in text
            continue
        assert f"knowledge://{pack}" in text, (router, pack)


def test_every_tool_name_in_a_pack_exists():
    tools = {t["name"] for t in TOOL_SCHEMAS}
    scripts = {s["name"] for s in SCRIPT_CATALOGUE}
    properties = set()
    for schema in TOOL_SCHEMAS:
        properties |= set(schema["inputSchema"].get("properties", {}))
    prefixes = tuple(sorted({name.split("_")[0] + "_" for name in tools}))
    from android_re_mcp.handlers.sweep import _CHECK_SPECS
    known = tools | scripts | properties | OUTPUT_FIELDS | {spec["id"] for spec in _CHECK_SPECS}
    unknown = []
    for pack in sorted(KNOWLEDGE_DIR.glob("*.md")):
        for match in re.finditer(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?:\(|`)", pack.read_text(encoding="utf-8")):
            token = match.group(1)
            if token.startswith(prefixes) and token not in known:
                unknown.append(f"{pack.name}: {token}")
    assert not unknown, unknown


def test_the_new_packs_name_the_recent_tools():
    text = "".join((KNOWLEDGE_DIR / f"{p}.md").read_text(encoding="utf-8") for p in NEW_PACKS)
    text += (KNOWLEDGE_DIR / "master-agent-workflow.md").read_text(encoding="utf-8")
    text += (KNOWLEDGE_DIR / "crypto-patterns.md").read_text(encoding="utf-8")
    for tool in ("unpack_runtime", "dex_repair", "dex_coverage", "dex_recover", "module_dump", "so_reconstruct",
                 "oracle", "java_inspect", "jni_watch", "crypto_evidence", "proxypin_connect"):
        assert f"`{tool}" in text, tool


def test_bypass_frida_has_an_anti_debug_section():
    text = (KNOWLEDGE_DIR / "bypass-frida.md").read_text(encoding="utf-8")
    assert "## Anti-debug checks" in text
    for needle in ("TracerPid", "PTRACE_TRACEME", "isDebuggerConnected", "syscall 117"):
        assert needle in text


def test_render_pack_fills_placeholders_and_keeps_text_without_them():
    assert render_pack("a {{apk_path}} b {{package}}") == "a <apk_path> b <package>"
    assert render_pack("a {{apk_path}}", {"apk_path": "/x/y.apk"}) == "a /x/y.apk"
    assert render_pack("plain") == "plain"
    assert render_pack("plain", {"package": "com.example"}) == "Target — package: `com.example`\n\nplain"
    # one line, bounded
    assert render_pack("{{package}}", {"package": "a\n# b"}) == "a # b"
    assert len(render_pack("{{package}}", {"package": "x" * 5000})) == 1024


def test_list_prompts_declares_the_optional_arguments(tmp_path):
    async def go(s):
        return (await s.list_prompts()).prompts

    prompts = asyncio.run(_session_run(_env(tmp_path), go))
    names = {p.name for p in prompts}
    assert set(NEW_PACKS) <= names
    for prompt in prompts:
        args = {(a.name, a.required) for a in (prompt.arguments or [])}
        assert args == {(name, False) for name, _desc in PROMPT_ARGUMENTS}, prompt.name


def test_get_prompt_with_and_without_arguments(tmp_path):
    async def go(s):
        bare = await s.get_prompt("unpacking")
        filled = await s.get_prompt("unpacking", {"package": "com.example.app", "apk_path": "/data/app.apk"})
        first_bare = await s.get_prompt("first-look")
        first_filled = await s.get_prompt("first-look", {"package": "com.example.app"})
        resource = await s.read_resource("knowledge://unpacking")
        return bare, filled, first_bare, first_filled, resource

    bare, filled, first_bare, first_filled, resource = asyncio.run(_session_run(_env(tmp_path), go))
    bare_text = bare.messages[0].content.text
    assert "<package>" in bare_text and "{{" not in bare_text
    assert resource.contents[0].text == bare_text
    filled_text = filled.messages[0].content.text
    assert "Target: `com.example.app` (APK `/data/app.apk`)" in filled_text
    assert "{{" not in filled_text and "<package>" not in filled_text
    assert first_bare.messages[0].content.text == (KNOWLEDGE_DIR / "first-look.md").read_text(encoding="utf-8")
    assert first_filled.messages[0].content.text.startswith("Target — package: `com.example.app`\n\n# First Look")


def test_get_prompt_refuses_an_unknown_argument(tmp_path):
    async def go(s):
        return await s.get_prompt("stuck", {"apk": "/x.apk"})

    with pytest.raises(BaseException) as raised:
        asyncio.run(_session_run(_env(tmp_path), go))
    errors = [raised.value]
    while errors and isinstance(errors[0], BaseExceptionGroup):
        errors = list(errors[0].exceptions)
    assert isinstance(errors[0], MCPError) and "Unknown prompt argument(s) for stuck: apk" in str(errors[0])


def test_no_pack_is_served_with_a_raw_placeholder(tmp_path):
    async def go(s):
        return [await s.read_resource(uri) for uri, _f, _d in RESOURCE_DEFS]

    for result in asyncio.run(_session_run(_env(tmp_path), go)):
        assert "{{" not in result.contents[0].text
