"""Reach the server's own MCP handlers from a test, without a transport.

A test that needs the wire (versions, cancellation, notifications) belongs in
test_protocol_versions.py.
"""

from __future__ import annotations

import asyncio

from mcp import types


async def call_tool_async(server, name: str, arguments: dict) -> types.CallToolResult:
    handler = server.get_request_handler("tools/call").handler
    return await handler(None, types.CallToolRequestParams(name=name, arguments=arguments))


def call_tool(server, name: str, arguments: dict) -> types.CallToolResult:
    return asyncio.run(call_tool_async(server, name, arguments))


def list_tools(server) -> list[types.Tool]:
    return asyncio.run(server.get_request_handler("tools/list").handler(None, None)).tools
