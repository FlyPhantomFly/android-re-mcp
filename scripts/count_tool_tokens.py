#!/usr/bin/env python3
"""Count the context tokens each MCP tool definition costs a session.

A client sends every listed tool to the model up front, as its name,
description and input schema, on every turn. This script measures that cost
per tool, so you can see what a tool group adds and what hiding it with
ANDROID_RE_MCP_DISABLE_TOOLS saves.

Counting:
  * With ANTHROPIC_API_KEY set, it calls Anthropic's count_tokens endpoint,
    which is exact for the chosen Claude model.
  * Without a key it falls back to tiktoken (cl100k_base). That is OpenAI's
    tokenizer, so treat those numbers as approximate; Claude usually counts
    somewhat more.

It reads TOOL_SCHEMAS from server.py without importing the server, so it can
measure any git ref:

  python scripts/count_tool_tokens.py --repo . --compare master \
      --out reports/tool-tokens-$(date +%F).md
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

SERVER = "python/src/android_re_mcp/server.py"
API_URL = "https://api.anthropic.com/v1/messages/count_tokens"
DEFAULT_MODEL = "claude-sonnet-5-5"
# Claude Code exposes an MCP tool as mcp__<server>__<tool>.
DEFAULT_PREFIX = "mcp__android-re__"


def load_source(repo: Path, ref: str | None) -> str:
    if ref is None:
        return (repo / SERVER).read_text(encoding="utf-8")
    return subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:{SERVER}"],
        check=True, capture_output=True, text=True,
    ).stdout


def _assignment(tree: ast.AST, name: str) -> ast.AST | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                return node.value
        elif (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
              and node.target.id == name and node.value):
            return node.value
    return None


def parse_server(source: str) -> tuple[list[dict[str, Any]], str]:
    """Return TOOL_SCHEMAS and the server instructions ("" if none)."""
    tree = ast.parse(source)
    value = _assignment(tree, "TOOL_SCHEMAS")
    if value is None:
        raise ValueError("TOOL_SCHEMAS not found")
    schemas = ast.literal_eval(value)
    instr = _assignment(tree, "_SERVER_INSTRUCTIONS")
    return schemas, (ast.literal_eval(instr) if instr is not None else "")


def wire_tool(schema: dict[str, Any], prefix: str) -> dict[str, Any]:
    """The part of a tool definition the model sees (annotations stay client-side)."""
    return {
        "name": prefix + schema["name"],
        "description": schema["description"],
        "input_schema": schema["inputSchema"],
    }


def tiktoken_counter() -> Callable[[list[dict[str, Any]]], int]:
    import tiktoken

    enc = tiktoken.get_encoding("cl100k_base")

    def count(tools: list[dict[str, Any]]) -> int:
        return sum(len(enc.encode(json.dumps(t, separators=(",", ":")))) for t in tools)

    return count


def api_counter(key: str, model: str) -> Callable[[list[dict[str, Any]]], int]:
    def raw(tools: list[dict[str, Any]]) -> int:
        body: dict[str, Any] = {"model": model, "messages": [{"role": "user", "content": "x"}]}
        if tools:
            body["tools"] = tools
        req = urllib.request.Request(
            API_URL, data=json.dumps(body).encode(), method="POST",
            headers={"x-api-key": key, "anthropic-version": "2023-06-01",
                     "content-type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            return int(json.load(resp)["input_tokens"])

    base = raw([])
    # The first tool also pulls in a fixed tool-use system prompt; measure it
    # once with a minimal tool so per-tool numbers exclude it.
    probe = {"name": "t", "description": "", "input_schema": {"type": "object"}}
    overhead = raw([probe]) - base

    def count(tools: list[dict[str, Any]]) -> int:
        return raw(tools) - base - overhead if tools else 0

    count.overhead = overhead  # type: ignore[attr-defined]
    return count


def measure(schemas: list[dict[str, Any]], count, prefix: str,
            include_install: bool) -> dict[str, int]:
    out: dict[str, int] = {}
    for s in schemas:
        if s["name"] == "install_tool" and not include_install:
            continue  # hidden unless ANDROID_RE_MCP_ALLOW_INSTALL=1
        out[s["name"]] = count([wire_tool(s, prefix)])
    return out


def render(cur: dict[str, int], base: dict[str, int] | None, *, method: str,
           ref: str | None, instr_tokens: tuple[int, int | None],
           total_all: int, total_base: int | None) -> str:
    lines = ["# MCP tool-definition tokens", "", (f"Counted with {method}. "
             "Each figure is the tool's name (with the client prefix), description and input schema."), ""]
    lines.append(f"- Tools listed: {len(cur)}; all of them together: **{total_all:,}** tokens.")
    lines.append(f"- Server instructions: {instr_tokens[0]:,} tokens.")
    if base is not None and total_base is not None:
        added = sorted(set(cur) - set(base))
        removed = sorted(set(base) - set(cur))
        changed = sorted(n for n in set(cur) & set(base) if cur[n] != base[n])
        lines.append(f"- Compared with `{ref}`: {len(base)} tools, {total_base:,} tokens; "
                     f"difference **{total_all - total_base:+,}** ({(total_all - total_base) / total_base:+.1%}).")
        if instr_tokens[1] is not None:
            lines.append(f"- Server instructions on `{ref}`: {instr_tokens[1]:,} tokens.")
        lines.append(f"- New tools: {len(added)}, adding {sum(cur[n] for n in added):,}; "
                     f"changed tools: {len(changed)}, net {sum(cur[n] - base[n] for n in changed):+,}; "
                     f"removed: {len(removed)}.")
        if added:
            lines += ["", "## New tools", "", "| Tool | Tokens |", "|---|---:|"]
            lines += [f"| `{n}` | {cur[n]:,} |" for n in sorted(added, key=lambda n: -cur[n])]
        if changed:
            lines += ["", "## Changed tools", "", f"| Tool | `{ref}` | Now | Change |", "|---|---:|---:|---:|"]
            lines += [f"| `{n}` | {base[n]:,} | {cur[n]:,} | {cur[n] - base[n]:+,} |"
                      for n in sorted(changed, key=lambda n: -(cur[n] - base[n]))]
    lines += ["", "## Every tool", "", "| Tool | Tokens |", "|---|---:|"]
    lines += [f"| `{n}` | {t:,} |" for n, t in sorted(cur.items(), key=lambda kv: -kv[1])]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--ref", help="git ref to measure instead of the working tree")
    ap.add_argument("--compare", help="git ref to compare against, e.g. master")
    ap.add_argument("--model", default=DEFAULT_MODEL, help="model for count_tokens")
    ap.add_argument("--prefix", default=DEFAULT_PREFIX, help="client tool-name prefix ('' for none)")
    ap.add_argument("--include-install", action="store_true", help="count install_tool too")
    ap.add_argument("--tiktoken", action="store_true", help="use tiktoken even if ANTHROPIC_API_KEY is set")
    ap.add_argument("--out", type=Path, help="write the markdown report here instead of stdout")
    args = ap.parse_args(argv)

    key = os.environ.get("ANTHROPIC_API_KEY")
    if key and not args.tiktoken:
        count = api_counter(key, args.model)
        method = f"Anthropic count_tokens ({args.model}; exact)"
    else:
        count = tiktoken_counter()
        method = "tiktoken cl100k_base (approximate; Claude usually counts more)"

    schemas, instr = parse_server(load_source(args.repo, args.ref))
    cur = measure(schemas, count, args.prefix, args.include_install)
    kept = [s for s in schemas if s["name"] in cur]
    total_all = count([wire_tool(s, args.prefix) for s in kept])
    instr_now = _text_tokens(count, instr)

    base = total_base = instr_base = None
    if args.compare:
        bschemas, binstr = parse_server(load_source(args.repo, args.compare))
        base = measure(bschemas, count, args.prefix, args.include_install)
        total_base = count([wire_tool(s, args.prefix) for s in bschemas if s["name"] in base])
        instr_base = _text_tokens(count, binstr)

    report = render(cur, base, method=method, ref=args.compare,
                    instr_tokens=(instr_now, instr_base), total_all=total_all, total_base=total_base)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        sys.stdout.write(report)
    return 0


def _text_tokens(count, text: str) -> int:
    """Tokens in plain text, measured as a tool description minus an empty one."""
    if not text:
        return 0
    empty = {"name": "t", "description": "", "input_schema": {"type": "object"}}
    return count([dict(empty, description=text)]) - count([empty])


if __name__ == "__main__":
    sys.exit(main())
