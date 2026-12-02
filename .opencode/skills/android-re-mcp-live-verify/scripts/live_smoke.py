#!/usr/bin/env python3
"""Launch android-re-mcp from a checkout over stdio and verify the live surface.

Default run: inventory parity, check_tools, and (with a device) adb_devices +
frida_status. ``--call`` runs one or more explicit tools.

Read-only by default. The script never installs anything; it does run the
server's own check_tools probes.

Usage:
    python live_smoke.py --repo /path/to/android-re-mcp
    python live_smoke.py --repo . --serial f982678d
    python live_smoke.py --repo . --call adb_devices
    python live_smoke.py --repo . --call manifest_parse --args '{"apk_path": "/x/a.apk"}'
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from datetime import timedelta
from pathlib import Path


def find_repo(start: Path) -> Path | None:
    current = start.resolve()
    for candidate in (current, *current.parents):
        if (candidate / "python" / "pyproject.toml").is_file() and (
            candidate / "python" / "src" / "android_re_mcp"
        ).is_dir():
            return candidate
    return None


def write_json(path: Path, payload) -> None:
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


async def _run(repo: Path, serial: str | None, calls: list[tuple[str, dict]],
               out: Path, timeout: int) -> int:
    try:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
    except ImportError:
        print("mcp is not importable in this interpreter; activate the project venv",
              file=sys.stderr)
        return 2

    src = repo / "python" / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    params = StdioServerParameters(command=sys.executable, args=["-m", "android_re_mcp"], env=env)

    sys.path.insert(0, str(src))
    from android_re_mcp import guard
    from android_re_mcp.server import TOOL_SCHEMAS

    expected = {s["name"] for s in TOOL_SCHEMAS} - guard.disabled_tools()
    summary: dict = {
        "repo": str(repo),
        "serial": serial,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "expected_tools": len(expected),
        "checks": [],
    }
    rc = 0

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            live = {t.name for t in (await session.list_tools()).tools}
            summary["live_tools"] = len(live)
            summary["missing_from_live"] = sorted(expected - live)
            summary["extra_in_live"] = sorted(live - expected)
            parity = live == expected
            summary["inventory_parity"] = parity
            print(f"inventory: {len(live)} live / {len(expected)} source "
                  f"({'match' if parity else 'MISMATCH'})")
            if not parity:
                rc = 1

            async def call(name: str, args: dict, per_timeout: int = timeout) -> dict:
                t0 = time.time()
                try:
                    res = await session.call_tool(
                        name, args, read_timeout_seconds=timedelta(seconds=per_timeout)
                    )
                    raw = "\n".join(getattr(c, "text", "") for c in (res.content or []))
                    try:
                        data = json.loads(raw)
                    except Exception:
                        data = {"_raw": raw}
                    rec = {
                        "tool": name,
                        "args": args,
                        "isError": bool(res.isError),
                        "status": data.get("status") if isinstance(data, dict) else None,
                        "error": data.get("error") if isinstance(data, dict) else None,
                        "elapsed": round(time.time() - t0, 2),
                    }
                    (out / f"{name}-{len(summary['checks'])}.json").write_text(raw, encoding="utf-8")
                except Exception as exc:  # noqa: BLE001
                    rec = {
                        "tool": name,
                        "args": args,
                        "isError": True,
                        "status": "EXCEPTION",
                        "error": str(exc),
                        "elapsed": round(time.time() - t0, 2),
                    }
                summary["checks"].append(rec)
                print(f"  {name:28s} {rec['elapsed']:7.1f}s  "
                      f"status={rec['status']!r} err={(rec['error'] or '')[:120]}")
                return rec

            if calls:
                for name, payload in calls:
                    rec = await call(name, payload)
                    # A handler-level error may be an honest environment gap;
                    # only a transport/protocol exception fails the smoke run.
                    if rec["status"] == "EXCEPTION":
                        rc = 1
            else:
                await call("check_tools", {})
                await call("adb_devices", {})
                if serial:
                    await call("adb_shell", {"command": "getprop ro.product.model; getprop ro.build.version.sdk",
                                             "serial": serial})
                await call("frida_status", {})

    write_json(out / "summary.json", summary)
    return rc


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="android-re-mcp checkout (default: cwd)")
    parser.add_argument("--serial", help="device serial for the default probes and the report")
    parser.add_argument("--call", action="append", default=[], metavar="TOOL",
                        help="call TOOL (repeatable); requires --args for non-empty input")
    parser.add_argument("--args", default="{}", help="JSON object for the last/only --call")
    parser.add_argument("--timeout", type=int, default=300, help="per-call timeout seconds")
    parser.add_argument("--out", help="evidence directory (default: /tmp/opencode/armcp-live-<ts>)")
    args = parser.parse_args()

    repo = find_repo(Path(args.repo))
    if repo is None:
        raise SystemExit(f"not an android-re-mcp checkout: {args.repo}")

    try:
        payload = json.loads(args.args)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"--args is not JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise SystemExit("--args must be a JSON object")

    out = Path(args.out) if args.out else Path("/tmp/opencode") / (
        "armcp-live-" + time.strftime("%Y%m%d-%H%M%S")
    )
    out.mkdir(parents=True, exist_ok=True)

    calls: list[tuple[str, dict]] = []
    if args.call:
        if len(args.call) > 1 and payload:
            raise SystemExit("--args applies to a single --call; run the tool once per invocation")
        calls = [(name, payload if len(args.call) == 1 else {}) for name in args.call]

    rc = asyncio.run(_run(repo, args.serial, calls, out, args.timeout))
    print(f"evidence: {out}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
