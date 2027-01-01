"""bad_input_sweep.py: call every tool through the server's own call path with hostile argument shapes.

usage: python scripts/bad_input_sweep.py [--skip tool,tool,...] [--apk REAL.apk] [--allow-device]

Run it with android_re_mcp importable (an install, or PYTHONPATH=python/src). For each tool it sends: no arguments; each argument with the wrong JSON type; integers that are negative or huge; and every path-like argument pointed at a garbage file, an empty file, a directory, a missing path and (with --apk) a real APK.
It prints only what deserves a look: an exception that escaped a handler (marked EXC), a timeout, or "ok" for a missing path, a directory where a file belongs, or a wrong-typed argument, and exits 1 if there is any. An "ok" for a garbage or empty file (readable input) is printed as a note.
It starts the server with `python -m android_re_mcp` and calls it over stdio, as a client does; a call the SDK refuses for breaking the schema counts as refused, which is fine. An escaped exception is a result with reason tool_exception.
Every tool group is turned on. adb is cut off (ANDROID_RE_MCP_ADB_PATH points at a missing file, so device tools fail before running anything). The default skip list still leaves out tools that start long-lived processes or could change a device through Frida, and the sweep refuses to start while the frida module sees a USB device unless --allow-device is given.
It works in a scratch directory (apk_decompile writes next to the APK) and needs no device; CI runs it. FUZZ_T sets the per-call timeout in seconds (default 25).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# Long-lived processes, and every tool that can change a device or install something if one is reachable.
DEFAULT_SKIP = (
    "mitm_start,objection_run,scrcpy_start,adb_logcat_start,frida_spawn,frida_attach,frida_run_script,"
    "frida_spawn_hluda,frida_memdump,ssl_kill_switch,frida_inject,frida_find_bytes,apk_merge_splits,"
    "adb_install,adb_push,adb_pull,adb_shell,adb_ui_dump,scrcpy_screenshot,frida_server_push,"
    "mitm_install_ca,proxypin_connect,proxypin_call,proxypin_tools,install_tool,"
    "adb_uninstall,frida_server,adb_app_clear,adb_power,memory_write,rasp_bypass,unpack_runtime,oracle,"
    "java_inspect,runtime_monitor,module_dump"
)
# "ok" for these is a failure; "ok" for a garbage or empty (readable) file is printed as a note only.
UNREADABLE_TAGS = ("missing", "dir", "wrongtype", "arrayofwrong")
NOTE_TAGS = ("garbage", "emptyfile")
WRONG = {"string": 12345, "integer": "abc", "number": "abc", "boolean": "yes", "array": "notalist", "object": "notadict"}


def usb_devices() -> list[str]:
    try:
        import frida
        return [d.id for d in frida.enumerate_devices() if d.type == "usb"]
    except Exception:  # noqa: BLE001 - no frida or no USB backend: nothing reachable
        return []


def variants(schema: dict, files: dict[str, Path]):
    yield "noargs", {}
    for key, prop in schema.get("inputSchema", {}).get("properties", {}).items():
        kind = prop.get("type")
        kind = kind[0] if isinstance(kind, list) else kind
        if kind in WRONG:
            yield f"wrongtype:{key}", {key: WRONG[kind]}
        if kind == "array":
            yield f"arrayofwrong:{key}", {key: [123, None]}
        if kind == "integer":
            yield f"neg:{key}", {key: -5}
            yield f"huge:{key}", {key: 10**12}
        if kind == "string" and any(x in key for x in ("path", "dir", "file", "local")):
            for tag, path in files.items():
                if tag == "dir" and key.endswith("dir"):
                    continue  # a directory is the expected input for a *_dir argument
                yield f"{tag}:{key}", {key: str(path)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--skip", help="comma-separated tools to skip instead of the default list")
    ap.add_argument("--apk", type=Path, help="a real APK to feed every path argument as well")
    ap.add_argument("--allow-device", action="store_true", help="run even if frida sees a USB device")
    args = ap.parse_args()
    if not args.allow_device and (usb := usb_devices()):
        print(f"refusing to run: frida sees USB device(s) {usb}; unplug them or pass --allow-device", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="bad-input-sweep-"))
    os.environ["ANDROID_RE_MCP_HOME"] = str(work / "home")
    os.environ["ANDROID_RE_MCP_TOOL_GROUPS"] = "all"
    os.environ["ANDROID_RE_MCP_ADB_PATH"] = str(work / "no-adb-here")
    os.chdir(work)
    files = {"garbage": work / "garbage.apk", "emptyfile": work / "empty.apk", "dir": work / "adir.apk", "missing": work / "missing.apk"}
    files["garbage"].write_bytes(b"not a zip" * 10)
    files["emptyfile"].write_bytes(b"")
    files["dir"].mkdir()
    if args.apk:
        files["real"] = args.apk.resolve()

    env = dict(os.environ, HOME=str(work / "home"))
    params = StdioServerParameters(command=sys.executable, args=["-m", "android_re_mcp"], env=env, cwd=str(work))
    timeout = float(os.environ.get("FUZZ_T", "25"))
    skip = set((args.skip or DEFAULT_SKIP).split(","))
    results = []

    async def sweep() -> None:
        async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            print("tools listed", len(tools), file=sys.stderr)
            for tool in tools:
                if tool.name in skip:
                    continue
                for tag, arguments in variants({"inputSchema": tool.input_schema}, files):
                    try:
                        res = await asyncio.wait_for(session.call_tool(tool.name, arguments), timeout=timeout)
                        text = res.content[0].text if res.content else ""
                        try:
                            body = json.loads(text)
                        except ValueError:
                            body = {"status": "schema-refused" if res.is_error else "non-json", "error": text}
                        status = body.get("status")
                        escaped = body.get("reason") == "tool_exception"
                    except TimeoutError:
                        status, body, escaped = "TIMEOUT", {}, False
                    results.append((tool.name, tag, status, escaped, json.dumps(body)[:300]))

    asyncio.run(sweep())
    flagged = 0
    for name, tag, status, escaped, body in results:
        kind = tag.split(":")[0]
        bad_ok = status == "ok" and kind in UNREADABLE_TAGS
        if escaped or status == "TIMEOUT" or bad_ok:
            flagged += 1
            print(f"{'EXC ' if escaped else 'FAIL '}{name} [{tag}] -> {status}: {body[:220]}")
        elif status == "ok" and kind in NOTE_TAGS:
            print(f"note {name} [{tag}] -> ok: {body[:160]}")
    print("total calls", len(results), "escaped", sum(1 for r in results if r[3]), "flagged", flagged)
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
