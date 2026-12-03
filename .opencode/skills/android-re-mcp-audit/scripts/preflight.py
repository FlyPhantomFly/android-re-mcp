#!/usr/bin/env python3
"""Collect environment and dexfile-cli evidence for an android-re-mcp audit.

Read-only: runs git/java/python probes and the live check_tools function, but
never writes into the repository.

Usage:
    python preflight.py --repo /path/to/android-re-mcp
    python preflight.py --repo . --out /tmp/preflight.json
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def find_repo(start: Path) -> Path | None:
    current = start.resolve()
    for candidate in (current, *current.parents):
        if (candidate / "python" / "pyproject.toml").is_file() and (
            candidate / "python" / "src" / "android_re_mcp"
        ).is_dir():
            return candidate
    return None


def run(
    cmd: list[str], cwd: Path | None = None, timeout: float = 30, env: dict | None = None
) -> dict:
    try:
        proc = subprocess.run(
            cmd, check=False, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env
        )
        return {
            "command": cmd,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "").strip()[:4000],
            "stderr": (proc.stderr or "").strip()[:4000],
        }
    except FileNotFoundError:
        return {"command": cmd, "returncode": None, "error": "not found"}
    except subprocess.TimeoutExpired:
        return {"command": cmd, "returncode": None, "error": "timeout"}
    except OSError as exc:
        return {"command": cmd, "returncode": None, "error": str(exc)}


def sha256_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def _const_str(node: ast.AST | None, consts: dict[str, str]) -> str | None:
    """Evaluate a str constant or an f-string built from constants + known names."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                name = getattr(value.value, "id", None)
                if name is None or name not in consts:
                    return None
                parts.append(consts[name])
            else:
                return None
        return "".join(parts)
    return None


def expected_pin(repo: Path) -> dict:
    """Parse the dexfile-cli pin out of setup/install_tool.py without importing it.

    Supports both layouts: the shared-constant f-string pin
    (``_DEXFILE_CLI_VERSION`` used by the URL and the installer message) and
    the older literal tuple. A regex over the source cannot see through an
    f-string, which made this report ``found: false`` after the pin moved to
    the shared-constant layout.
    """
    path = repo / "python" / "src" / "android_re_mcp" / "setup" / "install_tool.py"
    result: dict = {"path": str(path), "found": False}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        result["error"] = str(exc)
        return result
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        result["error"] = f"cannot parse install_tool.py: {exc}"
        return result

    consts: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if (isinstance(target, ast.Name)
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)):
                    consts[target.id] = node.value.value

    url = sha = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        for key, value in zip(node.keys, node.values, strict=False):
            if (isinstance(key, ast.Constant) and key.value == "dexfile-cli.jar"
                    and isinstance(value, ast.Tuple) and len(value.elts) >= 2):
                url = _const_str(value.elts[0], consts)
                sha_node = value.elts[1]
                sha = sha_node.value.lower() if isinstance(sha_node, ast.Constant) else None
                break
        if sha:
            break
    if not sha:
        return result

    message_version = None
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            rendered = _const_str(node, consts)
            if rendered:
                match = re.search(r'"dexfile-cli ([\d.]+) installed', '"' + rendered)
                if match:
                    message_version = match.group(1)
                    break
    if message_version is None:
        match = re.search(r'"dexfile-cli ([\d.]+) installed', text)
        message_version = match.group(1) if match else None

    result.update(
        {
            "found": True,
            "url": url,
            "sha256": sha,
            "version": (re.search(r"/v([^/]+)/", url) or [None, None])[1] if url else None,
            "install_message_version": message_version,
        }
    )
    return result


def live_check_tools(repo: Path) -> dict:
    """Run the real check_all_tools() in a child interpreter and return the dex entry."""
    src = repo / "python" / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    code = (
        "import json\n"
        "from android_re_mcp.setup.check_tools import check_all_tools\n"
        "res = check_all_tools()\n"
        "tools = res.get('tools', {})\n"
        "out = {k: v for k, v in tools.items() if 'dex' in k.lower()}\n"
        "print(json.dumps({'summary': res.get('summary'), 'dex': out}, default=str))\n"
    )
    proc = run([sys.executable, "-c", code], cwd=repo, timeout=180, env=env)
    if proc.get("returncode") != 0:
        return {"ok": False, "error": proc.get("error") or proc.get("stderr") or proc.get("stdout")}
    try:
        parsed = json.loads(proc.get("stdout") or "{}")
        return {"ok": True, **parsed}
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"invalid JSON from check_tools: {exc}"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Repository root or any path inside it")
    parser.add_argument("--out", help="Write the JSON report here as well")
    args = parser.parse_args()

    repo = find_repo(Path(args.repo))
    if repo is None:
        print(json.dumps({"ok": False, "error": "not an android-re-mcp repo"}))
        return 2

    tools_segment = os.environ.get("ANDROID_RE_MCP_TOOLS_DIR")
    tools_dir = Path(tools_segment).expanduser() if tools_segment else Path.home() / "tools"
    jar = tools_dir / "dexfile-cli.jar"

    pin = expected_pin(repo)
    actual_sha = sha256_file(jar) if jar.is_file() else None
    check = live_check_tools(repo)
    try:
        ct_text = (repo / "python" / "src" / "android_re_mcp" / "setup" / "check_tools.py").read_text(
            encoding="utf-8"
        )
    except OSError:
        ct_text = ""
    try:
        dex_text = (repo / "python" / "src" / "android_re_mcp" / "handlers" / "dex.py").read_text(
            encoding="utf-8"
        )
    except OSError:
        dex_text = ""

    report = {
        "ok": True,
        "repo": str(repo),
        "tree": {
            "branch": run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo),
            "head": run(["git", "rev-parse", "--short", "HEAD"], cwd=repo),
            "status": run(["git", "status", "--porcelain"], cwd=repo),
        },
        "runtime": {
            "python": sys.version,
            "executable": sys.executable,
            "java": run(["java", "-version"]),
            "pytest": run([sys.executable, "-m", "pytest", "--version"]),
        },
        "dexfile_cli": {
            "tools_dir": str(tools_dir),
            "jar": str(jar),
            "jar_exists": jar.is_file(),
            "jar_sha256": actual_sha,
            "expected_pin": pin,
            "sha_matches": bool(actual_sha and pin.get("sha256") == actual_sha),
            "install_message_matches_pin": bool(pin.get("found"))
            and pin.get("install_message_version") == pin.get("version"),
            "hints": {
                # the dexfile-cli row must name 17+, not the generic 8/11+
                # fallback used by the other jars
                "dexfile_cli_hint_requires_java17": "JDK 17+" in ct_text,
                "dex_handler_says_java17": "java 17+" in dex_text.lower(),
            },
            "java_on_path": shutil.which("java"),
            "check_tools": check,
        },
    }

    text = json.dumps(report, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
