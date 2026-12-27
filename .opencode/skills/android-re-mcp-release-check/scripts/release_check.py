#!/usr/bin/env python3
"""Read-only release consistency check for android-re-mcp.

Checks:
  * pyproject version vs top CHANGELOG version
  * README tool counts vs live TOOL_SCHEMAS count
  * the GitHub description's tool count vs the same (a review item)
  * README.md, python/README.md and python/NOTICE.md dexfile-cli version mentions vs the pin URL
  * installer success message version vs the pin URL
  * installed jar SHA-256 vs the pin SHA-256
  * CHANGELOG "suite now N passed + M skipped" vs pytest collection here

Outputs JSON. Exit 1 when there are actionable issues; review items do not
fail the run.

Usage:
    python release_check.py --repo /path/to/android-re-mcp
    python release_check.py --repo . --out /tmp/release.json
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

_REPO_API = "https://api.github.com/repos/FlyPhantomFly/android-re-mcp"


def find_repo(start: Path) -> Path | None:
    current = start.resolve()
    for candidate in (current, *current.parents):
        if (candidate / "python" / "pyproject.toml").is_file() and (
            candidate / "python" / "src" / "android_re_mcp"
        ).is_dir():
            return candidate
    return None


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


_DEXFILE_VERSION_RE = re.compile(r"dexfile-cli[^\n]{0,160}?(\d+\.\d+\.\d+)")


def doc_dexfile_versions(text: str) -> list[str]:
    """Version strings named near 'dexfile-cli' in a documentation file."""
    return _DEXFILE_VERSION_RE.findall(text)


def sha256_file(path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def assignment_value(tree: ast.AST, name: str) -> ast.AST | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    return node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
        ):
            return node.value
    return None


def schema_count(server_path: Path) -> int | None:
    try:
        tree = ast.parse(read(server_path))
    except SyntaxError:
        return None
    value = assignment_value(tree, "TOOL_SCHEMAS")
    if not isinstance(value, ast.List):
        return None
    return len(value.elts)


def _str_expr_value(node: ast.AST | None, consts: dict[str, str]) -> str | None:
    """Evaluate a str Constant or a JoinedStr built from constants + known names."""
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


def _dexfile_entry(tree: ast.AST) -> tuple[ast.AST, ast.AST] | None:
    """The (url_expr, sha_expr) tuple for the 'dexfile-cli.jar' dict entry."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        for key, value in zip(node.keys, node.values, strict=False):
            if (isinstance(key, ast.Constant) and key.value == "dexfile-cli.jar"
                    and isinstance(value, ast.Tuple) and len(value.elts) >= 2):
                return value.elts[0], value.elts[1]
    return None


def _installer_message_version(tree: ast.AST, text: str, consts: dict[str, str]) -> str | None:
    """The version in the installer's success message.

    B4 builds it as an f-string from _DEXFILE_CLI_VERSION; evaluate the
    JoinedStr. The legacy literal message is read with a regex (it still
    matches directly in the source text).
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            rendered = _str_expr_value(node, consts)
            if rendered:
                match = re.search(r'"dexfile-cli ([\d.]+) installed', '"' + rendered)
                if match:
                    return match.group(1)
    match = re.search(r'"dexfile-cli ([\d.]+) installed', text)
    return match.group(1) if match else None


def pin_info(install_path: Path) -> dict:
    """Parse the dexfile-cli pin from install_tool.py.

    Two layouts are supported:
    * the B4 shared-constant layout: `_DEXFILE_CLI_VERSION = "x"`, the URL and
      the installer message are f-strings built from it, the sha is a literal;
    * the legacy literal layout: a `"dexfile-cli.jar": ("<url>", "<sha>")`
      tuple with plain strings.
    An f-string pin whose constant is missing reports found: false with the
    reason — no crash.
    """
    text = read(install_path)
    try:
        tree: ast.AST | None = ast.parse(text)
    except SyntaxError:
        tree = None
    consts: dict[str, str] = {}
    if tree is not None:
        node = assignment_value(tree, "_DEXFILE_CLI_VERSION")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            consts["_DEXFILE_CLI_VERSION"] = node.value
    url = sha = None
    entry = _dexfile_entry(tree) if tree is not None else None
    if entry is not None:
        url = _str_expr_value(entry[0], consts)
        sha = _str_expr_value(entry[1], consts)
    if url is None or sha is None:
        # legacy literal layout (or an f-string the AST could not resolve)
        match = re.search(
            r'"dexfile-cli\.jar"\s*:\s*\(\s*"(?P<url>[^"]+)"\s*,\s*"(?P<sha>[0-9a-fA-F]{64})"',
            text,
        )
        if not match:
            reason = ("the dexfile-cli.jar pin uses an f-string whose constant "
                      "could not be resolved" if entry is not None else "pin entry not found")
            return {"found": False, "reason": reason}
        url = match.group("url")
        sha = match.group("sha")
    message_version = _installer_message_version(tree, text, consts) if tree is not None else None
    return {
        "found": True,
        "url": url,
        "sha256": sha.lower(),
        "version": (re.search(r"/v([^/]+)/", url) or [None, None])[1],
        "installer_message_version": message_version,
    }


def collect_tests(repo: Path) -> dict:
    """Return collected test counts and a static count of hidden test functions."""
    python_dir = repo / "python"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(python_dir / "src") + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "--collect-only", "-q"],
            check=False, cwd=python_dir, env=env, capture_output=True, text=True, timeout=180,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"error": str(exc)}

    collected_match = re.findall(r"collected (\d+) items", output)
    if not collected_match:
        collected_match = re.findall(r"(\d+) tests? collected", output)
    skipped_match = re.findall(r"collected \d+ items / (\d+) skipped", output)
    collected = int(collected_match[-1]) if collected_match else None
    skipped_at_collection = int(skipped_match[-1]) if skipped_match else 0

    defined = 0
    hidden = 0
    for path in sorted((python_dir / "tests").glob("test_*.py")):
        try:
            tree = ast.parse(read(path))
        except SyntaxError:
            continue
        tests = [
            n for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
        ]
        defined += len(tests)
        for node in tree.body:
            value = None
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.Expr)):
                value = getattr(node, "value", None)
            call = value.func if isinstance(value, ast.Call) else None
            name = None
            if isinstance(call, ast.Attribute):
                name = call.attr
            elif isinstance(call, ast.Name):
                name = call.id
            if name != "importorskip" or not isinstance(value, ast.Call) or not value.args:
                continue
            arg = value.args[0]
            module = arg.value if isinstance(arg, ast.Constant) else ""
            if module not in ("mcp", "pytest"):
                hidden += len(tests)
                break
    return {
        "collected": collected,
        "skipped_at_collection": skipped_at_collection,
        "total_collected": (collected or 0) + skipped_at_collection if collected is not None else None,
        "test_functions_defined": defined,
        "test_functions_hidden_by_module_skip": hidden,
    }


def github_description() -> str | None:
    """The repo's public description, or None when GitHub cannot be reached."""
    request = urllib.request.Request(_REPO_API, headers={"User-Agent": "release-check"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response).get("description") or ""
    except (OSError, ValueError):
        return None


def description_review(text: str | None, live: int | None) -> str | None:
    """What to do about the GitHub description, or None when it states the live tool count (or no count)."""
    if text is None:
        return "GitHub could not be reached: compare the repo description with the tool count by hand"
    stated = [int(n) for n in re.findall(r"\b(\d+)\s+tools\b", text)]
    if live is None or all(n == live for n in stated):
        return None
    return (f"the GitHub description says {stated} tools, TOOL_SCHEMAS has {live}. Once the release is on master: "
            f"gh repo edit FlyPhantomFly/android-re-mcp --description \"...\". It is now: {text}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Repository root or any path inside it")
    parser.add_argument("--out", help="Write the JSON report here as well")
    args = parser.parse_args()

    repo = find_repo(Path(args.repo))
    if repo is None:
        print(json.dumps({"ok": False, "error": "not an android-re-mcp repo"}))
        return 2

    pyproject = repo / "python" / "pyproject.toml"
    changelog = repo / "CHANGELOG.md"
    readme = repo / "README.md"
    server_path = repo / "python" / "src" / "android_re_mcp" / "server.py"
    install_path = repo / "python" / "src" / "android_re_mcp" / "setup" / "install_tool.py"

    changelog_text = read(changelog)
    py_version_match = re.search(r'^version\s*=\s*"([^"]+)"', read(pyproject), re.MULTILINE)
    ch_version_match = re.search(r"^## \[([^\]]+)\]", changelog_text, re.MULTILINE)
    py_version = py_version_match.group(1) if py_version_match else None
    ch_version = ch_version_match.group(1) if ch_version_match else None
    released_match = re.search(r"^## \[(\d+\.\d+\.\d+)\]", changelog_text, re.MULTILINE)
    released_version = released_match.group(1) if released_match else None

    readme_text = read(readme)
    package_readme_text = read(repo / "python" / "README.md")
    notice_text = read(repo / "python" / "NOTICE.md")
    readme_tool_counts = [int(n) for n in re.findall(r"\b(\d+)\s+tools\b", readme_text)]
    readme_versions = doc_dexfile_versions(readme_text)
    package_readme_versions = doc_dexfile_versions(package_readme_text)
    notice_versions = doc_dexfile_versions(notice_text)

    live_schemas = schema_count(server_path)
    pin = pin_info(install_path)
    tools_dir_env = os.environ.get("ANDROID_RE_MCP_TOOLS_DIR")
    tools_dir = Path(tools_dir_env).expanduser() if tools_dir_env else Path.home() / "tools"
    jar = tools_dir / "dexfile-cli.jar"
    actual_sha = sha256_file(jar) if pin.get("found") else None

    suite_match = re.search(r"(?i)suite (?:now )?(\d+) passed \+ (\d+) skipped", read(changelog))
    suite_claim = None
    if suite_match:
        suite_claim = {
            "passed": int(suite_match.group(1)),
            "skipped": int(suite_match.group(2)),
            "total": int(suite_match.group(1)) + int(suite_match.group(2)),
        }
    collection = collect_tests(repo)

    issues: list[dict] = []
    review: list[dict] = []

    def issue(check: str, severity: str, detail: str) -> None:
        issues.append({"check": check, "severity": severity, "detail": detail})

    if ch_version == "Unreleased":
        # Pre-release trees legitimately have an Unreleased block above the
        # last released version; the version bump happens at release time.
        if py_version != released_version:
            issue("version-mismatch", "high",
                  f"pyproject version={py_version!r} but last released CHANGELOG entry={released_version!r}")
        else:
            review.append({
                "check": "unreleased-pending",
                "detail": f"Unreleased changes on top of {released_version}; set the release version before tagging",
            })
    elif py_version != ch_version:
        issue("version-mismatch", "high",
              f"pyproject version={py_version!r} but top CHANGELOG entry={ch_version!r}")

    if live_schemas is None:
        issue("schema-unreadable", "medium", "cannot parse TOOL_SCHEMAS from server.py")
    elif live_schemas not in readme_tool_counts:
        issue("tool-count-mismatch", "medium",
              f"TOOL_SCHEMAS has {live_schemas} tools; README mentions {readme_tool_counts}")

    if not pin.get("found"):
        issue("pin-unreadable", "medium", "cannot parse the dexfile-cli pin from install_tool.py")
    else:
        if pin["version"] and pin["version"] not in readme_versions:
            issue("readme-pin-mismatch", "medium",
                  f"README dexfile-cli versions={readme_versions}, pin={pin['version']}")
        if pin["version"] and pin["version"] not in package_readme_versions:
            issue("package-readme-pin-mismatch", "medium",
                  f"python/README dexfile-cli versions={package_readme_versions}, pin={pin['version']}")
        if pin["version"] and pin["version"] not in notice_versions:
            issue("notice-pin-mismatch", "medium",
                  f"python/NOTICE dexfile-cli versions={notice_versions}, pin={pin['version']}")
        if pin["installer_message_version"] != pin["version"]:
            issue("installer-message-mismatch", "low",
                  f"installer message says {pin['installer_message_version']!r}, pin is {pin['version']!r}")
        if actual_sha is None:
            issue("jar-missing", "high", f"jar not found at {jar}")
        elif actual_sha != pin["sha256"]:
            issue("jar-sha-mismatch", "high",
                  f"installed jar sha256={actual_sha}, pin sha256={pin['sha256']}")

    if suite_claim and collection.get("total_collected") is not None:
        total = collection["total_collected"]
        hidden = collection["test_functions_hidden_by_module_skip"]
        if abs(suite_claim["total"] - total) > 20:
            review.append({
                "check": "suite-count-review",
                "detail": f"CHANGELOG claims {suite_claim['total']} tests; this environment collects "
                          f"{total}, with {hidden} more test functions suppressed by module-level skips. "
                          "Missing extras can explain the gap; verify in a full environment before changing the claim.",
            })

    # Not an issue: until a release is published, the description is right about the previous one.
    if drift := description_review(github_description(), live_schemas):
        review.append({"check": "github-description", "detail": drift})

    report = {
        "ok": not issues,
        "repo": str(repo),
        "checks": {
            "pyproject_version": py_version,
            "changelog_top_version": ch_version,
            "readme_tool_counts": readme_tool_counts,
            "live_schema_count": live_schemas,
            "readme_dexfile_versions": readme_versions,
            "package_readme_dexfile_versions": package_readme_versions,
            "notice_dexfile_versions": notice_versions,
            "pin": pin,
            "jar": str(jar),
            "jar_sha256": actual_sha,
            "suite_claim": suite_claim,
            "collection": collection,
        },
        "issues": issues,
        "review": review,
    }
    text = json.dumps(report, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0 if not issues else 1


if __name__ == "__main__":
    sys.exit(main())
