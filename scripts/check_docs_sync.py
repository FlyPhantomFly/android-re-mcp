#!/usr/bin/env python3
"""Read-only TOOLS.md/CHANGELOG versus TOOL_SCHEMAS sync check.

Hard failures (exit 1):
  * a tool has no TOOLS.md table row
  * a table row has a different cell count than its header
  * a schema property is not mentioned in the tool's TOOLS.md row
    (release-window properties plus the era/ambiguity controls by default;
    every property with ``--all-properties``)
  * the [Unreleased] changelog block does not name a property added since
    the last tag
  * USAGE.md (when present) names a tool, Frida script, ANDROID_RE_MCP_*
    variable or knowledge:// resource that does not exist, or README.md
    does not link it or TOOLS.md

Review items (exit 0 unless --strict-review):
  * an "optional" clause runs into the preceding text ("counts optional")
  * a row claims "verbatim" without mentioning era/ambiguity
  * a schema description names a --flag the handler never builds

Run from the repository root:
    python scripts/check_docs_sync.py --repo .
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# Paths, content, positional values, and non-flag switches are covered by
# their tests rather than by name in the prose row.
_EXEMPT_FILE = "scripts/docs_sync_exempt.json"

FLAG_RE = re.compile(r"--[a-zA-Z0-9][a-zA-Z0-9-]*")
# flags printed by install/setup prose, not built by handlers
IGNORED_FLAGS = {"--setup"}
# Always check the controls this skill was created for, even if they predate
# the current release window.
ALWAYS_CHECK = {"api", "era", "allow_ambiguous", "scan", "allow_cdex", "allow_unloadable"}
JOINED_OPTIONAL_RE = re.compile(r"[a-z0-9)`]\s+optional\b", re.IGNORECASE)
SEPARATOR_RE = re.compile(r":?-{3,}:?")

_NUMBER_WORDS = {
    1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven",
    8: "eight", 9: "nine", 10: "ten", 11: "eleven", 12: "twelve", 13: "thirteen",
    14: "fourteen", 15: "fifteen", 16: "sixteen", 17: "seventeen", 18: "eighteen",
    19: "nineteen", 20: "twenty",
}


def check_frida_script_count(repo: Path, failures: list, reviews: list) -> None:
    """The TOOLS.md Frida script claims must match the shipped catalogue.

    The drifted claims are the failure modes: the tool row's digit
    ("11 ship with the package"), the scripts paragraph's spelled-out
    count and its enumeration of script names. A new or removed
    catalogue script without a TOOLS.md update fails here.
    """
    index = repo / "python" / "src" / "android_re_mcp" / "frida_scripts" / "index.py"
    if not index.is_file():
        # nothing to compare in this repo (the checker's synthetic test
        # repos carry no script catalogue)
        return
    try:
        sys.path.insert(0, str(repo / "python" / "src"))
        from android_re_mcp.frida_scripts.index import SCRIPT_CATALOGUE
    except Exception as exc:  # noqa: BLE001
        # a broken catalogue import is a review note, not a docs failure
        reviews.append({"message": f"cannot read the Frida script catalogue: {exc}"})
        return
    count = len(SCRIPT_CATALOGUE)
    reference = (repo / "TOOLS.md").read_text(encoding="utf-8")

    if f"{count} ship with the package" not in reference:
        failures.append({
            "message": (f"TOOLS.md does not state that {count} Frida scripts ship "
                        "(the tool row's count drifted from the catalogue)")})
    word = _NUMBER_WORDS.get(count)
    if word and f"{word.capitalize()} scripts ship with the package" not in reference:
        failures.append({
            "message": (f"The TOOLS.md scripts paragraph does not say '{word} scripts ship "
                        "with the package' (the count drifted from the catalogue)")})
    package_readme = repo / "python" / "README.md"
    if word and package_readme.is_file():
        found = re.search(r"\b([A-Za-z]+) hook scripts ship with the package",
                          package_readme.read_text(encoding="utf-8"))
        if found and found.group(1).lower() != word:
            failures.append({
                "message": (f"python/README.md says '{found.group(1)} hook scripts ship', the "
                            f"catalogue has {word} (the count drifted from the catalogue)")})
    readme = repo / "README.md"
    if word and readme.is_file():
        for found in re.finditer(r"\b([A-Za-z]+|\d+) bundled scripts", readme.read_text(encoding="utf-8")):
            said = found.group(1).lower()
            if said != word and said != str(count):
                failures.append({
                    "message": (f"README.md says '{found.group(1)} bundled scripts', the catalogue "
                                f"has {word} (the count drifted from the catalogue)")})
    paragraph = re.search(r"scripts ship with the package \(([^)]*)\)", reference)
    if paragraph:
        listed = {n.strip().strip("`").rstrip(",")
                  for n in paragraph.group(1).split(",") if n.strip()}
        expected = {s["name"] for s in SCRIPT_CATALOGUE}
        if listed != expected:
            missing = sorted(expected - listed)
            unknown = sorted(listed - expected)
            detail = []
            if missing:
                detail.append(f"missing from the TOOLS.md enumeration: {missing}")
            if unknown:
                detail.append(f"in TOOLS.md but not in the catalogue: {unknown}")
            failures.append({
                "message": "The TOOLS.md Frida script enumeration does not match the "
                           "catalogue: " + "; ".join(detail)})
    elif not word:
        failures.append({"message": "The TOOLS.md scripts paragraph (scripts ship with "
                                    "the package (...)) not found"})


USAGE_TOKEN_RE = re.compile(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)*_?\*?)`")
ENV_RE = re.compile(r"\bANDROID_RE_MCP_[A-Z0-9_]*[A-Z0-9]\b")
KNOWLEDGE_RE = re.compile(r"knowledge://[a-z0-9-]+")
SCRIPT_NAME_RE = re.compile(r'"name":\s*"([a-z0-9_]+)"')


def check_usage_guide(repo: Path, schemas: list[dict], failures: list) -> None:
    """USAGE.md must not name tools, scripts, settings or resources that do not exist.

    It is a walkthrough, not a reference, so it need not mention every tool;
    the check only catches stale or misspelt names. A backticked token is
    treated as a tool name when its first word is a tool family (``adb``,
    ``frida``, ...) and it is not a schema property or a Frida script.
    """
    usage = repo / "USAGE.md"
    if not usage.is_file():
        return
    text = usage.read_text(encoding="utf-8")
    readme = repo / "README.md"
    if readme.is_file():
        readme_text = readme.read_text(encoding="utf-8")
        for name in ("USAGE.md", "TOOLS.md"):
            if f"({name})" not in readme_text:
                failures.append({"file": "README", "message": f"README.md does not link {name}"})
    tools = {s["name"] for s in schemas}
    families = {name.split("_")[0] for name in tools}
    props = {p for s in schemas for p in s["inputSchema"].get("properties", {})}
    index = repo / "python/src/android_re_mcp/frida_scripts/index.py"
    scripts = set(SCRIPT_NAME_RE.findall(index.read_text(encoding="utf-8"))) if index.is_file() else set()
    src = "\n".join(
        f.read_text(encoding="utf-8", errors="replace")
        for f in sorted((repo / "python/src/android_re_mcp").rglob("*.py"))
    )
    for lineno, line in enumerate(text.splitlines(), 1):
        for token in USAGE_TOKEN_RE.findall(line):
            if token.endswith("*"):
                stem = token.rstrip("*")
                if not stem.endswith("_") or not any(t.startswith(stem) for t in tools):
                    failures.append({"file": "USAGE", "line": lineno,
                                     "message": f"no tool matches `{token}`"})
                continue
            if "_" not in token or token.split("_")[0] not in families:
                continue
            if token in tools or token in props or token in scripts:
                continue
            if f'"{token}"' in src:
                continue  # a result field the server emits (`tool_statuses`), not a tool name
            failures.append({"file": "USAGE", "line": lineno,
                             "message": f"names `{token}`, which is not a tool, property or Frida script"})
        for var in ENV_RE.findall(line):
            if var not in src:
                failures.append({"file": "USAGE", "line": lineno,
                                 "message": f"names `{var}`, which the server never reads"})
        for uri in KNOWLEDGE_RE.findall(line):
            if f'"{uri}"' not in src:
                failures.append({"file": "USAGE", "line": lineno,
                                 "message": f"names `{uri}`, which the server does not expose"})


def check_banner_count(repo: Path, schemas: list[dict], failures: list) -> None:
    """The README banners (docs/social-preview-*.svg) show the total tool count."""
    for svg in sorted((repo / "docs").glob("social-preview-*.svg")):
        for found in re.findall(r">(\d+) tools<", svg.read_text(encoding="utf-8")):
            if int(found) != len(schemas):
                failures.append({"message": (f"docs/{svg.name} says {found} tools, "
                                             f"TOOL_SCHEMAS has {len(schemas)}")})


def check_dexfile_pin(repo: Path, failures: list) -> None:
    """TOOLS.md's "pinned dexfile-cli jar (X.Y.Z;" must name the version install_tool.py pins."""
    install = repo / "python" / "src" / "android_re_mcp" / "setup" / "install_tool.py"
    reference = repo / "TOOLS.md"
    if not (install.is_file() and reference.is_file()):
        return
    pin = re.search(r'^_DEXFILE_CLI_VERSION\s*=\s*"([^"]+)"', install.read_text(encoding="utf-8"), re.MULTILINE)
    stated = re.search(r"pinned \[dexfile-cli\]\([^)]*\) jar \((\d+\.\d+\.\d+)",
                       reference.read_text(encoding="utf-8"))
    if pin and stated and stated.group(1) != pin.group(1):
        failures.append({
            "message": (f"TOOLS.md says the pinned dexfile-cli jar is {stated.group(1)}, "
                        f"install_tool.py pins {pin.group(1)}")})


def check_group_counts(repo: Path, schemas: list[dict], failures: list) -> None:
    """The opt-in group sizes and the default-install count the docs state must match guard.TOOL_GROUPS.

    Read from guard.py's source (no import). The default count is every schema
    minus the group tools and install_tool, which stays off until its env var is set.
    """
    guard_py = repo / "python/src/android_re_mcp/guard.py"
    if not guard_py.is_file():
        return
    groups: dict[str, int] = {}
    for node in ast.parse(guard_py.read_text(encoding="utf-8")).body:
        target = node.target if isinstance(node, ast.AnnAssign) else (
            node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else None)
        if isinstance(target, ast.Name) and target.id == "TOOL_GROUPS" and node.value is not None:
            try:
                groups = {name: len(tools) for name, tools in ast.literal_eval(node.value).items()}
            except ValueError:
                return
    if not groups:
        return
    names = {s["name"] for s in schemas}
    default = len(names) - sum(groups.values()) - (1 if "install_tool" in names else 0)
    for doc in ("README.md", "python/README.md"):
        path = repo / doc
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for stated in re.findall(r"\((\d+) on a default install", text):
            if int(stated) != default:
                failures.append({"file": doc, "message": f"{doc} says {stated} tools on a default "
                                                         f"install; the schemas and groups give {default}"})
        for group, size in groups.items():
            for stated in re.findall(rf"\[`{re.escape(group)}`\]\(TOOLS\.md#[a-z-]+-(\d+)\) \| (\d+) \|", text):
                if {int(n) for n in stated} != {size}:
                    failures.append({"file": doc, "message": f"{doc} gives the {group} group as "
                                                             f"{'/'.join(stated)} tools; it has {size}"})
            for stated in re.findall(rf"\b(\d+) `{re.escape(group)}`", text):
                if int(stated) != size:
                    failures.append({"file": doc, "message": f"{doc} says {stated} `{group}` tools; "
                                                             f"the group has {size}"})


def find_repo(start: Path) -> Path:
    current = start.resolve()
    for candidate in (current, *current.parents):
        if (candidate / "python" / "pyproject.toml").is_file() and (
            candidate / "python" / "src" / "android_re_mcp"
        ).is_dir():
            return candidate
    raise SystemExit(f"not an android-re-mcp checkout: {start}")


def _schema_helpers(repo: Path):
    sys.path.insert(0, str(repo / "scripts"))
    from check_schema_structure import (
        handler_flag_literals,
        load_schemas,
        load_schemas_source,
    )

    return load_schemas, load_schemas_source, handler_flag_literals


def split_cells(line: str) -> list[str] | None:
    line = line.strip()
    if not line.startswith("|") or not line.endswith("|"):
        return None
    parts = re.split(r"(?<!\\)\|", line)
    if len(parts) < 3:
        return None
    return [part.strip() for part in parts[1:-1]]


def tool_rows(reference: Path) -> tuple[dict[str, tuple[int, str, list[str]]], list[dict]]:
    """Return tool -> (line, row text, cells), plus malformed-row findings."""
    rows: dict[str, tuple[int, str, list[str]]] = {}
    malformed: list[dict] = []
    header: list[str] | None = None
    lines = reference.read_text(encoding="utf-8").splitlines()

    for index, line in enumerate(lines):
        cells = split_cells(line)
        if cells is None:
            header = None
            continue
        if all(SEPARATOR_RE.fullmatch(cell) for cell in cells):
            continue
        if header is None:
            header = cells
            continue
        if len(cells) != len(header):
            malformed.append(
                {
                    "line": index + 1,
                    "message": f"row has {len(cells)} cells, header has {len(header)}",
                    "row": line.strip(),
                }
            )
        names = re.findall(r"`([a-z][a-z0-9_]*)`", cells[0])
        for name in names:
            rows[name] = (index + 1, line.strip(), cells)
    return rows, malformed


def joined_optional_is_defect(row_text: str) -> bool:
    """True when "optional" is glued to a preceding clause.

    The matched character before the whitespace is part of the text; include
    it before checking the final word, so "is optional" is accepted while
    "counts optional" is not.
    """
    match = JOINED_OPTIONAL_RE.search(row_text)
    if not match:
        return False
    before = (row_text[:match.start()] + row_text[match.start()]).rstrip()
    last_word = re.search(r"([a-z]+)$", before)
    return not (last_word and last_word.group(1) in {"is", "are", "be", "remains"})


def failure_key(item: dict) -> str:
    """Stable key for a strict-mode failure, used by the ratchet."""
    tool = item.get("tool")
    message = str(item.get("message", ""))
    prop = re.search(r"`([^`]+)`", message)
    if tool and prop:
        return f"{tool}:{prop.group(1)}"
    if tool:
        return f"{tool}:{message}"
    return f"{item.get('file', 'TOOLS.md')}:{item.get('line', '?')}:{message}"


def ratchet_unexpected(failures: list[dict], allowed: set[str]) -> list[dict]:
    return [item for item in failures if failure_key(item) not in allowed]


def changelog_blocks(changelog: Path, latest_tag: str | None = None) -> list[str]:
    """The blocks that can document properties added since ``latest_tag``.

    `[Unreleased]` is always scanned. The newest versioned block is scanned
    only while that release is still pending — its version is greater than
    ``latest_tag`` (or no release tag resolves at all). Once the heading
    version equals the published tag, its entries describe the already
    released state and scanning it would mask a brand-new property whose
    name the released text happens to mention.
    """
    text = changelog.read_text(encoding="utf-8")
    blocks: list[str] = []
    unreleased = re.search(
        r"^## \[Unreleased\][^\n]*\n(.*?)(?=^## \[|\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    if unreleased:
        blocks.append(unreleased.group(1))
    versioned = re.search(
        r"^## \[(\d+\.\d+\.\d+)\][^\n]*\n(.*?)(?=^## \[|\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    if versioned:
        heading = versioned.group(1)
        pending = True
        if latest_tag:
            try:
                pending = tuple(map(int, heading.split("."))) > tuple(
                    map(int, latest_tag.lstrip("v").split("."))
                )
            except ValueError:
                pending = True
        if pending:
            blocks.append(versioned.group(2))
    return blocks


def added_properties(repo: Path, current: list[dict], load_schemas_source) -> tuple[dict[str, list[str]], str | None]:
    try:
        tag = subprocess.run(
            [
                "git", "-C", str(repo), "describe", "--tags", "--abbrev=0",
                "--match", "v[0-9]*", "--first-parent",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        source = subprocess.run(
            ["git", "-C", str(repo), "show", f"{tag}:python/src/android_re_mcp/server.py"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        message = f"cannot compare with the last tag: {exc}"
        if os.environ.get("CI"):
            # On CI a tag-less or shallow checkout must not silently skip the
            # changelog-freshness check — that is a hole, not a pass.
            raise SystemExit(
                f"::error::docs-sync cannot determine the release tag on CI "
                f"(a full clone with release tags is required). {message}"
            ) from exc
        return {}, message

    old = {schema["name"]: schema for schema in load_schemas_source(source)}
    added: dict[str, list[str]] = {}
    for schema in current:
        name = schema["name"]
        old_props = set(old.get(name, {}).get("inputSchema", {}).get("properties", {}))
        new_props = set(schema["inputSchema"].get("properties", {}))
        delta = sorted(new_props - old_props)
        if delta:
            added[name] = delta
    return added, tag


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict-review", action="store_true",
                        help="exit 1 for review items too")
    parser.add_argument("--all-properties", action="store_true",
                        help="check every schema property, not just the release window")
    parser.add_argument("--ratchet", metavar="FILE",
                        help="JSON allowlist for strict-mode failures; new keys fail")
    args = parser.parse_args(argv)
    repo = find_repo(Path(args.repo))
    load_schemas, load_schemas_source, handler_flags = _schema_helpers(repo)

    schemas = load_schemas(repo / "python/src/android_re_mcp/server.py")
    rows, malformed = tool_rows(repo / "TOOLS.md")
    flags = handler_flags(repo / "python/src/android_re_mcp/handlers")
    failures: list[dict] = [{"line": item["line"], "message": item["message"],
                             "row": item["row"]} for item in malformed]
    reviews: list[dict] = []

    exempt_path = repo / _EXEMPT_FILE
    try:
        exempt_pairs = json.loads(exempt_path.read_text(encoding="utf-8")).get("exemptions", {})
    except (OSError, ValueError) as exc:
        failures.append({"message": f"cannot read exempt file {exempt_path}: {exc}"})
        exempt_pairs = {}

    # stale exempt pairs: the schema no longer has that tool or property
    for tool, props in sorted(exempt_pairs.items()):
        schema_props = next(
            (s["inputSchema"].get("properties", {}) for s in schemas if s["name"] == tool),
            None,
        )
        if schema_props is None:
            reviews.append(
                {"tool": tool, "message": "exempt file names a tool with no schema"}
            )
            continue
        for prop in props:
            if prop not in schema_props:
                reviews.append(
                    {
                        "tool": tool,
                        "message": f"exempt pair names a property the schema no longer has: `{prop}`",
                    }
                )

    added, tag_or_error = added_properties(repo, schemas, load_schemas_source)

    for schema in schemas:
        name = schema["name"]
        row = rows.get(name)
        if row is None:
            failures.append({"tool": name, "message": "no TOOLS.md table row"})
            continue
        lineno, row_text, _cells = row
        props = schema["inputSchema"].get("properties", {})
        if args.all_properties:
            wanted = set(props)
        else:
            wanted = set(added.get(name, ())) | (ALWAYS_CHECK & set(props))
        tool_exempt = exempt_pairs.get(name, {})
        for prop in wanted:
            if prop in tool_exempt:
                continue
            if not re.search(rf"(?<![a-z0-9_]){re.escape(prop)}(?![a-z0-9_])", row_text):
                failures.append(
                    {
                        "tool": name,
                        "line": lineno,
                        "message": f"TOOLS.md row does not mention `{prop}`",
                    }
                )
        if joined_optional_is_defect(row_text):
            reviews.append(
                {
                    "tool": name,
                    "line": lineno,
                    "message": "'optional' is not separated from the preceding clause",
                }
            )
        if "verbatim" in row_text.lower() and not (
            "ambiguous" in row_text.lower() or "era" in row_text.lower()
        ):
            reviews.append(
                {
                    "tool": name,
                    "line": lineno,
                    "message": "verbatim claim does not mention era/ambiguity",
                }
            )
        for flag in FLAG_RE.findall(schema.get("description", "")):
            if flag in IGNORED_FLAGS:
                continue
            if flag not in flags.get(name, set()):
                reviews.append(
                    {
                        "tool": name,
                        "line": lineno,
                        "message": f"description names {flag}, handler does not build it",
                    }
                )

    blocks = changelog_blocks(
        repo / "CHANGELOG.md",
        tag_or_error if tag_or_error and not tag_or_error.startswith("cannot compare") else None,
    )
    if added:
        if not blocks:
            failures.append({"message": "no [Unreleased] changelog block for schema changes"})
        else:
            covered = "\n".join(blocks)
            for tool, props in sorted(added.items()):
                for prop in props:
                    if not re.search(rf"(?<![a-z0-9_]){re.escape(prop)}(?![a-z0-9_])", covered):
                        failures.append(
                            {
                                "tool": tool,
                                "message": f"changelog (Unreleased/newest release) does not name `{prop}`",
                            }
                        )

    check_frida_script_count(repo, failures, reviews)
    check_usage_guide(repo, schemas, failures)
    check_group_counts(repo, schemas, failures)
    check_dexfile_pin(repo, failures)
    check_banner_count(repo, schemas, failures)

    ratchet_allowed = 0
    if args.ratchet:
        try:
            data = json.loads(Path(args.ratchet).read_text(encoding="utf-8"))
            allowed = set(data.get("allowed", []))
        except (OSError, ValueError, TypeError) as exc:
            failures.append({"message": f"cannot read ratchet {args.ratchet}: {exc}"})
            allowed = set()
        before = len(failures)
        failures = ratchet_unexpected(failures, allowed)
        ratchet_allowed = before - len(failures)

    report = {
        "schemas": len(schemas),
        "failures": failures,
        "reviews": reviews,
        "ratchet_allowed": ratchet_allowed,
        "schema_additions_since": tag_or_error if isinstance(tag_or_error, str) else None,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"schemas: {len(schemas)}  failures: {len(failures)}  "
            f"review: {len(reviews)}  ratchet-allowed: {ratchet_allowed}  "
            f"compared-to: {tag_or_error}"
        )
        for item in failures:
            where = item.get("tool") or f"{item.get('file', 'TOOLS.md')}:{item.get('line', '?')}"
            if item.get("line") and item.get("tool"):
                where = f"{item['tool']} (TOOLS.md:{item['line']})"
            print(f"FAIL {where}: {item['message']}")
        for item in reviews:
            line = f" (TOOLS.md:{item['line']})" if item.get("line") else ""
            print(f"REVIEW {item['tool']}{line}: {item['message']}")
    if failures:
        return 1
    if args.strict_review and reviews:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
