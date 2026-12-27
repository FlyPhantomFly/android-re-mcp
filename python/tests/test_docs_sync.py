"""Tests for the docs-sync release-tag selection."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKER = REPO_ROOT / "scripts" / "check_docs_sync.py"
SCHEMA_CHECKER = REPO_ROOT / "scripts" / "check_schema_structure.py"

OLD = """
TOOL_SCHEMAS = [
    {"name": "demo", "inputSchema": {"type": "object", "properties": {
        "path": {"type": "string"}}}},
]
"""

NEW = """
TOOL_SCHEMAS = [
    {"name": "demo", "inputSchema": {"type": "object", "properties": {
        "path": {"type": "string"}, "newarg": {"type": "string"}}}},
]
"""


def _checker():
    spec = importlib.util.spec_from_file_location("check_docs_sync", CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _schemas():
    spec = importlib.util.spec_from_file_location("check_schema_structure", SCHEMA_CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    server = repo / "python" / "src" / "android_re_mcp" / "server.py"
    server.parent.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "review@example.invalid")
    _git(repo, "config", "user.name", "Review")
    server.write_text(OLD)
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "old")
    _git(repo, "tag", "v1.0.0")
    server.write_text(NEW)
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "new")
    _git(repo, "tag", "review-baseline")  # non-release tag at HEAD
    return repo


def test_added_properties_uses_the_release_tag_not_a_local_tag(tmp_path):
    checker = _checker()
    repo = _repo(tmp_path)
    current = _schemas().load_schemas_source(NEW)
    added, tag = checker.added_properties(repo, current, _schemas().load_schemas_source)
    assert tag == "v1.0.0", tag
    assert added == {"demo": ["newarg"]}, added


def test_joined_optional_review_accepts_is_optional():
    checker = _checker()
    assert not checker.joined_optional_is_defect("`method_name` is optional, `use_regex` opt-in")
    assert not checker.joined_optional_is_defect("the path is optional")
    assert checker.joined_optional_is_defect("counts optional entries")
    assert checker.joined_optional_is_defect("`method_name` optional")


def test_ratchet_rejects_new_failures_and_allows_listed_ones():
    checker = _checker()
    failures = [{"tool": "demo", "message": "TOOLS.md row does not mention `newarg`"}]
    assert checker.ratchet_unexpected(failures, set()) == failures
    assert checker.ratchet_unexpected(failures, {"demo:newarg"}) == []


def test_no_release_tag_is_reported_cleanly(tmp_path, monkeypatch):
    checker = _checker()
    repo = tmp_path / "repo"
    server = repo / "python" / "src" / "android_re_mcp" / "server.py"
    server.parent.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "review@example.invalid")
    _git(repo, "config", "user.name", "Review")
    server.write_text(OLD)
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "old")
    _git(repo, "tag", "not-a-release")
    current = _schemas().load_schemas_source(OLD)
    # Explicitly the LOCAL mode: the warning stays a warning outside CI.
    monkeypatch.delenv("CI", raising=False)
    added, tag_or_error = checker.added_properties(repo, current, _schemas().load_schemas_source)
    assert added == {}
    assert tag_or_error is not None and "cannot compare" in tag_or_error


def test_freshness_check_scans_the_newest_release_block(tmp_path):
    """(a) pending release: entries live in the new versioned block."""
    checker = _checker()
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text(
        "## [Unreleased]\n"
        "\n"
        "## [1.1.0] - 2026-11-25\n"
        "\n"
        "### Changed\n"
        "- `demo` gains `newarg` (the release commit moved the entries here).\n",
        encoding="utf-8",
    )
    blocks = checker.changelog_blocks(changelog, "v1.0.0")
    assert len(blocks) == 2
    assert "newarg" in "\n".join(blocks), blocks


def test_freshness_check_stops_scanning_once_tag_equals_heading(tmp_path):
    """(b) tag == newest heading: only [Unreleased] is scanned — the released
    block's mention of a name must not mask a brand-new property."""
    checker = _checker()
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text(
        "## [Unreleased]\n"
        "\n"
        "## [1.1.0] - 2026-11-25\n"
        "\n"
        "### Changed\n"
        "- `demo` gains `newarg` (this release is already tagged).\n",
        encoding="utf-8",
    )
    blocks = checker.changelog_blocks(changelog, "v1.1.0")
    assert len(blocks) == 1
    assert "newarg" not in "\n".join(blocks), blocks


def test_freshness_check_scans_unreleased_names(tmp_path):
    """(c) a property named in [Unreleased] is found regardless of the tag."""
    checker = _checker()
    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text(
        "## [Unreleased]\n"
        "\n"
        "### Changed\n"
        "- `demo` gains `newarg` (pending, named in Unreleased).\n"
        "\n"
        "## [1.1.0] - 2026-11-25\n",
        encoding="utf-8",
    )
    blocks = checker.changelog_blocks(changelog, "v1.1.0")
    assert any("newarg" in block for block in blocks), blocks


def _strict_repo(tmp_path: Path, props: dict, row_text: str, exempt: dict) -> Path:
    """A one-tool repo for strict-coverage tests: server.py, TOOLS.md, CHANGELOG,
    git, and scripts/docs_sync_exempt.json holding `exempt` verbatim."""
    repo = tmp_path / "repo"
    server = repo / "python" / "src" / "android_re_mcp" / "server.py"
    server.parent.mkdir(parents=True)
    (repo / "python" / "pyproject.toml").write_text('[project]\nname = "android-re-mcp"\nversion = "1.0.0"\n')
    props_literal = ", ".join(
        '"' + name + '": ' + json.dumps(spec) for name, spec in props.items()
    )
    server_text = ('TOOL_SCHEMAS = [{"name": "demo", "inputSchema": {"type": "object", '
                   '"properties": {' + props_literal + '}}}]' + chr(10))
    server.write_text(server_text)
    (repo / "TOOLS.md").write_text(
        "| Tool | What it does | Needs |\n| --- | --- | --- |\n"
        f"| `demo` | {row_text} | nothing |\n",
        encoding="utf-8",
    )
    (repo / "CHANGELOG.md").write_text(
        "## [Unreleased]\n\n## [1.0.0] - 2026-11-25\n", encoding="utf-8"
    )
    exempt_path = repo / "scripts" / "docs_sync_exempt.json"
    exempt_path.parent.mkdir(parents=True)
    exempt_path.write_text(json.dumps({"exemptions": exempt}, indent=1), encoding="utf-8")
    shutil.copy(REPO_ROOT / "scripts" / "check_schema_structure.py",
                 repo / "scripts" / "check_schema_structure.py")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "review@example.invalid")
    _git(repo, "config", "user.name", "Review")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "demo repo")
    _git(repo, "tag", "v1.0.0")
    return repo


def test_new_content_property_fails_strict_mode(tmp_path):
    """A new `content` property not in the exempt file must fail, even though
    the old name-based EXEMPT list would have silenced it (R3-2)."""
    checker = _checker()
    repo = _strict_repo(
        tmp_path,
        props={"path": {"type": "string"}, "content": {"type": "string"}},
        row_text="mentions `path` only",
        # the decoy is the trap: a name-based exemption would silence
        # demo's `content` because memory_write has a content property
        exempt={"demo": {"path": "path argument, enforced by guard.py"},
                "memory_write": {"content": "inline content, covered by round-trip tests"}},
    )
    code = checker.main(["--repo", str(repo), "--all-properties"])
    assert code == 1
    # the failure must name `content`, not just any prop
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        checker.main(["--repo", str(repo), "--all-properties"])
    assert "TOOLS.md row does not mention `content`" in out.getvalue()


def test_exempt_pair_passes_strict_mode(tmp_path):
    checker = _checker()
    repo = _strict_repo(
        tmp_path,
        props={"path": {"type": "string"}, "content": {"type": "string"}},
        row_text="mentions `path` only",
        exempt={"demo": {"path": "path argument, enforced by guard.py",
                         "content": "inline content, covered by round-trip tests"}},
    )
    assert checker.main(["--repo", str(repo), "--all-properties"]) == 0


def test_stale_exempt_pair_is_reported(tmp_path):
    checker = _checker()
    repo = _strict_repo(
        tmp_path,
        props={"path": {"type": "string"}},
        row_text="mentions `path`",
        exempt={"demo": {"path": "path argument", "ghost": "removed property"}},
    )
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = checker.main(["--repo", str(repo), "--all-properties"])
    assert code == 0  # reviews do not fail the run
    assert "exempt pair names a property the schema no longer has: `ghost`" in out.getvalue()


def test_tag_failure_is_a_hard_error_on_ci(tmp_path, monkeypatch):
    """F2 residual: a tag-less CI checkout must not skip the check silently."""
    checker = _checker()
    repo = tmp_path / "repo"
    server = repo / "python" / "src" / "android_re_mcp" / "server.py"
    server.parent.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "review@example.invalid")
    _git(repo, "config", "user.name", "Review")
    server.write_text(OLD)
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "old")
    _git(repo, "tag", "not-a-release")
    current = _schemas().load_schemas_source(OLD)
    monkeypatch.setenv("CI", "true")
    with pytest.raises(SystemExit) as excinfo:
        checker.added_properties(repo, current, _schemas().load_schemas_source)
    message = str(excinfo.value)
    assert "::error::" in message and "cannot compare" in message


def _usage_repo(tmp_path: Path, usage: str, readme: str = "See [USAGE.md](USAGE.md) and [TOOLS.md](TOOLS.md).\n") -> Path:
    """A repo with USAGE.md, README.md, a Frida catalogue and a source file for the usage check."""
    repo = tmp_path / "repo"
    pkg = repo / "python" / "src" / "android_re_mcp"
    (pkg / "frida_scripts").mkdir(parents=True)
    (pkg / "frida_scripts" / "index.py").write_text('SCRIPT_CATALOGUE = [{"name": "memory_scan"}]\n')
    (pkg / "server.py").write_text(
        'RESOURCE_DEFS = [("knowledge://crypto-patterns", "f.md", "d")]\n'
        'X = os.environ.get("ANDROID_RE_MCP_HOME")\n'
    )
    (repo / "README.md").write_text(readme, encoding="utf-8")
    (repo / "USAGE.md").write_text(usage, encoding="utf-8")
    return repo


_USAGE_SCHEMAS = [
    {"name": "frida_memdump", "inputSchema": {"properties": {"output_dir": {}}}},
    {"name": "mitm_start", "inputSchema": {"properties": {}}},
    {"name": "mitm_stop", "inputSchema": {"properties": {}}},
]


def _usage_failures(repo: Path) -> list[str]:
    failures: list = []
    _checker().check_usage_guide(repo, _USAGE_SCHEMAS, failures)
    return [f["message"] for f in failures]


def test_usage_guide_accepts_real_names(tmp_path):
    repo = _usage_repo(tmp_path, (
        "Call `frida_memdump` with `output_dir`, or load `memory_scan`. "
        "Approve `mitm_*` tools. Set `ANDROID_RE_MCP_HOME`. Read `knowledge://crypto-patterns`.\n"
    ))
    assert _usage_failures(repo) == []


def test_usage_guide_accepts_a_result_field_sharing_a_tool_family(tmp_path):
    repo = _usage_repo(tmp_path, "The result lists `frida_report_lines`; `frida_ghost` is stale.\n")
    (repo / "python/src/android_re_mcp/server.py").write_text('OUT = {"frida_report_lines": []}\n')
    assert _usage_failures(repo) == ["names `frida_ghost`, which is not a tool, property or Frida script"]


def test_usage_guide_flags_stale_names(tmp_path):
    repo = _usage_repo(tmp_path, (
        "Call `frida_memdmp`. Approve `ui_*` and `mitm*`. Set `ANDROID_RE_MCP_GHOST`. "
        "Read `knowledge://ghost-pack`.\n"
    ))
    messages = _usage_failures(repo)
    assert any("`frida_memdmp`" in m for m in messages), messages
    assert any("`ui_*`" in m for m in messages), messages
    assert any("`mitm*`" in m for m in messages), messages
    assert any("`ANDROID_RE_MCP_GHOST`" in m for m in messages), messages
    assert any("`knowledge://ghost-pack`" in m for m in messages), messages
    assert len(messages) == 5, messages


def test_usage_guide_must_be_linked_from_readme(tmp_path):
    repo = _usage_repo(tmp_path, "Nothing to check.\n", readme="See [TOOLS.md](TOOLS.md).\n")
    assert _usage_failures(repo) == ["README.md does not link USAGE.md"]


def test_tool_reference_must_be_linked_from_readme(tmp_path):
    repo = _usage_repo(tmp_path, "Nothing to check.\n", readme="See [USAGE.md](USAGE.md).\n")
    assert _usage_failures(repo) == ["README.md does not link TOOLS.md"]


def test_usage_guide_is_optional(tmp_path):
    repo = _usage_repo(tmp_path, "")
    (repo / "USAGE.md").unlink()
    assert _usage_failures(repo) == []


def test_shipped_usage_guide_is_in_sync():
    checker = _checker()
    schemas = _schemas().load_schemas(REPO_ROOT / "python/src/android_re_mcp/server.py")
    failures: list = []
    checker.check_usage_guide(REPO_ROOT, schemas, failures)
    assert failures == []


def _catalogue_word(checker) -> str:
    """The catalogue's script count as the docs spell it ("sixteen"); the mutation below uses "eleven"."""
    from android_re_mcp.frida_scripts.index import SCRIPT_CATALOGUE

    word = checker._NUMBER_WORDS[len(SCRIPT_CATALOGUE)]
    assert word != "eleven"
    return word


def test_package_readme_script_count_must_match_the_catalogue(tmp_path):
    # python/README.md said "Eleven hook scripts" after two scripts were added; only TOOLS.md was checked
    checker = _checker()
    index = tmp_path / "python" / "src" / "android_re_mcp" / "frida_scripts" / "index.py"
    index.parent.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "python/src/android_re_mcp/frida_scripts/index.py", index)
    shutil.copy(REPO_ROOT / "TOOLS.md", tmp_path / "TOOLS.md")
    readme = (REPO_ROOT / "python" / "README.md").read_text(encoding="utf-8")
    word = _catalogue_word(checker)
    assert f"{word.capitalize()} hook scripts" in readme
    for text, expect_failure in ((readme, False),
                                 (readme.replace(f"{word.capitalize()} hook scripts", "Eleven hook scripts"), True)):
        (tmp_path / "python" / "README.md").write_text(text, encoding="utf-8")
        failures: list = []
        checker.check_frida_script_count(tmp_path, failures, [])
        assert any("python/README.md" in f["message"] for f in failures) is expect_failure, failures


def test_group_sizes_and_the_default_count_must_match_tool_groups(tmp_path):
    checker = _checker()
    guard_py = tmp_path / "python" / "src" / "android_re_mcp" / "guard.py"
    guard_py.parent.mkdir(parents=True)
    guard_py.write_text('TOOL_GROUPS: dict = {"ui": ("a", "b"), "vuln": ("c",)}\n')
    schemas = [{"name": n} for n in ("a", "b", "c", "d", "e", "install_tool")]  # d and e are default
    good = "**6 tools** (2 on a default install) | [`ui`](TOOLS.md#ui-automation-2) | 2 | and the 1 `vuln` tool\n"
    for text, expected in ((good, []),
                           (good.replace("(2 on", "(3 on"), ["3 tools on a default install"]),
                           (good.replace("| 2 |", "| 4 |"), ["ui group as 2/4"]),
                           (good.replace("1 `vuln`", "8 `vuln`"), ["8 `vuln` tools"])):
        (tmp_path / "README.md").write_text(text)
        failures: list = []
        checker.check_group_counts(tmp_path, schemas, failures)
        assert len(failures) == len(expected), failures
        assert all(e in f["message"] for e, f in zip(expected, failures, strict=True))


def test_readme_bundled_script_count_must_match_the_catalogue(tmp_path):
    # README.md's Frida row said "eleven bundled scripts" with thirteen in the catalogue
    checker = _checker()
    index = tmp_path / "python" / "src" / "android_re_mcp" / "frida_scripts" / "index.py"
    index.parent.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "python/src/android_re_mcp/frida_scripts/index.py", index)
    shutil.copy(REPO_ROOT / "TOOLS.md", tmp_path / "TOOLS.md")
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    word = _catalogue_word(checker)
    assert f"{word} bundled scripts" in readme
    for text, expect_failure in ((readme, False),
                                 (readme.replace(f"{word} bundled scripts", "eleven bundled scripts"), True)):
        (tmp_path / "README.md").write_text(text, encoding="utf-8")
        failures: list = []
        checker.check_frida_script_count(tmp_path, failures, [])
        assert any("README.md says" in f["message"] for f in failures) is expect_failure, failures


def test_tools_md_dexfile_pin_must_match_install_tool(tmp_path):
    # TOOLS.md kept "jar (0.8.0;" through two pin bumps
    checker = _checker()
    install = tmp_path / "python" / "src" / "android_re_mcp" / "setup" / "install_tool.py"
    install.parent.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "python/src/android_re_mcp/setup/install_tool.py", install)
    reference = (REPO_ROOT / "TOOLS.md").read_text(encoding="utf-8")
    pin = checker.re.search(r'^_DEXFILE_CLI_VERSION\s*=\s*"([^"]+)"', install.read_text(), checker.re.MULTILINE).group(1)
    assert f"jar ({pin};" in reference
    for text, expect_failure in ((reference, False), (reference.replace(f"jar ({pin};", "jar (0.8.0;"), True)):
        (tmp_path / "TOOLS.md").write_text(text, encoding="utf-8")
        failures: list = []
        checker.check_dexfile_pin(tmp_path, failures)
        assert bool(failures) is expect_failure, failures


def test_banner_tool_count_must_match_the_schemas(tmp_path):
    # the README banners said "74 tools" from 1.4 to 1.19.1
    checker = _checker()
    (tmp_path / "docs").mkdir()
    banner = (REPO_ROOT / "docs" / "social-preview-dark.svg").read_text(encoding="utf-8")
    from android_re_mcp.server import TOOL_SCHEMAS
    schemas = list(TOOL_SCHEMAS)
    assert f">{len(schemas)} tools<" in banner
    for text, expect_failure in ((banner, False), (banner.replace(f">{len(schemas)} tools<", ">74 tools<"), True)):
        (tmp_path / "docs" / "social-preview-dark.svg").write_text(text, encoding="utf-8")
        failures: list = []
        checker.check_banner_count(tmp_path, schemas, failures)
        assert bool(failures) is expect_failure, failures
