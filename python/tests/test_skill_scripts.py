"""The skill scripts must stay self-contained, so find_repo is copied into
each of them instead of imported (review F7). Drift between the copies is
the failure mode this guards: one script silently walking a different tree.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILL_SCRIPTS = REPO_ROOT / ".opencode" / "skills"
SCRIPTS = {
    "jar_gated_report.py": SKILL_SCRIPTS / "android-re-mcp-jar-gated-tests" / "scripts" / "jar_gated_report.py",
    "claim_context.py": SKILL_SCRIPTS / "android-re-mcp-claim-verification" / "scripts" / "claim_context.py",
}


def _find_repo_copies() -> dict[Path, str]:
    """Every skill script's find_repo, normalized via ast.unparse."""
    copies: dict[Path, str] = {}
    for path in sorted(SKILL_SCRIPTS.glob("*/scripts/*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "find_repo":
                copies[path] = ast.unparse(node)
                break
    return copies


def test_every_find_repo_copy_is_semantically_identical():
    copies = _find_repo_copies()
    # The test is meaningless with fewer than two copies, and the migration
    # put one into every script that locates the repository.
    assert len(copies) >= 2, sorted(copies)
    reference = next(iter(copies.values()))
    drift = {str(path): source for path, source in copies.items() if source != reference}
    assert not drift, f"find_repo copies drifted from {next(iter(copies))}: {drift}"


def test_the_shared_find_repo_actually_finds_this_repo(tmp_path):
    """One representative copy behaves: finds the repo from inside it, None elsewhere."""
    copies = _find_repo_copies()
    reference_path = next(iter(copies))
    namespace: dict = {}
    exec(compile(ast.parse(next(iter(copies.values()))), str(reference_path), "exec"), namespace)  # noqa: S102
    assert namespace["find_repo"](REPO_ROOT) == REPO_ROOT.resolve()
    assert namespace["find_repo"](tmp_path) is None


def test_scripts_refuse_a_non_repo_with_the_documented_error(tmp_path):
    """8574dc0 moved find_repo's SystemExit into the call sites.

    Both scripts must still fail with the same clear message and non-zero
    exit as before the change: SystemExit(str) exits 1 and prints the
    message to stderr.
    """
    non_repo = tmp_path / "nowhere"
    non_repo.mkdir()
    for name, path in SCRIPTS.items():
        proc = subprocess.run(
            [sys.executable, str(path), "--repo", str(non_repo)],
            capture_output=True, text=True, timeout=120,
        )
        assert proc.returncode == 1, (name, proc.returncode, proc.stderr[-400:])
        assert "not an android-re-mcp checkout" in proc.stderr, (name, proc.stderr[-400:])
        assert str(non_repo) in proc.stderr, name


def test_audit_preflight_reads_the_current_pin_layout():
    """The preflight pin parser must see through the shared-constant f-string.

    It used to regex for a literal ``"dexfile-cli.jar": ("<url>", "<sha>")``
    tuple and reported found=false (and a false sha mismatch) after the pin
    moved to ``_DEXFILE_CLI_VERSION``.
    """
    import importlib.util

    from android_re_mcp.setup.install_tool import _DEXFILE_CLI_VERSION, _PINNED

    path = SKILL_SCRIPTS / "android-re-mcp-audit" / "scripts" / "preflight.py"
    spec = importlib.util.spec_from_file_location("audit_preflight", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    pin = module.expected_pin(REPO_ROOT)
    assert pin["found"] is True, pin
    assert pin["sha256"] == _PINNED["dexfile-cli.jar"][1]
    assert pin["version"] == _DEXFILE_CLI_VERSION
    assert pin["install_message_version"] == _DEXFILE_CLI_VERSION


def test_scripts_still_work_from_the_repository_root(tmp_path):
    """Positive controls: --repo <this repo> runs cleanly (exit 0)."""
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS["jar_gated_report.py"]), "--repo", str(REPO_ROOT)],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-400:]
    assert "jar-gated: 28" in proc.stdout  # 12 + the R7-9b assemble gate + 2 M4 contract tests + the apkeditor merge gate + the pass-6 F-95 not-a-dex extract + the milestone dex_patch + 2 extract collision tests + 3 whole-APK read tests + 2 2026-12-26 surgery tests + 3 dexfile-cli 0.9.0 recovery tests

    artifact = tmp_path / "artifact.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS["claim_context.py"]), "--repo", str(REPO_ROOT),
         "--claim", "the suite passes", "--artifact", str(artifact)],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-400:]
    assert artifact.is_file()


def test_the_live_verify_matrix_names_every_tool():
    # four new tools went unlisted, and the header still said 148, until the 2026-12-22 pass
    import re

    from android_re_mcp.server import TOOL_SCHEMAS

    matrix = SKILL_SCRIPTS / "android-re-mcp-live-verify" / "references" / "tool-matrix.md"
    text = matrix.read_text(encoding="utf-8")
    listed: set[str] = set()
    for line in text.splitlines():
        if line.startswith("| `"):
            listed |= set(re.findall(r"`([a-z0-9_]+)`", line.split("|")[1]))
    names = {schema["name"] for schema in TOOL_SCHEMAS}
    assert names - listed == set(), "tools missing from tool-matrix.md"
    assert listed - names == set(), "tool-matrix.md names tools that do not exist"
    assert f"at the time of writing ({len(names)})" in text
