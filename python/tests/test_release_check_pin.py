"""Round-9 F6a: release_check.pin_info understands the shared-constant pin.

B4 moved the dexfile-cli pin onto `_DEXFILE_CLI_VERSION` with f-string URL
and installer message; the checker's literal regexes stopped matching and
it reported `pin-unreadable`. pin_info now parses the source with ast and
evaluates the f-strings against the constant, keeping the legacy literal
layout working. The pin's value is not changed.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CHECKER = REPO / ".opencode/skills/android-re-mcp-release-check/scripts/release_check.py"


def _load():
    spec = importlib.util.spec_from_file_location("release_check_r9", CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CURRENT = '''\
_DEXFILE_CLI_VERSION = "0.2.2"

_PINNED: dict[str, tuple[str, str]] = {
    "dexfile-cli.jar": (
        f"https://github.com/FlyPhantomFly/dexfile-cli/releases/download/"
        f"v{_DEXFILE_CLI_VERSION}/dexfile-cli.jar",
        "82b57f7fc5aaeee72a0a818c147c2ede13842fd1323e38c0e648ff12ad3680c0",
    ),
}


def _install_dexfile_cli() -> dict:
    return {"status": "ok", "message": f"dexfile-cli {_DEXFILE_CLI_VERSION} installed and "
            "verified (java 17+ required on PATH)"}
'''

LEGACY = '''\
_PINNED: dict[str, tuple[str, str]] = {
    "dexfile-cli.jar": (
        "https://github.com/FlyPhantomFly/dexfile-cli/releases/download/v0.2.1/dexfile-cli.jar",
        "82b57f7fc5aaeee72a0a818c147c2ede13842fd1323e38c0e648ff12ad3680c0",
    ),
}


def _install_dexfile_cli() -> dict:
    return {"status": "ok", "message": "dexfile-cli 0.2.1 installed and verified"}
'''

MISSING_CONSTANT = '''\
_PINNED: dict[str, tuple[str, str]] = {
    "dexfile-cli.jar": (
        f"https://github.com/FlyPhantomFly/dexfile-cli/releases/download/"
        f"v{_SOMETHING_ELSE}/dexfile-cli.jar",
        "82b57f7fc5aaeee72a0a818c147c2ede13842fd1323e38c0e648ff12ad3680c0",
    ),
}
'''

MISMATCH = '''\
_DEXFILE_CLI_VERSION = "0.2.2"

_PINNED: dict[str, tuple[str, str]] = {
    "dexfile-cli.jar": (
        f"https://github.com/FlyPhantomFly/dexfile-cli/releases/download/"
        f"v{_DEXFILE_CLI_VERSION}/dexfile-cli.jar",
        "82b57f7fc5aaeee72a0a818c147c2ede13842fd1323e38c0e648ff12ad3680c0",
    ),
}


def _install_dexfile_cli() -> dict:
    return {"status": "ok", "message": "dexfile-cli 0.2.1 installed and verified"}
'''


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "install_tool.py"
    p.write_text(text, encoding="utf-8")
    return p


def test_current_constant_layout(tmp_path):
    info = _load().pin_info(_write(tmp_path, CURRENT))
    assert info["found"] is True, info
    assert info["version"] == "0.2.2"
    assert info["sha256"] == "82b57f7fc5aaeee72a0a818c147c2ede13842fd1323e38c0e648ff12ad3680c0"
    assert info["installer_message_version"] == "0.2.2"
    assert info["url"].endswith("/v0.2.2/dexfile-cli.jar")


def test_legacy_literal_layout(tmp_path):
    info = _load().pin_info(_write(tmp_path, LEGACY))
    assert info["found"] is True, info
    assert info["version"] == "0.2.1"
    assert info["installer_message_version"] == "0.2.1"


def test_missing_constant_is_found_false_without_a_crash(tmp_path):
    info = _load().pin_info(_write(tmp_path, MISSING_CONSTANT))
    assert info["found"] is False
    assert "constant" in info.get("reason", "")


def test_url_message_version_mismatch_is_reported(tmp_path):
    info = _load().pin_info(_write(tmp_path, MISMATCH))
    assert info["found"] is True
    assert info["version"] == "0.2.2"
    assert info["installer_message_version"] == "0.2.1", "the mismatch must be visible to the caller"


def test_doc_dexfile_versions_cover_every_pinned_doc():
    from android_re_mcp.setup.install_tool import _DEXFILE_CLI_VERSION, _PINNED

    checker = _load()
    assert _PINNED["dexfile-cli.jar"][0].endswith(f"/v{_DEXFILE_CLI_VERSION}/dexfile-cli.jar")
    for rel in ("README.md", "python/README.md", "python/NOTICE.md"):
        versions = checker.doc_dexfile_versions((REPO / rel).read_text(encoding="utf-8"))
        assert _DEXFILE_CLI_VERSION in versions, (rel, versions)
    assert checker.doc_dexfile_versions("installs dexfile-cli 0.8.3 today") == ["0.8.3"]


def test_github_description_must_state_the_live_tool_count():
    review = _load().description_review
    assert review("one MCP server, 152 tools: decompile, hook", 152) is None
    assert review("one MCP server for Android", 152) is None  # states no count, so it cannot be stale
    stale = review("one MCP server, 152 tools: decompile, hook", 158)
    assert "[152] tools, TOOL_SCHEMAS has 158" in stale and "gh repo edit" in stale
    assert "could not be reached" in review(None, 152)
