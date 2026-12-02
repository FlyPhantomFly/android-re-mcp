"""Round-11 release fix: `--setup` must install the pinned dexfile-cli jar.

`install_all_missing_tools` only iterates `core_tools`; dexfile-cli was left
out of that list, so a fresh `--setup` (B1 of the release run) never downloaded
the pinned jar and every dex_* tool reported missing on a clean machine.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "python/src/android_re_mcp/setup/install_tool.py"


def _core_tools_list():
    """The tools --setup ensures; now a named function the plan shares."""
    spec = importlib.util.spec_from_file_location("it_mod", SRC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.core_setup_tools()


def test_dexfile_cli_is_installed_by_setup():
    tools = _core_tools_list()
    assert "dexfile-cli" in tools, f"dexfile-cli missing from core_setup_tools: {tools}"
    # and the installer that the loop dispatches to exists
    spec = importlib.util.spec_from_file_location("it_mod", SRC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert "dexfile-cli" in mod._BINARY_INSTALLERS
