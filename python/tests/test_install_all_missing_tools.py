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


def _module():
    spec = importlib.util.spec_from_file_location("it_mod", SRC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_dexfile_cli_is_installed_by_setup():
    tools = _core_tools_list()
    assert "dexfile-cli" in tools, f"dexfile-cli missing from core_setup_tools: {tools}"
    # and the installer that the loop dispatches to exists
    assert "dexfile-cli" in _module()._BINARY_INSTALLERS


def test_apkeditor_is_installed_by_setup():
    """apk_merge_splits needs its jar; a fresh --setup must fetch it."""
    tools = _core_tools_list()
    assert "apkeditor" in tools
    mod = _module()
    assert "apkeditor" in mod._BINARY_INSTALLERS
    assert mod._PLAN_PIN_KEYS["apkeditor"] == "apkeditor.jar"
    assert mod._PLAN_TARGETS["apkeditor"] == "apkeditor.jar"


def test_plan_maps_cover_every_binary_installer():
    mod = _module()
    # adb is always a manual install (Google publishes only an unversioned
    # "latest"); every downloadable binary installer needs a pin and target.
    downloadable = set(mod._BINARY_INSTALLERS) - {"adb"}
    missing_pin = downloadable - set(mod._PLAN_PIN_KEYS)
    missing_target = downloadable - set(mod._PLAN_TARGETS)
    assert not missing_pin, f"binary installers with no plan pin key: {missing_pin}"
    assert not missing_target, f"binary installers with no plan target: {missing_target}"


def test_failed_zip_extraction_preserves_the_working_install(tmp_path, monkeypatch):
    mod = _module()

    def bad_download(key, dest):
        raise mod.DownloadError("simulated download failure")

    monkeypatch.setattr(mod, "_download", bad_download)
    dest = tmp_path / "il2cppdumper"
    dest.mkdir()
    (dest / "marker").write_text("old install")
    try:
        mod._download_zip("il2cppdumper.zip", dest)
    except mod.DownloadError:
        pass
    else:
        raise AssertionError("the failed download must raise")
    assert (dest / "marker").read_text() == "old install", \
        "a failed download must not delete or mix into the working install"
    assert not (tmp_path / "il2cppdumper.staging").exists()
