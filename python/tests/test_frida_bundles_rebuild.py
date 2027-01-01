"""The shipped Frida bridge bundles must be what their sources build to.

scripts/check_frida_bundles.py rebuilds the 15 bundles from frida_scripts/src/ with the pinned frida-java-bridge@7.1.0 and patch_java_bridge.py into a scratch directory and compares bytes.
It runs wherever node, npm and frida-compile exist (the build also needs the npm registry); CI's unit job has no frida-compile, so it skips there.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import check_frida_bundles  # noqa: E402

HAVE_TOOLCHAIN = bool(shutil.which("node") and shutil.which("npm")
                      and (os.environ.get("FRIDA_COMPILE") or shutil.which("frida-compile")))


def test_the_bundle_list_matches_the_shipped_files():
    names = check_frida_bundles.shipped_bundles()
    assert len(names) == 15
    for name in names:
        assert (check_frida_bundles.SCRIPTS / f"{name}.js").is_file(), name


@pytest.mark.skipif(not HAVE_TOOLCHAIN, reason="needs node, npm and frida-compile to rebuild the Frida bundles")
def test_bundles_rebuild_byte_for_byte():
    proc = subprocess.run([sys.executable, str(REPO / "scripts" / "check_frida_bundles.py")],
                          capture_output=True, text=True, timeout=900, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "15/15 bundles rebuild byte for byte" in proc.stdout
