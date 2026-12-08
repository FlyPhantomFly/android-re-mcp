"""The two launcher-gated live tests must also skip when java is absent (pass-6 F-100).

``test_read_signature_end_to_end_on_real_signed_apk`` gates on ``apksigner`` and
``test_dex_read_pseudocode_on_real_apk`` on ``jadx``. Both launchers are shell scripts that
call ``java``, so on a host with the launchers on PATH but no JDK they ran and failed
instead of skipping. This runs just those two nodes in a subprocess whose PATH has fake
``apksigner``/``jadx`` entries and no ``java``; before the fix the run is 2 failed, after
it is 2 skipped.
"""

import os
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
NODES = (
    "tests/test_mt_adopt.py::test_read_signature_end_to_end_on_real_signed_apk",
    "tests/test_mt_adopt.py::test_dex_read_pseudocode_on_real_apk",
)


def test_the_jvm_launcher_tests_skip_when_java_is_missing(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("apksigner", "jadx"):
        launcher = bindir / name
        launcher.write_text("#!/bin/sh\nexit 1\n")
        launcher.chmod(0o755)

    env = dict(os.environ)
    env["PATH"] = str(bindir)
    env["PYTHONPATH"] = os.pathsep.join(
        p for p in (str(TESTS.parent / "src"), env.get("PYTHONPATH")) if p
    )
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *NODES],
        cwd=TESTS.parent,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    output = proc.stdout + proc.stderr
    assert proc.returncode == 0, output[-2000:]
    assert "2 skipped" in output, output[-2000:]
