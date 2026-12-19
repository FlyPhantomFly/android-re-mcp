"""The shipped resident UI service jar must be what its source builds to.

The jar runs as the device shell user, so a binary that does not match
UiDumpService.java would be unreviewable. scripts/build_ui_service.py rebuilds
it reproducibly with the pinned toolchain; this test runs that check wherever
the toolchain exists (CI has no Android SDK, so it skips there).
"""

import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
JAR = REPO / "python" / "src" / "android_re_mcp" / "assets" / "ui_service.jar"
SOURCE = JAR.with_name("UiDumpService.java")
SDK = Path(os.environ.get("ANDROID_HOME", str(Path.home() / "Android" / "Sdk")))
JAVAC17 = Path("/usr/lib/jvm/java-17-openjdk-amd64/bin/javac")


def test_jar_holds_only_classes_dex():
    with zipfile.ZipFile(JAR) as zf:
        assert zf.namelist() == ["classes.dex"]
        assert zf.read("classes.dex")[:4] == b"dex\n"


def test_source_requires_a_token_and_keeps_dumps_private():
    text = SOURCE.read_text(encoding="utf-8")
    assert '"--token"' in text and "MessageDigest.isEqual" in text
    assert "writeResponse(socket, 403" in text
    assert 'new File("/data/local/tmp/android_re_mcp_ui")' in text


@pytest.mark.skipif(
    not ((SDK / "build-tools" / "37.0.0" / "d8").exists()
         and (SDK / "platforms" / "android-36" / "android.jar").exists()
         and JAVAC17.exists()),
    reason="needs JDK 17, build-tools 37.0.0 and platforms/android-36 to rebuild ui_service.jar",
)
def test_jar_rebuilds_byte_for_byte():
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "build_ui_service.py"), "--check",
         "--sdk", str(SDK), "--javac", str(JAVAC17)],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
