#!/usr/bin/env python3
"""Rebuild python/src/android_re_mcp/assets/ui_service.jar from UiDumpService.java.

The resident UI Automator service runs on the device under app_process, so the
jar holds one classes.dex. Hidden framework classes it calls are compiled
against the stubs in scripts/ui_service_stubs/ and are not packaged; the device
supplies them (/system/framework/uiautomator.jar and the framework).

The build is reproducible with the pinned toolchain: JDK 17 javac, d8 from
build-tools 37.0.0 and the android-36 platform android.jar. The zip entry has a
fixed timestamp, so two builds give the same sha256.

Usage:
    python scripts/build_ui_service.py [--sdk ~/Android/Sdk] [--javac PATH] [--check]

--check builds into a temporary directory and fails if the result differs from
the committed jar.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ASSETS = REPO / "python" / "src" / "android_re_mcp" / "assets"
SOURCE = ASSETS / "UiDumpService.java"
JAR = ASSETS / "ui_service.jar"
STUBS = Path(__file__).resolve().parent / "ui_service_stubs"
BUILD_TOOLS = "37.0.0"
PLATFORM = "android-36"
MIN_API = "26"
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)


def javac_major(javac: str) -> int:
    out = subprocess.run([javac, "-version"], capture_output=True, text=True, check=True)
    text = (out.stdout or out.stderr).strip()
    return int(text.split()[1].split(".")[0])


def build(sdk: Path, javac: str, out_jar: Path) -> str:
    android_jar = sdk / "platforms" / PLATFORM / "android.jar"
    d8 = sdk / "build-tools" / BUILD_TOOLS / "d8"
    for need in (android_jar, d8):
        if not need.exists():
            sys.exit(f"missing {need}")
    if javac_major(javac) != 17:
        sys.exit(f"{javac} is not JDK 17; the pinned build needs JDK 17 for a reproducible jar")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        stub_classes = tmp_path / "stubs"
        classes = tmp_path / "classes"
        dex_out = tmp_path / "dex"
        for d in (stub_classes, classes, dex_out):
            d.mkdir()
        stub_sources = sorted(str(p) for p in STUBS.rglob("*.java"))
        common = ["-source", "8", "-target", "8", "-bootclasspath", str(android_jar),
                  "-encoding", "UTF-8", "-Xlint:-options", "-g:none"]
        run([javac, *common, "-d", str(stub_classes), *stub_sources])
        run([javac, *common, "-classpath", str(stub_classes), "-d", str(classes), str(SOURCE)])
        class_files = sorted(str(p) for p in classes.rglob("*.class"))
        run([str(d8), "--release", "--min-api", MIN_API, "--lib", str(android_jar),
             "--classpath", str(stub_classes), "--output", str(dex_out), *class_files])
        dex = (dex_out / "classes.dex").read_bytes()
        info = zipfile.ZipInfo("classes.dex", date_time=FIXED_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        info.create_system = 3
        tmp_jar = tmp_path / "ui_service.jar"
        with zipfile.ZipFile(tmp_jar, "w") as zf:
            zf.writestr(info, dex, compresslevel=9)
        shutil.copyfile(tmp_jar, out_jar)
    return hashlib.sha256(out_jar.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sdk", default=os.environ.get("ANDROID_HOME", str(Path.home() / "Android" / "Sdk")))
    parser.add_argument("--javac", default="/usr/lib/jvm/java-17-openjdk-amd64/bin/javac")
    parser.add_argument("--check", action="store_true",
                        help="build to a temp file and compare with the committed jar")
    args = parser.parse_args()
    sdk = Path(args.sdk).expanduser()
    if args.check:
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "ui_service.jar"
            digest = build(sdk, args.javac, candidate)
            committed = hashlib.sha256(JAR.read_bytes()).hexdigest()
            print(f"rebuilt   {digest}\ncommitted {committed}")
            return 0 if digest == committed else 1
    digest = build(sdk, args.javac, JAR)
    print(f"{JAR.relative_to(REPO)} {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
