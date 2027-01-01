"""Rebuild the Frida bridge bundles into a scratch directory and compare them byte for byte with the shipped ones.

usage: python scripts/check_frida_bundles.py [--keep]

It runs frida_scripts/build_bundles.sh with BUNDLE_OUT pointing at a temporary directory, so the shipped files are never touched.
The build needs node, npm (it installs the pinned frida-java-bridge@7.1.0 from the npm registry and applies patch_java_bridge.py) and frida-compile (FRIDA_COMPILE or PATH).
frida-compile uses frida's own compiler, so the frida version on the host can change the output: the report names it.
Exit status: 0 when every bundle matches, 1 on a difference or a failed build, 2 when a prerequisite is missing.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "python" / "src" / "android_re_mcp" / "frida_scripts"


def shipped_bundles() -> list[str]:
    """The bundles the build produces: one per src/*.js except pure-native memory_scan, plus java_bridge."""
    names = sorted(p.stem for p in (SCRIPTS / "src").glob("*.js") if p.stem != "memory_scan")
    return [*names, "java_bridge"]


def missing_prerequisites() -> list[str]:
    missing = [tool for tool in ("node", "npm", "bash") if not shutil.which(tool)]
    if not (os.environ.get("FRIDA_COMPILE") or shutil.which("frida-compile")):
        missing.append("frida-compile")
    return missing


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--keep", action="store_true", help="keep the scratch directory with the rebuilt bundles")
    args = ap.parse_args()
    if missing := missing_prerequisites():
        print("missing: " + ", ".join(missing), file=sys.stderr)
        return 2
    compiler = os.environ.get("FRIDA_COMPILE") or shutil.which("frida-compile")
    version = subprocess.run([compiler, "--version"], capture_output=True, text=True, check=False).stdout.strip()
    print(f"frida-compile {compiler} ({version or 'version unknown'}), node {subprocess.run(['node', '--version'], capture_output=True, text=True, check=False).stdout.strip()}")
    out = Path(tempfile.mkdtemp(prefix="frida-bundles-"))
    try:
        proc = subprocess.run(["bash", str(SCRIPTS / "build_bundles.sh")], env=dict(os.environ, BUNDLE_OUT=str(out)),
                              capture_output=True, text=True, timeout=900, check=False)
        if proc.returncode:
            print("build failed:\n" + (proc.stdout + proc.stderr)[-2000:], file=sys.stderr)
            return 1
        differ = []
        for name in shipped_bundles():
            shipped, rebuilt = SCRIPTS / f"{name}.js", out / f"{name}.js"
            if not rebuilt.is_file():
                differ.append(f"{name}: not rebuilt")
            elif shipped.read_bytes() != rebuilt.read_bytes():
                differ.append(f"{name}: shipped {sha(shipped)[:16]} != rebuilt {sha(rebuilt)[:16]}")
        total = len(shipped_bundles())
        for line in differ:
            print("DIFF " + line)
        print(f"{total - len(differ)}/{total} bundles rebuild byte for byte" + (f" (kept in {out})" if args.keep else ""))
        return 1 if differ else 0
    finally:
        if not args.keep:
            shutil.rmtree(out, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
