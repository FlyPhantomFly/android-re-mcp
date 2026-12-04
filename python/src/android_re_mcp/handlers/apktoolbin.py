"""
handlers/apktoolbin.py — pinned-apktool invocation.

Resolution order: ``config.toml [apktool] jar_path`` (an absolute override for
an operator-supplied jar) → ``tools_dir()/apktool.jar`` — the jar
``--setup`` downloads, pinned by URL and sha256. The ``apktool`` binary on
PATH is deliberately NOT consulted: the pin must govern invocation, not just
the download. A host with a different apktool earlier on PATH would otherwise
get silent version drift — apktool 3.0.3's build path aborts on valid inputs
(empty ``--rename-resources-package`` to aapt2; see the pin comment in
``setup/install_tool.py``), which would break ``apk_rebuild_sign`` and
``inject_gadget`` without anything looking wrong.

``resolve_apktool`` returns either the invocation prefix
(``["java", "-jar", <jar>]``) plus the jar's own reported version, or an
honest ``missing_tool`` result the handlers pass through unchanged. The
version probe is best-effort identity reading; the sha256 pin is the
authority on what the jar is.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Optional, Union

from android_re_mcp.clitools import find_cli
from android_re_mcp.paths import tools_dir


def _pinned_apktool_sha() -> Optional[str]:
    """The pinned apktool sha256, or None when the pin cannot be read."""
    try:
        from android_re_mcp.setup.install_tool import _PINNED
        return _PINNED["apktool.jar"][1].lower()
    except Exception:  # noqa: BLE001 — metadata must not break invocation
        return None


def _sha256(path: Path) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def resolve_apktool(tool: str = "apktool") -> Union[dict, tuple[list[str], str]]:
    """Invocation prefix for the pinned apktool, or a missing_tool dict."""
    from android_re_mcp.config import apktool_jar

    jar = apktool_jar()
    if not jar.is_file():
        return {
            "status": "missing_tool",
            "tool": tool,
            "error": f"apktool.jar not found at {jar}",
            "hint": ("Run android-re-mcp --setup, or install_tool apktool; to use a "
                     "different jar set [apktool] jar_path in the user config.toml"),
        }
    # The default path is the pinned artifact: run it only when its bytes
    # still match the pin. A system/config override is operator-supplied and
    # deliberately not hashed.
    default = tools_dir() / "apktool.jar"
    try:
        is_default = jar.resolve() == default.resolve()
    except OSError:
        is_default = False
    expected = _pinned_apktool_sha() if is_default else None
    if expected:
        actual = _sha256(jar)
        if actual != expected:
            return {
                "status": "missing_tool",
                "tool": tool,
                "error": (f"apktool.jar at {jar} is not the pinned build "
                          f"(sha256 {actual or 'unreadable'}, expected {expected})"),
                "hint": ("Run android-re-mcp --setup, or install_tool apktool to replace "
                         "it; a system apktool on PATH is not used"),
            }
    java = find_cli("java")
    if java is None:
        return {
            "status": "missing_tool",
            "tool": tool,
            "error": "java not found on PATH — required to run apktool.jar.",
            "hint": "Install JDK 8+ (apktool targets Java 8) and ensure java is on PATH.",
        }
    version = _jar_version(java, jar)
    return [java, "-jar", str(jar)], version


def _jar_version(java: str, jar: Path) -> str:
    """Best-effort `java -jar apktool.jar --version`; empty on any failure."""
    try:
        proc = subprocess.run(
            [java, "-jar", str(jar), "--version"],
            capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL,
        )
    except Exception:  # noqa: BLE001 — the probe never blocks a working jar
        return ""
    if proc.returncode != 0:
        return ""  # a corrupt jar's stderr is not a version
    text = (proc.stdout or "").strip()
    return text.splitlines()[0].strip() if text else ""
