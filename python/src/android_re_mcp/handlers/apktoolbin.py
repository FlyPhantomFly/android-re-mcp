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

import shutil
import subprocess
from pathlib import Path
from typing import Union

from android_re_mcp.paths import tools_dir


def resolve_apktool(tool: str = "apktool") -> Union[dict, tuple[list[str], str]]:
    """Invocation prefix for the pinned apktool, or a missing_tool dict."""
    from android_re_mcp.config import load_config

    configured = str(load_config().get("apktool", {}).get("jar_path", "") or "")
    jar = Path(configured) if configured else tools_dir() / "apktool.jar"
    if not jar.is_file():
        return {
            "status": "missing_tool",
            "tool": tool,
            "error": f"apktool.jar not found at {jar}",
            "hint": ("Run android-re-mcp --setup, or install_tool apktool; to use a "
                     "different jar set [apktool] jar_path in the user config.toml"),
        }
    java = shutil.which("java")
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
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
        )
    except Exception:  # noqa: BLE001 — the probe never blocks a working jar
        return ""
    if proc.returncode != 0:
        return ""  # a corrupt jar's stderr is not a version
    text = (proc.stdout or "").strip()
    return text.splitlines()[0].strip() if text else ""
