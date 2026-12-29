#!/usr/bin/env python3
"""Patch pinned frida-java-bridge@7.1.0 before frida-compile builds the bundles.

Why: ``ClassFactory._make`` calls ``ensureClassInitialized(env, classHandle)``, which calls JNI
``GetFieldID(env, jclass, 'x', 'Z')`` to force ART class initialization. On Android 16 ART (observed
live on OnePlus CPH2487 / ColorOS), ``GetFieldID`` on an **array** ``jclass`` dereferences a null
pointer (SIGSEGV, fault address ``0x10``) and kills the target. Object-array returns
(``StackTraceElement[]``, ``String[]``, ``Class[]``) and ``Java.array`` all reach ``_make`` for the
array descriptor through ``getArrayType.fromJni`` (or ``ClassFactory.array``), and method-hook argument
conversion reaches it for array parameters. Array classes have no ``<clinit>`` and no fields to
force, so skipping the dummy ``GetFieldID`` for array descriptors is correct and avoids the fault.

Usage (from build_bundles.sh): ``python3 patch_java_bridge.py <lib/class-factory.js>``
"""
from __future__ import annotations

import sys
from pathlib import Path

OLD = "      ensureClassInitialized(env, classHandle);\n"
NEW = (
    "      // android-re-mcp patch: array classes have no <clinit>/fields to force; ART GetFieldID on an\n"
    "      // array jclass can SIGSEGV (fault addr 0x10) on Android 16. Skip it for array descriptors.\n"
    "      if (name[0] !== '[') {\n"
    "        ensureClassInitialized(env, classHandle);\n"
    "      }\n"
)


def patch_text(text: str) -> tuple[str, bool]:
    """Return ``(patched_text, changed)``. Idempotent; refuses unexpected bridge sources."""
    if NEW in text:
        return text, False
    count = text.count(OLD)
    if count != 1:
        raise ValueError(
            f"expected exactly one bridge ensureClassInitialized call, found {count}; refusing to patch"
        )
    return text.replace(OLD, NEW, 1), True


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: patch_java_bridge.py <path to frida-java-bridge/lib/class-factory.js>", file=sys.stderr)
        return 2
    path = Path(argv[0])
    try:
        original = path.read_text(encoding="utf-8")
        patched, changed = patch_text(original)
    except (OSError, ValueError) as exc:
        print(f"error: failed to patch frida-java-bridge: {exc}", file=sys.stderr)
        return 1
    if changed:
        path.write_text(patched, encoding="utf-8")
    print(f"[+] frida-java-bridge array-class guard {'applied' if changed else 'already present'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
