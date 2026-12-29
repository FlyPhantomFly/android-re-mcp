"""The bundled frida-java-bridge array-class GetFieldID guard (live SIGSEGV 0x10 fix).

Root cause seen on f982678d (Android 16): JNI GetFieldID on an array jclass inside bridge
`ensureClassInitialized` segfaulted (fault addr 0x10) on object-array returns, `Java.array`,
array hook arguments, and `Java.registerClass`. `patch_java_bridge.py` patches pinned
frida-java-bridge@7.1.0 before `build_bundles.sh` compiles all bridge bundles.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "src" / "android_re_mcp" / "frida_scripts"
PATCHER = SCRIPTS / "patch_java_bridge.py"
BUILD_SCRIPT = SCRIPTS / "build_bundles.sh"
MARKER = "android-re-mcp patch: array classes have no"
BUNDLE_GUARD = 'if (name[0] !== "[") {\n'


def _load_patcher():
    spec = importlib.util.spec_from_file_location("patch_java_bridge", PATCHER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SNIPPET = (
    "      ensureClassInitialized(env, classHandle);\n"
)
SAMPLE = "class _ClassFactory {\n  _make() {\n" + SNIPPET + "  }\n}\n"


def test_patcher_applies_once_and_is_idempotent(tmp_path):
    mod = _load_patcher()
    target = tmp_path / "class-factory.js"
    target.write_text(SAMPLE, encoding="utf-8")

    assert mod.main([str(target)]) == 0
    first = target.read_text(encoding="utf-8")
    assert MARKER in first
    assert first.count("ensureClassInitialized(env, classHandle);") == 1  # inside the guard
    assert "if (name[0] !== '[')" in first

    assert mod.main([str(target)]) == 0  # second run leaves it unchanged
    assert target.read_text(encoding="utf-8") == first


def test_patcher_refuses_unexpected_bridge_source(tmp_path):
    mod = _load_patcher()
    with pytest.raises(ValueError):
        mod.patch_text("// no call here\n")
    for text in ("// no call here\n", SNIPPET + SNIPPET):
        target = tmp_path / "class-factory.js"
        target.write_text(text, encoding="utf-8")
        assert mod.main([str(target)]) == 1
        assert target.read_text(encoding="utf-8") == text  # untouched on refusal


def test_build_script_patches_bridge_before_compiling():
    text = BUILD_SCRIPT.read_text(encoding="utf-8")
    assert "frida-java-bridge@7.1.0" in text  # pin unchanged
    patch_pos = text.find("patch_java_bridge.py")
    compile_pos = text.find('"$COMPILE" -S')
    assert patch_pos != -1, "build_bundles.sh must run patch_java_bridge.py"
    assert compile_pos != -1 and patch_pos < compile_pos, "bridge must be patched before any compile"


def test_every_shipped_bridge_bundle_has_the_array_guard():
    bridge_bundles = [
        p for p in sorted(SCRIPTS.glob("*.js"))
        if "init_frida_java_bridge" in p.read_text(encoding="utf-8")
    ]
    assert len(bridge_bundles) == 15  # 14 src/*.js Java bundles + java_bridge.js
    for bundle in bridge_bundles:
        text = bundle.read_text(encoding="utf-8")
        assert BUNDLE_GUARD in text, f"{bundle.name} was not rebuilt with the array GetFieldID patch"
