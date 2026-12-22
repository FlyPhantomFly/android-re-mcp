"""pass-2 F-29, F-38: nothing the project ships or documents uses a Frida API or CLI flag that Frida 17 removed.

Probed live on 2026-12-04 against frida 17.30.2 and frida-tools 14.13.2 (a spawned local process, ``typeof`` of each
name): ``Module.findExportByName``, ``getExportByName``, ``findBaseAddress``, ``getBaseAddress``, ``enumerateExports``,
``enumerateImports``, ``enumerateSymbols``, ``enumerateRanges`` and ``ensureInitialized`` are all ``undefined``, and so is
every ``Memory.read*`` and ``Memory.write*`` (the NativePointer instance methods remain). ``Module.getGlobalExportByName``,
``Module.findGlobalExportByName`` and the per-module instance methods exist. ``frida --help`` lists ``--pause`` only.

The rasp_bypass templates, the script catalogue's usage strings, the raw JS sources and the knowledge docs all handed out
``Module.findExportByName("libc.so", ...)`` or ``--no-pause``, so the first command or script an agent copied failed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "android_re_mcp"
ROOT = Path(__file__).resolve().parents[2]

REMOVED_API = re.compile(
    r"\bModule\.(?:findExportByName|getExportByName|findBaseAddress|getBaseAddress|enumerateExports|"
    r"enumerateImports|enumerateSymbols|enumerateRanges|ensureInitialized)\s*\("
    r"|\bMemory\.(?:read|write)[A-Za-z0-9]+\s*\("
)
REMOVED_FLAG = re.compile(r"--no-pause\b")

SUFFIXES = {".py", ".js", ".md", ".sh"}


def _targets() -> list[Path]:
    files = {p for p in SRC.rglob("*") if p.is_file() and p.suffix in SUFFIXES}
    for extra in (ROOT / "README.md", ROOT / "TOOLS.md", ROOT / "python" / "README.md", ROOT / "AGENTS.md"):
        if extra.is_file():
            files.add(extra)
    for folder in ("docs", ".agents", ".opencode"):
        base = ROOT / folder
        if base.is_dir():
            files.update(p for p in base.rglob("*.md"))
    return sorted(files)


def _hits(pattern: re.Pattern) -> list[str]:
    found = []
    for path in _targets():
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if pattern.search(line):
                found.append(f"{path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}:{number}: {line.strip()[:110]}")
    return found


def test_the_scan_sees_the_shipped_scripts_templates_and_docs():
    names = {p.name for p in _targets()}
    assert {"rasp.py", "index.py", "storage_monitor.js", "bypass-frida.md", "detection-patterns.md"} <= names
    assert sum(1 for p in _targets() if p.suffix == ".js") >= 15


def test_no_shipped_script_or_doc_calls_a_removed_frida_api():
    assert _hits(REMOVED_API) == []


def test_no_shipped_usage_line_or_doc_passes_a_removed_frida_flag():
    assert _hits(REMOVED_FLAG) == []


@pytest.mark.parametrize("line, removed", [
    ('Interceptor.attach(Module.findExportByName("libc.so", "fopen"), {', True),
    ('var a = Module.getExportByName(null, "open");', True),
    ('Module.enumerateExports ("libc.so")', True),
    ("var s = Memory.readUtf8String(args[0]);", True),
    ("Memory.writeU8(p, 1);", True),
    ('Interceptor.attach(Process.getModuleByName("libc.so").getExportByName("fopen"), {', False),
    ('let address = module.findExportByName(name);', False),
    ('Module.getGlobalExportByName("fopen")', False),
    ('Module.findGlobalExportByName("fopen")', False),
    ("var s = args[0].readUtf8String();", False),
    ('var buf = Memory.allocUtf8String("x");', False),
    ("typeof Module.getGlobalExportByName === 'function' ? a : Module.findExportByName;", False),
])
def test_the_scan_pattern_flags_only_the_removed_forms(line, removed):
    assert bool(REMOVED_API.search(line)) is removed


@pytest.mark.parametrize("line, removed", [
    ("frida -U -f <package> -l a.js --no-pause", True),
    ("frida -U -f <package> -l a.js", False),
    ("frida -U -f <package> -l a.js --pause", False),
])
def test_the_flag_pattern(line, removed):
    assert bool(REMOVED_FLAG.search(line)) is removed


def test_rasp_templates_and_the_catalogue_carry_the_working_forms():
    from android_re_mcp.frida_scripts.index import SCRIPT_CATALOGUE
    from android_re_mcp.handlers import rasp

    templates = [script for per in rasp._BYPASS_SCRIPTS.values() for script in per.values()]
    fopen_hooks = [t for t in templates if "fopen" in t]
    assert len(fopen_hooks) == 3, "the three rasp templates that hook fopen were not found"
    assert all('Process.getModuleByName("libc.so").getExportByName("fopen")' in t for t in fopen_hooks)
    assert SCRIPT_CATALOGUE and all("--no-pause" not in meta.get("usage", "") for meta in SCRIPT_CATALOGUE)
