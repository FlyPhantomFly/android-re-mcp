"""Every Python file compiles without a SyntaxWarning.

An invalid escape such as "\\$" in a normal string only warns, and the
backslash stays in the value: a fixture then quietly differs from what the
real tool prints.
"""

from __future__ import annotations

import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_python_sources_compile_without_syntax_warnings():
    files = [p for d in ("python/src", "python/tests", "scripts") for p in (ROOT / d).rglob("*.py")
             if "__pycache__" not in p.parts]
    assert files
    offenders = []
    for path in files:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            compile(path.read_text(encoding="utf-8"), str(path), "exec")
        offenders += [f"{path.relative_to(ROOT)}:{w.lineno}: {w.message}"
                      for w in caught if issubclass(w.category, SyntaxWarning)]
    assert not offenders, offenders
