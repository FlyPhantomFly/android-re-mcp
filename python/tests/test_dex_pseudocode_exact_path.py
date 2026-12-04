"""pass-2 F-30: dex_read_pseudocode finds the class jadx just wrote even when another package caches the same simple name.

After ``jadx --single-class`` the handler looked the result up with ``rglob("<Simple>.java")`` and discarded it unless
exactly one file matched, so ``com.x.a`` failed on first read whenever ``com.y.a`` was already cached (and succeeded on
retry, from the cache). Obfuscated apps put an ``a.java`` in many packages.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from android_re_mcp.handlers.dex import DexHandler

FAKE_JADX = """\
#!/bin/sh
# honours --single-class <cls> -d <out>; writes <out>/sources/<pkg path>/<Simple>.java
cls=""; out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --single-class) cls="$2"; shift 2;;
    -d) out="$2"; shift 2;;
    *) shift;;
  esac
done
path=$(echo "$cls" | tr . /)
mkdir -p "$out/sources/$(dirname "$path")"
printf '// jadx output for %s\\nclass X {}\\n' "$cls" > "$out/sources/$path.java"
exit ${FAKE_JADX_RC:-0}
"""


def _setup(tmp_path, monkeypatch) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    jadx = bindir / "jadx"
    jadx.write_text(FAKE_JADX)
    jadx.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir) + ":/usr/bin:/bin")
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"dex\n035\0" + b"\x01" * 50)
    return apk


def _read(apk: Path, cls: str, cache: Path) -> dict:
    return DexHandler().dex_read_pseudocode({"apk_path": str(apk), "class_name": cls, "cache_dir": str(cache)})


def test_first_read_works_when_another_package_caches_the_same_simple_name(tmp_path, monkeypatch):
    apk = _setup(tmp_path, monkeypatch)
    cache = tmp_path / "cache"
    first = _read(apk, "com.y.a", cache)
    assert first["status"] == "ok", first
    second = _read(apk, "com.x.a", cache)  # the cache now holds com/y/a.java
    assert second["status"] == "ok", second
    assert second["output"]["source"].endswith("com/x/a.java")
    assert "com.x.a" in second["output"]["code"]
    third = _read(apk, "com.x.a", cache)  # and from the cache
    assert third["status"] == "ok" and third["output"]["source"] == second["output"]["source"]


def test_several_cached_classes_with_the_same_simple_name_do_not_confuse_a_new_read(tmp_path, monkeypatch):
    apk = _setup(tmp_path, monkeypatch)
    cache = tmp_path / "cache"
    for pkg in ("com.a", "com.b", "com.c"):
        assert _read(apk, f"{pkg}.a", cache)["status"] == "ok"
    out = _read(apk, "com.d.a", cache)
    assert out["status"] == "ok", out
    assert out["output"]["source"].endswith("com/d/a.java")
    assert "com.d.a" in out["output"]["code"]


def test_a_non_zero_jadx_exit_that_still_wrote_the_class_is_not_an_error(tmp_path, monkeypatch):
    apk = _setup(tmp_path, monkeypatch)
    monkeypatch.setenv("FAKE_JADX_RC", "1")  # jadx exits 1 when some other class failed to decompile
    out = _read(apk, "com.x.Real", tmp_path / "cache")
    assert out["status"] == "ok", out


def test_jadx_that_writes_nothing_is_still_reported(tmp_path, monkeypatch):
    apk = _setup(tmp_path, monkeypatch)
    (tmp_path / "bin" / "jadx").write_text("#!/bin/sh\necho boom >&2\nexit 2\n")
    out = _read(apk, "com.x.Missing", tmp_path / "cache")
    assert out["status"] == "error" and "jadx failed" in out["error"]
