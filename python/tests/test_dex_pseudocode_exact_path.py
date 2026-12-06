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
printf '// jadx output for %s\nclass X {}\n' "$cls" > "$out/sources/$path.java"
case "$cls" in
  *'$$'*) : ;;
  *'$'*)
    outer=$(echo "$cls" | sed 's/\\$[^\\$]*$//')
    opath=$(echo "$outer" | tr . /)
    mkdir -p "$out/sources/$(dirname "$opath")"
    printf '// jadx output for %s\nclass X { class b {} }\n' "$outer" > "$out/sources/$opath.java"
    ;;
esac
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


def test_an_inner_class_reads_from_the_outer_file_jadx_wrote(tmp_path, monkeypatch):
    """F-55: jadx --single-class com.x.a$b writes the OUTER file
    sources/com/x/a.java (the inner class lives inside it); the handler used to
    look only for sources/com/x/a$b.java and reported 'no source' although the
    output was there."""
    apk = _setup(tmp_path, monkeypatch)
    cache = tmp_path / "cache"
    out = _read(apk, "com.x.a$b", cache)
    assert out["status"] == "ok", out
    assert out["output"]["source"].endswith("com/x/a.java")


def test_a_cached_inner_class_read_hits_the_cache_not_jadx_again(tmp_path, monkeypatch):
    apk = _setup(tmp_path, monkeypatch)
    cache = tmp_path / "cache"
    # pre-seed the cache the way a real jadx run leaves it: the OUTER file
    outer = cache / "sources" / "com" / "x" / "a.java"
    outer.parent.mkdir(parents=True)
    outer.write_text("package com.x;\npublic class a {\n  public static class b {\n"
                     "    public int g() { return 2; }\n  }\n}\n")
    out = _read(apk, "com.x.a$b", cache)
    assert out["status"] == "ok", out
    assert out["output"]["source"] == str(outer)
    assert "class b" in out["output"]["code"]


def test_a_jadx_failure_on_an_absent_inner_class_is_still_an_error(tmp_path, monkeypatch):
    apk = _setup(tmp_path, monkeypatch)
    (tmp_path / "bin" / "jadx").write_text("#!/bin/sh\nexit 1\n")
    missing = _read(apk, "com.nothere.Z9$in", tmp_path / "cache2")
    assert missing["status"] == "error" and "jadx failed" in missing["error"]


def test_an_outer_file_without_the_inner_name_is_not_taken_for_it(tmp_path, monkeypatch):
    """F-69: the outer file only stands in for a$zq when it mentions zq. Here the cached and the freshly
    written outer file both lack it (the fake writes `class b {}` and a separate a$zq.java), so the
    handler must fall through to the file named for the class instead of answering with the outer one."""
    apk = _setup(tmp_path, monkeypatch)
    cache = tmp_path / "cache"
    outer = cache / "sources" / "com" / "x" / "a.java"
    outer.parent.mkdir(parents=True)
    outer.write_text("package com.x;\npublic class a {\n  public int f() { return 1; }\n}\n")
    out = _read(apk, "com.x.a$zq", cache)
    assert out["status"] == "ok", out
    assert out["output"]["source"].endswith("a$zq.java"), out["output"]["source"]


def test_mentions_inner_checks_the_simple_name_and_tolerates_an_unreadable_file(tmp_path):
    f = tmp_path / "a.java"
    f.write_text("class a { class Inner {} }")
    assert DexHandler._mentions_inner(f, "com.x.a$Inner")
    assert not DexHandler._mentions_inner(f, "com.x.a$Other")
    assert not DexHandler._mentions_inner(tmp_path, "com.x.a$Inner")  # a directory raises OSError on read
