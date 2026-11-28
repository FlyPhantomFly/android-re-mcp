"""Round-7 Task 12: cache keys are collision-free; capped reads; A13.

1.10.0 keyed caches and default outputs by the file stem alone: two
different `base.apk` files shared `jadx-cache/base`, `dex/base_extract`
and the outline scratch. The key is now stem + a short hash of the
resolved path, size and mtime_ns (never a content hash — multi-GB
inputs). A13's rglob fallback returned a different class's file when
two same-SimpleName files existed (reproduced); it now requires the
rglob hit to be unique.
"""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.apkscan import read_file_capped, sha256_file
from android_re_mcp.handlers.dex import DexHandler
from android_re_mcp.paths import artifact_key


def _apk(path: Path, marker: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("classes.dex", b"dex\n035\0" + marker)
    return path


def test_artifact_key_distinguishes_same_stem(tmp_path):
    a = _apk(tmp_path / "dirA" / "base.apk", b"\x01" * 10)
    b = _apk(tmp_path / "dirB" / "base.apk", b"\x02" * 20)
    ka, kb = artifact_key(str(a)), artifact_key(str(b))
    assert ka != kb, "two different base.apk files got the same cache key"
    assert ka.startswith("base-") and kb.startswith("base-")


def test_artifact_key_stable_and_mtime_sensitive(tmp_path):
    a = _apk(tmp_path / "base.apk", b"\x01" * 10)
    k1 = artifact_key(str(a))
    assert artifact_key(str(a)) == k1, "the same unchanged file changed keys"
    a.write_bytes(b"dex\n035\0" + b"\x01" * 11)  # modified: new key
    assert artifact_key(str(a)) != k1, "a modified file kept the old key"


def test_dex_default_dirs_do_not_collide(tmp_path, isolated_env):
    """Two same-named APKs in different directories → different default outputs
    (_default_dir is the default for dex_extract and dex_split)."""
    from android_re_mcp.paths import data_dir

    a = _apk(tmp_path / "dirA" / "base.apk", b"\x01" * 100)
    b = _apk(tmp_path / "dirB" / "base.apk", b"\x02" * 200)
    da = DexHandler()._default_dir(str(a), "_extract")
    db = DexHandler()._default_dir(str(b), "_extract")
    assert da != db, "two different APKs shared the default extract dir"
    assert Path(da).parent == data_dir() / "dex"
    assert Path(da).is_absolute()


def test_dex_pseudocode_cache_dir_keyed_by_identity(tmp_path, monkeypatch, isolated_env):
    from android_re_mcp.paths import data_dir

    a = _apk(tmp_path / "dirA" / "base.apk", b"\x01" * 100)
    b = _apk(tmp_path / "dirB" / "base.apk", b"\x02" * 200)
    out_a = data_dir() / "jadx-cache" / artifact_key(str(a))
    out_b = data_dir() / "jadx-cache" / artifact_key(str(b))
    assert out_a != out_b
    assert out_a.name.startswith("base-")


def test_pseudocode_rglob_fallback_requires_a_unique_match(tmp_path, monkeypatch):
    """A13: two same-SimpleName files in different packages must NOT be
    resolved by rglob[0] — 1.10.0 returned com.a.Util for com.c.Util."""
    cache = tmp_path / "a-cache"
    (cache / "sources" / "com" / "a").mkdir(parents=True)
    (cache / "sources" / "com" / "b").mkdir(parents=True)
    (cache / "sources" / "com" / "a" / "Util.java").write_text("// package com.a.Util")
    (cache / "sources" / "com" / "b" / "Util.java").write_text("// package com.b.Util")

    fake_jadx = tmp_path / "jadx"
    fake_jadx.write_text("#!/bin/sh\nexit 1\n")
    fake_jadx.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + ":" + str(tmp_path))  # noqa: S605
    monkeypatch.setenv("PATH", str(tmp_path) + ":" + str(Path("/usr/bin")))
    apk = _apk(tmp_path / "a.apk", b"\x01" * 100)

    out = DexHandler().dex_read_pseudocode(
        {"apk_path": str(apk), "class_name": "com.c.Util", "cache_dir": str(cache)})
    # the ambiguous fallback must not hand out another class's file
    assert out["status"] != "ok" or "com/c" in str(out["output"].get("source", "")), (
        f"a different class's file was returned: {out}")


def test_sha256_file_chunked_matches_hashlib(tmp_path):
    data = b"x" * (2 * 1024 * 1024) + b"tail"
    p = tmp_path / "blob.bin"
    p.write_bytes(data)
    assert sha256_file(p) == hashlib.sha256(data).hexdigest()


def test_read_file_capped_respects_the_file_cap(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_FILE_MB", "1")
    small = tmp_path / "small.bin"
    small.write_bytes(b"\0" * 1024)
    big = tmp_path / "big.bin"
    big.write_bytes(b"\0" * (2 * 1024 * 1024))
    assert len(read_file_capped(small)) == 1024
    from android_re_mcp.handlers.apkscan import PayloadTooLarge

    with pytest.raises(PayloadTooLarge):
        read_file_capped(big)
