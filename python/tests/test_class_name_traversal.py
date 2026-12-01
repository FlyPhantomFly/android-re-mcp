"""Round-7 Task 2: class names are validated before they become paths.

`.tmp.x.Secret` became `/tmp/x/Secret` through
`class_name.replace(".", "/")` and `Path(base) / "/abs/path"` replaces
the base — the guard never looked at class_name, so a read could leak
an arbitrary file and a patch could modify outside
ANDROID_RE_MCP_ALLOWED_DIRS (both reproduced before the fix). Jar-free
where possible: a fake jadx keeps dex_read_pseudocode hermetic.
"""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers.dex import DexHandler
from android_re_mcp.handlers.patcher import PatcherHandler


def refused(tool, args):
    with pytest.raises(guard.GuardError):
        guard.validate(tool, args)


# ── guard level ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", ["com.example.Foo", "a.b.C$D", "a.a", "a.1.b",
                                  "com.exämple.Føø", "_Z", "a" * 200])
def test_guard_accepts_dotted_class_names(name):
    # dotted names are required; the smali form Lcom/example/Foo; is not accepted
    guard.check_class_name(name)


@pytest.mark.parametrize("name", [".tmp.out.Secret", ".Secret", "Foo.", "a..b", "..",
                                  "../etc/passwd", "com/example/Foo", "Lcom/example/Foo;",
                                  "com\\example\\Foo", "a\x00b", "", " ", "a b.C"])
def test_guard_refuses_traversal_class_names(name):
    with pytest.raises(guard.GuardError):
        guard.check_class_name(name)


@pytest.mark.parametrize("tool,args", [
    ("dex_read_pseudocode", {"apk_path": "/x/a.apk", "class_name": ".tmp.out.Secret"}),
    ("dex_read_class_outline", {"dex_path": "/x/a.dex", "class_name": ".tmp.out.Secret"}),
    ("smali_patch", {"smali_dir": "/x/smali", "class_name": ".tmp.out.Victim",
                     "search": "a", "replace": "b"}),
])
def test_guard_validates_class_name_for_every_consumer(tool, args):
    refused(tool, args)


# ── handler level: the reproduction must be refused everywhere ───────────

@pytest.fixture()
def traversal_env(tmp_path, monkeypatch):
    """Fake jadx (exit 1), files to steal OUTSIDE the allowed folder,
    and ANDROID_RE_MCP_ALLOWED_DIRS limiting the server to tmp_path.

    The outside directory is a SIBLING of the allowed dir under
    tmp_path (round 10: it lived under a hard-coded /home/<user> path,
    which cannot be created on a CI runner — the fixture now writes
    only inside the test sandbox). The crafted traversal names are
    derived from that absolute path at runtime, so `.replace('.', '/')`
    still lands on the outside directory.
    """
    outside_root = tmp_path / "outside"
    outside_root.mkdir(parents=True, exist_ok=True)
    secret = outside_root / "Secret.java"
    victim = outside_root / "Victim.smali"
    secret.write_text("# SECRET JAVA SOURCE\n")
    victim.write_text(".class public LVictim;\n")
    victim_bak = Path(str(victim) + ".bak")
    if victim_bak.exists():
        victim_bak.unlink()

    fake_jadx = tmp_path / "jadx"
    fake_jadx.write_text("#!/bin/sh\nexit 1\n")
    fake_jadx.chmod(0o755)
    allowed = tmp_path / "allowed"
    allowed.mkdir(exist_ok=True)
    apk = allowed / "fake.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"dex\n035\0" + b"\x01" * 100)
    (allowed / "smali").mkdir(exist_ok=True)

    monkeypatch.setenv("ANDROID_RE_MCP_ALLOWED_DIRS", str(allowed))
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    dotted_outside = str(outside_root).replace("/", ".")
    return {"secret": secret, "victim": victim, "victim_bak": victim_bak,
            "allowed": allowed, "apk": apk,
            "traversal_secret": dotted_outside + ".Secret",
            "traversal_victim": dotted_outside + ".Victim"}


def test_dex_read_pseudocode_refuses_and_leaks_nothing(traversal_env):
    env = traversal_env
    before = env["secret"].read_bytes()
    out = DexHandler().dex_read_pseudocode(
        {"apk_path": str(env["apk"]), "class_name": env["traversal_secret"]})
    assert out["status"] == "error"
    assert "dotted Java class name" in out["error"]
    assert env["secret"].read_bytes() == before, "the secret file was touched"
    assert "SECRET JAVA SOURCE" not in str(out)


def test_dex_read_class_outline_refuses(traversal_env):
    env = traversal_env
    out = DexHandler().dex_read_class_outline(
        {"dex_path": "/nonexistent/x.dex", "class_name": env["traversal_secret"]})
    # the jar gate may answer first in this sandbox (missing_tool); what
    # must hold is that the traversal name never proceeds to a read
    assert out["status"] in ("error", "missing_tool")
    if out["status"] == "error":
        assert "dotted Java class name" in out["error"]
    assert "SECRET" not in str(out)


def test_smali_patch_refuses_and_writes_nothing(traversal_env):
    env = traversal_env
    before = env["victim"].read_bytes()
    out = PatcherHandler().smali_patch(
        {"smali_dir": str(env["allowed"] / "smali"), "class_name": env["traversal_victim"],
         "search": "LVictim;", "replace": "LPWNED;"})
    assert out["status"] == "error"
    assert "dotted Java class name" in out["error"]
    assert env["victim"].read_bytes() == before, "Victim.smali was modified"
    assert not env["victim_bak"].exists(), "a .bak was created outside the allowed dir"


def test_symlinked_escape_inside_cache_is_refused(traversal_env, tmp_path, monkeypatch):
    """Defense in depth: a symlink inside the cache dir pointing outside."""
    env = traversal_env
    fake_jadx = tmp_path / "jadx_ok"
    fake_jadx.write_text("#!/bin/sh\nexit 0\n")  # pretends success; the cache must provide the file
    fake_jadx.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])

    cache = tmp_path / "cache"
    (cache / "sources").mkdir(parents=True)
    os.symlink(env["secret"], cache / "sources" / "Secret.java")

    out = DexHandler().dex_read_pseudocode(
        {"apk_path": str(env["apk"]), "class_name": "Secret",
         "cache_dir": str(cache)})
    assert out["status"] == "error"
    assert "resolves outside" in out["error"]
    assert "SECRET JAVA SOURCE" not in str(out)


def test_smali_patch_still_works_with_legitimate_names(traversal_env):
    env = traversal_env
    base = env["allowed"] / "smali" / "com" / "example"
    base.mkdir(parents=True, exist_ok=True)
    (base / "Foo.smali").write_text(
        ".class public Lcom/example/Foo;\n\n"
        ".method public getX()I\n    .locals 1\n    const/4 v0, 42\n    return v0\n.end method\n")
    out = PatcherHandler().smali_patch(
        {"smali_dir": str(env["allowed"] / "smali"), "class_name": "com.example.Foo",
         "search": "42", "replace": "43"})
    assert out["status"] == "ok"
    assert "43" in (base / "Foo.smali").read_text()
