"""Regression tests for the F-01 review finding (2026-12-03).

apk_sign used to report a fabricated ``<stem>_signed.apk`` path; the real
pinned uber-apk-signer 1.3.0 writes ``<stem>-aligned-debugSigned.apk`` plus
an apksigner v4 ``.idsig`` sidecar, and the old code reported ``ok`` with a
path that did not exist. The handler now signs into the private scratch
dir, requires exactly one fresh signed output and reports its real path.

The live tests run the real signer jar (jar-gated); the resolution logic
itself is covered jar-free with a fake ``java`` that mimics the signer's
captured naming (see tests/test_inject_gadget.py for the same pattern).
"""

import os
import stat
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.signing import SigningHandler
from jar_gate import jar_gated

# captured at import time, before the autouse isolated_env points HOME at
# tmp_path — the jar-gated live tests need the real tools dir
from android_re_mcp.paths import tools_dir as _tools_dir_fn
_REAL_TOOLS_DIR = _tools_dir_fn()

_FIXTURE_APK = Path(__file__).parent / "fixtures" / "notesdemo.apk"

_JAVA_OK = _REAL_TOOLS_DIR.joinpath("uber-apk-signer.jar").is_file() and _REAL_TOOLS_DIR.joinpath("dexfile-cli.jar").is_file()
# uber-apk-signer lives at <tools>/signing/uber-apk-signer.jar
_SIGNER_JAR = _REAL_TOOLS_DIR / "signing" / "uber-apk-signer.jar"
_JAVA_BIN = __import__("shutil").which("java") is not None
_SIGNER_OK = _SIGNER_JAR.is_file() and _JAVA_BIN
LIVE_SIGNER = jar_gated(_SIGNER_OK, "uber-apk-signer.jar / java not available")


# ── jar-free tests (fake java emulating the signer's captured naming) ─────

def _signing_env(tmp_path, monkeypatch):
    """A signing config pointing at a fake signer jar and a fake java."""

    keystore = tmp_path / "ks.jks"
    keystore.write_bytes(b"FAKE-KEYSTORE")
    jar = tmp_path / "uber-apk-signer.jar"
    jar.write_bytes(b"FAKE-JAR")  # the jar_path.exists() gate
    config = tmp_path / "config.toml"
    config.write_text(
        '[signing]\n'
        f'jar_path = "{jar}"\n'
        f'keystore_path = "{keystore}"\n'
        'keystore_password = "s3cret"\n'
        'key_alias = "myalias"\n'
        'key_password = "k3ypass"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(config))
    return jar


def _fake_java(tmp_path, behavior):
    """Fake `java` on PATH: emulates uber-apk-signer's --out handling.

    Behaviors: ok (signed output only), ok-idsig (plus the v4 sidecar),
    echo (the output is a copy of the input), silent (exits 0 writing nothing),
    two (two fresh outputs), fail (rc 1).
    Mirrors the naming captured from a real 1.3.0 run:
    '<stem>-aligned-debugSigned.apk' + '<that>.apk.idsig'.
    """
    log = tmp_path / "argv.log"
    java = tmp_path / "java"
    java.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
out=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--out" ]; then out="$a"; fi
  prev="$a"
done
prev=""
for a in "$@"; do
  if [ "$prev" = "--apks" ]; then
    apk="$a"; stem="$(basename "$a" .apk)"; d="$(dirname "$a")"
    [ -n "$out" ] && d="$out"
    case "{behavior}" in
      ok) printf 'freshly-signed-bytes' > "$d/${{stem}}-aligned-debugSigned.apk" ;;
      ok-idsig)
        printf 'freshly-signed-bytes' > "$d/${{stem}}-aligned-debugSigned.apk"
        printf 'fresh-idsig-bytes' > "$d/${{stem}}-aligned-debugSigned.apk.idsig" ;;
      two)
        printf 'a' > "$d/${{stem}}-aligned-debugSigned.apk"
        printf 'b' > "$d/${{stem}}-aligned-debugSigned2.apk" ;;
      echo) cp "$apk" "$d/${{stem}}-aligned-debugSigned.apk" ;;
      silent) : ;;
      fail) echo 'signer failure text' >&2; exit 1 ;;
    esac
  fi
  prev="$a"
done
exit 0
""")
    java.chmod(stat.S_IRWXU)


def _apk(tmp_path, name="app.apk") -> Path:
    apk = tmp_path / name
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", "<manifest/>")
    return apk


def test_apk_sign_reports_existing_path_with_real_naming(tmp_path, monkeypatch):
    """The returned signed_path exists and carries the signer's real name."""
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "ok-idsig")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    apk = _apk(tmp_path)

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    body = out["output"]
    assert out["status"] == "ok", out
    signed = Path(body["signed_path"])
    assert signed.is_file(), f"signed_path does not exist: {body['signed_path']}"
    assert signed.name == "app-aligned-debugSigned.apk"
    assert body["idsig"] and Path(body["idsig"]).is_file()


def test_apk_sign_error_when_signer_writes_nothing(tmp_path, monkeypatch):
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "silent")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    apk = _apk(tmp_path)

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "error"
    assert "0 fresh signed outputs matched" in out["error"]


def test_apk_sign_error_when_two_outputs(tmp_path, monkeypatch):
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "two")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    apk = _apk(tmp_path)

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "error"
    assert "2 fresh signed outputs matched" in out["error"]


def test_apk_sign_error_when_signer_fails(tmp_path, monkeypatch):
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "fail")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    apk = _apk(tmp_path)

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "error"
    assert "signer failure text" in out["error"]


def test_apk_sign_missing_input_is_error(tmp_path, monkeypatch):
    _signing_env(tmp_path, monkeypatch)
    out = SigningHandler().apk_sign({"apk_path": str(tmp_path / "nope.apk")})
    assert out["status"] == "error"
    assert "nope.apk" in out["error"]


def test_apk_sign_leaves_nothing_beside_the_input(tmp_path, monkeypatch):
    """The signer's output lands in the private scratch dir, not beside
    the APK (F-07's lesson applied to the signing flow)."""
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "ok-idsig")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    apk = _apk(tmp_path)

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "ok"
    signed = Path(out["output"]["signed_path"])
    assert signed.parent != apk.parent
    assert list(apk.parent.glob("*signed*")) == [], "signer wrote beside the input"


def test_apk_sign_stale_output_from_an_earlier_run_is_not_reused(tmp_path, monkeypatch):
    """R8-4 again: a stale file sitting in the signing dir from a failed
    earlier run must not count as this run's output."""
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "silent")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    apk = _apk(tmp_path)

    from android_re_mcp.paths import artifact_key, scratch_dir
    stale_dir = scratch_dir("signing", artifact_key(str(apk)))
    stale_dir.mkdir(parents=True, exist_ok=True)
    stale = stale_dir / "app-aligned-debugSigned.apk"
    stale.write_bytes(b"stale bytes from an earlier failed run")

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "error"
    assert "0 fresh signed outputs matched" in out["error"]
    assert "(1 pre-existing file(s) not counted)" in out["error"]


def _distinct_apks(tmp_path):
    """Two different APKs with the same file name in different folders."""
    paths = []
    for folder, marker in (("a", "first"), ("b", "second-and-longer")):
        d = tmp_path / folder
        d.mkdir()
        apk = d / "base.apk"
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("AndroidManifest.xml", f"<manifest app='{marker}'/>")
        paths.append(apk)
    return paths


def _entries(apk: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(apk) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


def test_apk_sign_same_named_inputs_do_not_overwrite_each_other(tmp_path, monkeypatch):
    """pass-2 F-26: every input signed into one shared dir, so a/base.apk and
    b/base.apk got the same signed_path and the second run replaced the first
    result's file."""
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "echo")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    first, second = _distinct_apks(tmp_path)

    r1 = SigningHandler().apk_sign({"apk_path": str(first)})
    r2 = SigningHandler().apk_sign({"apk_path": str(second)})
    assert r1["status"] == "ok" and r2["status"] == "ok", (r1, r2)
    p1, p2 = Path(r1["output"]["signed_path"]), Path(r2["output"]["signed_path"])
    assert p1 != p2
    # the signer is handed a 16 KB-aligned copy (GAP-23), so compare entries, not archive bytes
    assert _entries(p1) == _entries(first)
    assert _entries(p2) == _entries(second)
    assert _entries(first) != _entries(second)


def test_apk_sign_same_input_twice_still_signs(tmp_path, monkeypatch):
    """A rerun overwrites its own previous output; that overwrite is fresh, not stale."""
    _signing_env(tmp_path, monkeypatch)
    _fake_java(tmp_path, "echo")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    apk = _apk(tmp_path)

    r1 = SigningHandler().apk_sign({"apk_path": str(apk)})
    r2 = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert r1["status"] == "ok" and r2["status"] == "ok", (r1, r2)
    assert r1["output"]["signed_path"] == r2["output"]["signed_path"]


# ── live tests against the real pinned uber-apk-signer 1.3.0 ──────────────

def _live_signing_env(monkeypatch):
    """Point [signing] at the real tools dir for the live tests."""

    cfg = Path(os.environ.get("TMPDIR", "/tmp")) / f"apksign-live-{os.getpid()}.toml"
    cfg.write_text(f'[signing]\njar_path = "{_SIGNER_JAR}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(cfg))
    return cfg


@pytest.fixture()
def _live_tools_path(monkeypatch):
    """Keep java reachable under the isolated test env."""
    monkeypatch.setenv("PATH", os.environ["PATH"])


# no @LIVE_SIGNER here: the unit tests above already cover the logic with
# the fake signer; the live tests run the real pinned jar.

def test_live_apk_sign_real_naming_and_idsig(monkeypatch, tmp_path):
    if not _SIGNER_OK:
        pytest.skip("uber-apk-signer.jar / java not available")
    cfg = _live_signing_env(monkeypatch)
    work = tmp_path / "live"
    work.mkdir()
    apk = work / "notesdemo.apk"
    apk.write_bytes(_FIXTURE_APK.read_bytes())

    handler = SigningHandler()
    out = handler.apk_sign({"apk_path": str(apk)})
    try:
        body = out["output"]
        assert out["status"] == "ok", out
        signed = Path(body["signed_path"])
        assert signed.is_file(), f"signed_path does not exist: {body}"
        assert signed.name == "notesdemo-aligned-debugSigned.apk", body
        idsig = body.get("idsig")
        assert idsig and Path(idsig).is_file(), body
    finally:
        cfg.unlink(missing_ok=True)


def test_live_apk_sign_already_aligned_input(monkeypatch, tmp_path):
    """An input whose name already contains '-aligned' still resolves."""
    if not _SIGNER_OK:
        pytest.skip("uber-apk-signer.jar / java not available")
    cfg = _live_signing_env(monkeypatch)
    work = tmp_path / "live2"
    work.mkdir()
    apk = work / "notesdemo-aligned.apk"
    apk.write_bytes(_FIXTURE_APK.read_bytes())

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    try:
        body = out["output"]
        assert out["status"] == "ok", out
        signed = Path(body["signed_path"])
        assert signed.is_file(), body
        # real naming captured from a 1.3.0 run on this host
        assert signed.name == "notesdemo-aligned-aligned-debugSigned.apk", body
    finally:
        cfg.unlink(missing_ok=True)
