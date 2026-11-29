"""Round-7 Task 9a: inject_gadget's sign step is honest and keystore-aware.

1.10.0 searched the signer's output with a lowercase glob that never
matched uber-apk-signer's '<stem>-aligned-debugSigned.apk' (capital S),
then reported signed: true with an adb install command for a file that
did not exist (reproduced). The sign command also ignored the
configured keystore. Both fixed: the command comes from signing's
sign_command (the same one apk_sign uses), and signed becomes true
only when exactly one case-insensitive match exists and is moved to
final_apk.
"""

from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.patcher import PatcherHandler


@pytest.fixture()
def gadget_env(tmp_path, monkeypatch):
    """Fake apktool (decode+build), a fake java (canned signer behavior),
    a minimal APK and a fake gadget .so."""
    argv_log = tmp_path / "argv.log"

    apktool = tmp_path / "apktool"
    apktool.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {argv_log}; done
if [ "$1" = "d" ]; then mkdir -p "$4"; fi
if [ "$1" = "b" ]; then mkdir -p "$(dirname "$4")"; touch "$4"; fi
exit 0
""")
    apktool.chmod(stat.S_IRWXU)

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", "<manifest/>")
    gadget = tmp_path / "gadget.so"
    gadget.write_bytes(b"\x7fELF-gadget")

    keystore = tmp_path / "ks.jks"
    keystore.write_bytes(b"FAKE-KEYSTORE")
    jar = tmp_path / "uber-apk-signer.jar"
    jar.write_bytes(b"FAKE-JAR")  # the sign gate checks jar_path.exists()
    config = tmp_path / "config.toml"
    config.write_text(
        '[signing]\n'
        f'jar_path = "{jar}"\n'
        f'keystore_path = "{keystore}"\n'
        'keystore_password = "s3cret"\n'
        'key_alias = "myalias"\n'
        'key_password = "k3ypass"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(config))
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    return {"tmp": tmp_path, "argv_log": argv_log, "apk": apk, "gadget": gadget}


def _fake_java(tmp_path, behavior):
    """behavior: 'ok' creates the -aligned-debugSigned.apk; others are canned.
    Every variant logs its argv first (the keystore assertion reads it)."""
    java = tmp_path / "java"
    log = tmp_path / "argv.log"
    if behavior == "ok":
        java.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
prev=""
for a in "$@"; do
  if [ "$prev" = "--apks" ]; then stem="$(basename "$a" .apk)"; touch "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk"; fi
  prev="$a"
done
exit 0
""")
    elif behavior == "silent":  # exits 0 creating nothing
        java.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
exit 0
""")
    elif behavior == "two":
        java.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
prev=""
for a in "$@"; do
  if [ "$prev" = "--apks" ]; then stem="$(basename "$a" .apk)"; touch "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk" "$(dirname "$a")/${{stem}}-aligned-debugSigned2.apk"; fi
  prev="$a"
done
exit 0
""")
    elif behavior == "fail":
        java.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
echo 'signer failure text' >&2
exit 1
""")
    else:
        raise ValueError(behavior)
    java.chmod(stat.S_IRWXU)


def _run(env, **extra):
    out = PatcherHandler().inject_gadget(
        {"apk_path": str(env["apk"]), "gadget_path": str(env["gadget"]), **extra})
    return out


def test_signed_when_exactly_one_output_exists(gadget_env):
    env = gadget_env
    _fake_java(env["tmp"], "ok")
    out = _run(env)
    body = out["output"]
    assert body["signed"] is True
    final = Path(body["signed_apk"])
    assert final.exists(), "the signed file was not moved to final_apk"
    assert body["install_command"] == f"adb install -r {final}"


def test_silent_signer_is_not_reported_signed(gadget_env):
    env = gadget_env
    _fake_java(env["tmp"], "silent")
    out = _run(env)
    body = out["output"]
    assert body["signed"] is False
    assert body["signed_apk"] is None and body["install_command"] is None
    assert "0 signed outputs matched" in body["sign_error"]


def test_two_matches_are_not_signed(gadget_env):
    env = gadget_env
    _fake_java(env["tmp"], "two")
    out = _run(env)
    body = out["output"]
    assert body["signed"] is False
    assert "2 signed outputs matched" in body["sign_error"]


def test_failing_signer_carries_the_output(gadget_env):
    env = gadget_env
    _fake_java(env["tmp"], "fail")
    out = _run(env)
    body = out["output"]
    assert body["signed"] is False
    assert "signer failure text" in body["sign_error"]


def test_sign_command_carries_the_configured_keystore(gadget_env):
    env = gadget_env
    _fake_java(env["tmp"], "ok")
    env["argv_log"].write_text("")
    _run(env)
    argv = env["argv_log"].read_text().splitlines()
    assert "--ks" in argv and "--ksPass" in argv and "--ksAlias" in argv and "--ksKeyPass" in argv
    assert "s3cret" in argv and "myalias" in argv and "k3ypass" in argv, (
        f"the configured keystore did not reach the signer: {argv}")
