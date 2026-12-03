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

from android_re_mcp.paths import tools_dir as _tools_dir_fn
from android_re_mcp.handlers.patcher import PatcherHandler
from jar_gate import jar_gated

# captured at import time, before the autouse isolated_env points HOME at
# tmp_path — the jar-gated assemble test needs the real tools dir
_REAL_TOOLS_DIR = _tools_dir_fn()
JAR_OK = _REAL_TOOLS_DIR.joinpath("dexfile-cli.jar").is_file()
_ASSEMBLE = jar_gated(JAR_OK, "dexfile-cli.jar not available")


@pytest.fixture()
def gadget_env(tmp_path, monkeypatch):
    """Fake apktool (decode+build), a fake java (canned signer behavior),
    a minimal APK and a fake gadget .so."""
    argv_log = tmp_path / "argv.log"

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", "<manifest/>")
    gadget = tmp_path / "gadget.so"
    gadget.write_bytes(b"\x7fELF-gadget")

    # the pinned-apktool resolver fake: the handlers run `java -jar
    # <tools>/apktool.jar`, and the fake java above emulates that jar
    apktool_jar = tmp_path / "apktool.jar"
    apktool_jar.write_bytes(b"PK fake apktool jar")
    import android_re_mcp.handlers.apktoolbin as apktoolbin

    monkeypatch.setattr(
        apktoolbin, "resolve_apktool",
        lambda *a, _jar=str(apktool_jar), **k: (["java", "-jar", _jar], "2.12.1"))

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


_APKTOOL_EMULATION = """\
jar=""; stage=0; verb=""; out=""; prev=""
for a in "$@"; do
  if [ "$stage" = "0" ] && [ "$prev" = "-jar" ]; then jar="$a"; stage=1; prev="$a"; continue; fi
  if [ "$stage" = "1" ] && [ -z "$verb" ]; then verb="$a"; prev="$a"; continue; fi
  if [ "$stage" = "1" ] && [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
case "$jar" in
  *apktool.jar)
    if [ "$verb" = "d" ]; then
      mkdir -p "$out"
      printf '<?xml version="1.0" encoding="utf-8"?>\\n<manifest package="com.example.app"\\n    xmlns:android="http://schemas.android.com/apk/res/android">\\n  <application android:name=".MyApp"/>\\n</manifest>\\n' > "$out/AndroidManifest.xml"
      mkdir -p "$out/smali/com/example/app"
      printf '.class public Lcom/example/app/MyApp;\\n.super Landroid/app/Application;\\n' > "$out/smali/com/example/app/MyApp.smali"
    fi
    if [ "$verb" = "b" ]; then mkdir -p "$(dirname "$out")"; touch "$out"; fi
    ;;
esac
"""


def _fake_java(tmp_path, behavior):
    """Fake `java` on PATH: logs every argv, emulates the pinned apktool jar
    (decode/build — the resolver's invocation shape is java -jar apktool.jar)
    and the uber-apk-signer jar per *behavior* (ok / ok-idsig / silent / two
    / fail). Every variant logs first (the keystore assertion reads it)."""
    java = tmp_path / "java"
    log = tmp_path / "argv.log"
    java.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
{_APKTOOL_EMULATION}
prev=""
for a in "$@"; do
  if [ "$prev" = "--apks" ]; then
    stem="$(basename "$a" .apk)"
    case "{behavior}" in
      ok) printf 'freshly-signed-bytes' > "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk" ;;
      ok-idsig)
        printf 'freshly-signed-bytes' > "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk"
        printf 'fresh-idsig-bytes' > "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk.idsig" ;;
      two)
        touch "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk" "$(dirname "$a")/${{stem}}-aligned-debugSigned2.apk" ;;
      silent) : ;;
      fail) echo 'signer failure text' >&2; exit 1 ;;
    esac
  fi
  prev="$a"
done
exit 0
""")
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
    assert "0 fresh signed outputs matched" in body["sign_error"]


def test_two_matches_are_not_signed(gadget_env):
    env = gadget_env
    _fake_java(env["tmp"], "two")
    out = _run(env)
    body = out["output"]
    assert body["signed"] is False
    assert "2 fresh signed outputs matched" in body["sign_error"]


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


# ── R7-9b: the target class + the <clinit> insertion ─────────────────────

_MANIFEST_NAMED = """<?xml version="1.0"?>
<manifest package="com.example.app" xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:name=".MyApp"/>
</manifest>"""

_MANIFEST_LAUNCHER = """<?xml version="1.0"?>
<manifest package="com.example.app" xmlns:android="http://schemas.android.com/apk/res/android">
  <application>
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>"""

_MANIFEST_NO_TARGET = """<?xml version="1.0"?>
<manifest package="com.example.app" xmlns:android="http://schemas.android.com/apk/res/android">
  <application/>
</manifest>"""


def _write_decoded(tmp_path, manifest_body, smali_files):
    work_dir = tmp_path / "decode"
    (work_dir / "smali").mkdir(parents=True, exist_ok=True)
    (work_dir / "AndroidManifest.xml").write_text(manifest_body)
    for rel, content in smali_files.items():
        f = work_dir / "smali" / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(content)
    return work_dir


def test_named_application_class_receives_the_load(tmp_path):
    work_dir = _write_decoded(tmp_path, _MANIFEST_NAMED, {
        "com/example/app/MyApp.smali": ".class public Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n"})
    target = PatcherHandler()._inject_loadlibrary(work_dir)
    assert target is not None and target.endswith("MyApp.smali"), target
    content = Path(target).read_text()
    assert ".method static constructor <clinit>()V" in content
    assert ".locals 1" in content
    assert 'const-string v0, "gadget"' in content
    assert "return-void" in content


def test_launcher_activity_is_the_fallback_target(tmp_path):
    work_dir = _write_decoded(tmp_path, _MANIFEST_LAUNCHER, {
        "com/example/app/MainActivity.smali":
            ".class public Lcom/example/app/MainActivity;\n.super Landroid/app/Activity;\n"})
    target = PatcherHandler()._inject_loadlibrary(work_dir)
    assert target is not None and target.endswith("MainActivity.smali"), target


def test_existing_clinit_locals_bumped_and_code_inserted_after(tmp_path):
    body = (".class public Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n\n"
            ".method static constructor <clinit>()V\n"
            "    .locals 0\n"
            "    return-void\n"
            ".end method\n")
    work_dir = _write_decoded(tmp_path, _MANIFEST_NAMED,
                              {"com/example/app/MyApp.smali": body})
    target = PatcherHandler()._inject_loadlibrary(work_dir)
    content = Path(target).read_text()
    assert ".locals 1" in content, "the register was not made available"
    lines = content.splitlines()
    locals_i = next(i for i, l in enumerate(lines) if ".locals 1" in l)
    assert 'const-string v0, "gadget"' in lines[locals_i + 1], "the load code must follow .locals"
    assert lines[-1].strip() == ".end method"


def test_clinit_with_registers_directive(tmp_path):
    body = (".class public Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n\n"
            ".method static constructor <clinit>()V\n"
            "    .registers 2\n"
            "    return-void\n"
            ".end method\n")
    work_dir = _write_decoded(tmp_path, _MANIFEST_NAMED,
                              {"com/example/app/MyApp.smali": body})
    target = PatcherHandler()._inject_loadlibrary(work_dir)
    content = Path(target).read_text()
    assert ".registers 2" in content
    assert ".locals" not in content, "a .registers method must not gain a .locals line"
    lines = content.splitlines()
    reg_i = next(i for i, l in enumerate(lines) if ".registers 2" in l)
    assert 'const-string v0, "gadget"' in lines[reg_i + 1]


def test_no_resolvable_target_is_an_error_not_ok(tmp_path):
    work_dir = _write_decoded(tmp_path, _MANIFEST_NO_TARGET, {
        "com/example/app/SomeClass.smali": ".class public Lcom/example/app/SomeClass;\n.super Ljava/lang/Object;\n"})
    assert PatcherHandler()._inject_loadlibrary(work_dir) is None


def test_abi_alias_writes_the_real_directory(gadget_env):
    """`arm64`/`arm` are accepted guard aliases, but the APK directory names
    are only the four real Android ABIs — the alias must normalize before
    the gadget lands in lib/<abi>/."""
    env = gadget_env
    _fake_java(env["tmp"], "ok")
    out = _run(env, abi="arm64")
    assert out["status"] == "ok", out
    work_dir = env["apk"].parent / "app_gadget_work"
    assert (work_dir / "lib" / "arm64-v8a" / "libgadget.so").is_file()
    assert not (work_dir / "lib" / "arm64").exists(), "the alias leaked as a directory name"


def test_abi_arm_alias_writes_armeabi_v7a(gadget_env):
    env = gadget_env
    _fake_java(env["tmp"], "ok")
    out = _run(env, abi="arm")
    assert out["status"] == "ok", out
    work_dir = env["apk"].parent / "app_gadget_work"
    assert (work_dir / "lib" / "armeabi-v7a" / "libgadget.so").is_file()
    assert not (work_dir / "lib" / "arm").exists()


@pytest.mark.parametrize("bad_abi", ["aarch64", "armeabi", "x64"])
def test_unknown_abi_refused_before_anything_is_written(gadget_env, bad_abi):
    env = gadget_env
    _fake_java(env["tmp"], "ok")
    out = _run(env, abi=bad_abi)
    assert out["status"] == "error"
    assert "abi must be one of" in out["error"]
    assert not (env["apk"].parent / "app_gadget_work").exists()


def test_signed_rename_survives_a_cross_filesystem_move(gadget_env, monkeypatch):
    """Path.rename fails with EXDEV across filesystems; the signer's output
    must still land at final_apk (shutil.move falls back to copy+delete)."""
    env = gadget_env
    _fake_java(env["tmp"], "ok")

    def cross_device(self, target):
        raise OSError(18, "Invalid cross-device link")

    monkeypatch.setattr(Path, "rename", cross_device)
    out = _run(env)
    assert out["status"] == "ok", out
    assert out["output"]["signed"] is True, out
    assert Path(out["output"]["signed_apk"]).is_file(), out


def test_gadget_target_falls_back_to_the_launcher_when_the_app_class_has_no_smali(tmp_path):
    """The manifest declares an application class that apktool did not emit;
    the launcher activity is still a valid injection target."""
    manifest = """<?xml version="1.0"?>
<manifest package="com.example.app" xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:name=".GhostApp">
    <activity android:name=".MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>"""
    work_dir = _write_decoded(tmp_path, manifest, {
        "com/example/app/MainActivity.smali":
            ".class public Lcom/example/app/MainActivity;\n.super Landroid/app/Activity;\n"})
    target = PatcherHandler()._inject_loadlibrary(work_dir)
    assert target is not None, "the launcher fallback did not engage"
    content = Path(target).read_text()
    assert "MainActivity" in content and "loadLibrary" in content


def test_gadget_target_refuses_non_utf8_smali_instead_of_dropping_bytes(tmp_path, monkeypatch):
    """errors='ignore' then write-back silently dropped undecodable bytes —
    a corrupted smali built fine and produced a broken APK. The target is
    read strictly and the handler answers with an error."""
    manifest = """<?xml version="1.0"?>
<manifest package="com.example.app" xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:name=".MyApp"/>
</manifest>"""
    bad_smali = tmp_path / "bad" / "com" / "example" / "app" / "MyApp.smali"
    bad_smali.parent.mkdir(parents=True)
    bad_smali.write_bytes(
        b".class public Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n\xff\xfe\n")
    monkeypatch.setattr(PatcherHandler, "_gadget_target_smali",
                        lambda self, work_dir: bad_smali)
    apk = tmp_path / "x.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", "<manifest/>")
    so = tmp_path / "gadget.so"
    so.write_bytes(b"\x7fELF")
    import android_re_mcp.handlers.apktoolbin as apktoolbin
    monkeypatch.setattr(apktoolbin, "resolve_apktool",
                        lambda *a, **k: (["java", "-jar", "x.jar"], "2.12.1"))
    _fake_java(tmp_path, "ok")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    out = PatcherHandler().inject_gadget({"apk_path": str(tmp_path / "x.apk"),
                                          "gadget_path": str(so)})
    assert out["status"] == "error", out
    assert "UTF-8" in out["error"], out


def test_inject_gadget_full_flow_errors_when_no_target(tmp_path, monkeypatch):
    """The emulated decode produces a manifest with NO target class: the tool
    must return status error — never ok with a bogus patched_class."""
    import android_re_mcp.handlers.apktoolbin as apktoolbin

    jar = tmp_path / "apktool.jar"
    jar.write_bytes(b"PK fake apktool jar")
    monkeypatch.setattr(
        apktoolbin, "resolve_apktool",
        lambda *a, _jar=str(jar), **k: (["java", "-jar", _jar], "2.12.1"))
    _fake_java(tmp_path, "ok")
    java = tmp_path / "java"
    # overwrite the decode half with a manifest that has no application class
    java.write_text("""#!/bin/sh
jar=""; stage=0; verb=""; out=""; prev=""
for a in "$@"; do
  if [ "$stage" = "0" ] && [ "$prev" = "-jar" ]; then jar="$a"; stage=1; prev="$a"; continue; fi
  if [ "$stage" = "1" ] && [ -z "$verb" ]; then verb="$a"; prev="$a"; continue; fi
  if [ "$stage" = "1" ] && [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
if [ "$verb" = "d" ]; then
  mkdir -p "$out"
  printf '<?xml version="1.0"?>\\n<manifest package="com.example.app" xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>\\n' > "$out/AndroidManifest.xml"
fi
if [ "$verb" = "b" ]; then mkdir -p "$(dirname "$out")"; touch "$out"; fi
exit 0
""")
    java.chmod(stat.S_IRWXU)
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", "<manifest/>")
    gadget = tmp_path / "gadget.so"
    gadget.write_bytes(b"\x7fELF")
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    out = PatcherHandler().inject_gadget({"apk_path": str(apk), "gadget_path": str(gadget)})
    assert out["status"] == "error"
    assert "no gadget target" in out["error"]


@pytest.mark.parametrize("smali_body,expect_valid", [
    (".class public Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n", True),
    (".class public Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n\n"
     ".method static constructor <clinit>()V\n    .locals 0\n    return-void\n.end method\n", True),
    (".class public Lcom/example/app/MyApp;\n.super Landroid/app/Application;\n\n"
     ".method static constructor <clinit>()V\n    .registers 2\n    return-void\n.end method\n", True),
])
@_ASSEMBLE
def test_patched_smali_assembles_with_the_jar(smali_body, expect_valid, tmp_path, monkeypatch):
    """jar-gated: the patched smali must be VALID smali — dex_assemble proves it."""
    from android_re_mcp.handlers.dex import DexHandler

    work_dir = _write_decoded(tmp_path, _MANIFEST_NAMED,
                              {"com/example/app/MyApp.smali": smali_body})
    target = PatcherHandler()._inject_loadlibrary(work_dir)
    assert target is not None
    patched = Path(target).read_text()
    if not expect_valid:
        pytest.skip("only valid-input cases are assembled")
    # the autouse isolated_env points HOME at tmp_path; the jar lives in the
    # real tools dir captured at import time
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(_REAL_TOOLS_DIR))
    out = DexHandler().dex_assemble({"smali_text": patched})
    assert out["status"] == "ok", f"the patched smali is not valid: {out.get('error')}"


# ── R8-4: a stale signed output is not the result; an overwrite is ───────

def test_stale_output_not_accepted_when_signer_writes_nothing(gadget_env):
    """Reproduced pre-fix: a stale file from an earlier failed run was
    reported as the signed result when the signer exited 0 writing
    nothing."""
    env = gadget_env
    stale = env["apk"].parent / "app_gadget_unsigned-aligned-debugSigned.apk"
    stale.write_bytes(b"STALE-OLD-SIGNED-APK")
    _fake_java(env["tmp"], "silent")  # exits 0, writes nothing
    out = _run(env)
    body = out["output"]
    assert body["signed"] is False
    assert body["signed_apk"] is None
    assert "fresh signed outputs matched" in body["sign_error"]


def test_signer_overwriting_a_stale_same_name_file_is_signed(gadget_env):
    env = gadget_env
    stale = env["apk"].parent / "app_gadget_unsigned-aligned-debugSigned.apk"
    stale.write_bytes(b"STALE-OLD-SIGNED-APK")
    _fake_java(env["tmp"], "ok")  # overwrites the same name with a fresh file
    out = _run(env)
    body = out["output"]
    assert body["signed"] is True, "a genuine overwrite was rejected as stale"
    final = Path(body["signed_apk"])
    assert final.exists() and final.read_bytes() != b"STALE-OLD-SIGNED-APK"


# ── R8-U2: the real uber-apk-signer 1.3.0 naming, recorded on this host ──

def test_signer_idsig_sidecar_does_not_count(gadget_env):
    """The real signer leaves '<unsigned-stem>-aligned-debugSigned.apk'
    PLUS '<the same>.idsig' (an apksigner v4 sidecar). The sidecar's name
    contains 'signed' too — it must not count as a second match."""
    env = gadget_env
    java = env["tmp"] / "java"
    log = env["tmp"] / "argv.log"
    java.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> {log}; done
{_APKTOOL_EMULATION}
prev=""
for a in "$@"; do
  if [ "$prev" = "--apks" ]; then stem="$(basename "$a" .apk)"; printf 'signed' > "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk"; printf 'idsig' > "$(dirname "$a")/${{stem}}-aligned-debugSigned.apk.idsig"; fi
  prev="$a"
done
exit 0
""")
    java.chmod(stat.S_IRWXU)
    out = _run(env)
    body = out["output"]
    assert body["signed"] is True, body["sign_error"]  # exactly one .apk matched; the idsig did not count
    final = Path(body["signed_apk"])
    assert final.name == "app_gadget.apk"  # the signer's output was renamed to final_apk
    assert final.read_bytes() == b"signed"  # the FRESH output moved, not the idsig


def test_signer_idsig_sidecar_follows_the_apk(gadget_env):
    """L3: apksigner's v4 sidecar is renamed next to the final APK (so
    incremental installs keep working) and its path rides the output."""
    env = gadget_env
    _fake_java(env["tmp"], "ok-idsig")
    out = _run(env)
    assert out["status"] == "ok", out
    assert out["output"]["signed"] is True, out["output"]
    final = Path(out["output"]["signed_apk"])
    assert out["output"]["idsig"] == str(final) + ".idsig"
    assert Path(out["output"]["idsig"]).is_file(), "the idsig must follow the APK"
    old_sidecar = final.parent / (final.stem + "-aligned-debugSigned.apk.idsig")
    assert not old_sidecar.exists(), "the pre-rename sidecar name must be gone"


def test_signer_without_idsig_reports_none(gadget_env):
    """Signers that write no sidecar are unaffected: idsig is null."""
    env = gadget_env
    _fake_java(env["tmp"], "ok")
    out = _run(env)
    assert out["status"] == "ok", out
    assert out["output"]["signed"] is True
    assert out["output"]["idsig"] is None


def test_sign_error_strips_the_jvm_tool_options_banner(gadget_env):
    """Round 10: the failing signer's stderr starts with the JVM's
    'Picked up JAVA_TOOL_OPTIONS…' notice; it must not pollute sign_error
    (the real error stays, untruncated)."""
    env = gadget_env
    java = env["tmp"] / "java"
    java.write_text(
        "#!/bin/sh\n"
        + _APKTOOL_EMULATION
        + 'case "$jar" in\n'
        "  *uber-apk-signer.jar)\n"
        '    echo "Picked up JAVA_TOOL_OPTIONS: -XX:+IgnoreUnrecognizedVMOptions" >&2\n'
        '    echo "could not verify x.apk: Unable to determine APK signature scheme" >&2\n'
        "    exit 1\n"
        "    ;;\n"
        "esac\n"
        "exit 0\n")
    java.chmod(stat.S_IRWXU)
    out = _run(env)
    assert out["status"] == "ok"
    assert out["output"]["signed"] is False
    error = out["output"]["sign_error"]
    assert "Picked up" not in error
    assert "Unable to determine APK signature scheme" in error
