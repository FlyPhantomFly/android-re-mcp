"""Regression tests for 2026-12-26 surgery/patcher/signing/zip findings (part 2)."""

from __future__ import annotations

import os
import struct
import subprocess
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from jar_gate import jar_gated

from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers import zipstruct
from android_re_mcp.handlers.apkeditor import ApkEditorHandler
from android_re_mcp.handlers.apkops import ApkOpsHandler
from android_re_mcp.handlers.dex import DexHandler
from android_re_mcp.handlers.patcher import PatcherHandler
from android_re_mcp.handlers.signing import SigningHandler

REAL_TOOLS_DIR = os.environ.get("ANDROID_RE_MCP_TOOLS_DIR") or str(Path.home() / "tools")
JAR_OK = (Path(REAL_TOOLS_DIR) / "dexfile-cli.jar").is_file() and __import__("shutil").which("java") is not None
JAR = jar_gated(JAR_OK, "dexfile-cli.jar / java not available")
REAL_SIGNER_JAR = Path(REAL_TOOLS_DIR) / "signing" / "uber-apk-signer.jar"
SIGNER_OK = REAL_SIGNER_JAR.is_file() and __import__("shutil").which("java") is not None
# uber-apk-signer.jar is NOT one of the jars CI's `jar-gated` job installs
# (dexfile-cli.jar and apkeditor.jar only), so this must be a plain skipif and
# not the `jar_gated` marker tracked by scripts/jar_gated_required.txt.
LIVE_SIGNER = pytest.mark.skipif(not SIGNER_OK, reason="uber-apk-signer.jar / java not available")


# ── B1: inject_gadget manifest-derived class names cannot escape work_dir ─────

def test_inject_loadlibrary_refuses_manifest_path_outside_work_dir(tmp_path):
    work = tmp_path / "work"
    (work / "smali").mkdir(parents=True)
    outside = tmp_path / "outside" / "evil"
    outside.mkdir(parents=True)
    victim = outside / "x.smali"
    victim.write_text(".class public Loutside/x;\n# ORIGINAL_OUTSIDE\n", encoding="utf-8")
    # app_name has a '/' and a '.' and resolves outside work_dir through _find_smali
    app_name = str(outside) + ".x"  # class_name.replace('.', '/') + '.smali' == victim
    manifest = (
        f'<manifest package="com.victim" xmlns:android="http://schemas.android.com/apk/res/android">'
        f'<application android:name="{app_name}"/>'
        f"</manifest>"
    )
    (work / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")

    result = PatcherHandler()._inject_loadlibrary(work)
    assert victim.read_text(encoding="utf-8").startswith(".class public Loutside/x;\n# ORIGINAL_OUTSIDE"), (
        "manifest class name overwrote a file outside work_dir"
    )
    assert result is None or Path(result).resolve().is_relative_to(work.resolve())


def test_gadget_target_still_resolves_normal_application_class(tmp_path):
    work = tmp_path / "work"
    smali = work / "smali" / "com" / "victim"
    smali.mkdir(parents=True)
    f = smali / "App.smali"
    f.write_text(
        ".class public Lcom/victim/App;\n.super Landroid/app/Application;\n"
        ".method public onCreate()V\n    .locals 0\n    return-void\n.end method\n",
        encoding="utf-8")
    (work / "AndroidManifest.xml").write_text(
        '<manifest package="com.victim" xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:name=".App"/></manifest>', encoding="utf-8")
    patched = PatcherHandler()._inject_loadlibrary(work)
    assert patched and Path(patched) == f
    assert 'loadLibrary' in f.read_text(encoding="utf-8")


# ── B2/B14: <clinit> injection never drops original body or duplicates <clinit> ─

@pytest.mark.parametrize("header,body", [
    (".method public static synthetic constructor <clinit>()V", "    .locals 2\n    const-string v0, \"ORIGINAL_SECRET\"\n    sput-object v0, Lcom/x/A;->tag:Ljava/lang/String;\n"),
    (".method public static constructor <clinit>()V", "    # comment before locals\n\n    .locals 0 # trailing comment\n    const-string v0, \"ORIGINAL_SECRET\"\n"),
    (".method static constructor <clinit>()V", "    .locals 1\r\n    const-string v0, \"ORIGINAL_SECRET\"\r\n"),
])
def test_inject_into_clinit_preserves_original_body_and_flags(header, body):
    content = (
        ".class public Lcom/x/A;\n.super Ljava/lang/Object;\n"
        + header + "\n" + body + "    return-void\n.end method\n\n"
        + ".method public static other()V\n    .locals 0\n    return-void\n.end method\n"
    )
    out = PatcherHandler._inject_into_clinit(content)
    headers = [ln for ln in out.splitlines() if ln.strip().startswith(".method") and "<clinit>" in ln]
    assert len(headers) == 1, f"duplicate <clinit> emitted: {headers}"
    assert "ORIGINAL_SECRET" in out, "original <clinit> body was lost"
    assert "loadLibrary" in out
    assert out.count("loadLibrary") == 1
    clinit_block = out.split(headers[0], 1)[1].split(".end method", 1)[0]
    locals_lines = [ln for ln in clinit_block.splitlines() if ln.strip().startswith(".locals")]
    assert len(locals_lines) == 1, f"duplicate .locals directive: {locals_lines}"


@JAR
def test_inject_into_clinit_with_synthetic_flag_assembles_and_keeps_body(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)
    smali = (
        ".class public Lcom/x/ClTest;\n.super Ljava/lang/Object;\n"
        ".field static tag:Ljava/lang/String;\n"
        ".method public static synthetic constructor <clinit>()V\n"
        "    .locals 1\n"
        "    const-string v0, \"ORIGINAL_STATIC_SECRET\"\n"
        "    sput-object v0, Lcom/x/ClTest;->tag:Ljava/lang/String;\n"
        "    return-void\n.end method\n"
    )
    out_smali = PatcherHandler._inject_into_clinit(smali)
    p = tmp_path / "ClTest.smali"
    p.write_text(out_smali, encoding="utf-8")
    proc = subprocess.run(
        ["java", "-jar", str(Path(REAL_TOOLS_DIR) / "dexfile-cli.jar"), "assemble", str(p),
         "--out", str(tmp_path / "out.dex")],
        capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    dis = subprocess.run(
        ["java", "-jar", str(Path(REAL_TOOLS_DIR) / "dexfile-cli.jar"), "disassemble",
         str(tmp_path / "out.dex"), "--class", "com.x.ClTest"],
        capture_output=True, text=True, timeout=120)
    assert dis.returncode == 0 and "ORIGINAL_STATIC_SECRET" in dis.stdout, dis.stdout[-500:]


# ── B3: apk_build_check fails on corrupt dex entries ───────────────────────────

def _corrupt_deflate_entry(path: Path, name: str, raw: bytes) -> None:
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(path, "a") as zf:
        zf.writestr(info, raw)
    data = bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as zf:
        zi = zf.getinfo(name)
        off = zi.header_offset
    nlen, elen = struct.unpack_from("<HH", data, off + 26)
    start = off + 30 + nlen + elen
    # Overwrite deflate body with invalid block bytes (keeps file layout intact).
    data[start:start + zi.compress_size] = b"\xff" * zi.compress_size
    path.write_bytes(bytes(data))


def test_apk_build_check_fails_on_corrupt_dex_even_if_other_dex_ok(tmp_path):
    apk = tmp_path / "corrupt.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 60)
        zf.writestr("classes2.dex", b"dex\n035\x00" + b"\x00" * 200)
    _corrupt_deflate_entry(apk, "classes.dex", b"DEX-CONTENT" * 500)
    with zipfile.ZipFile(apk) as zf:
        with pytest.raises((zipfile.BadZipFile, zlib.error)):
            zf.read("classes.dex")

    out = ApkOpsHandler().apk_build_check({"apk_path": str(apk)})["output"]
    assert out["ok"] is False, out
    assert any(b["code"] == "DEX_UNREADABLE" for b in out["blockers"]), out["blockers"]
    assert out["stats"]["dex_ok"] is False


def test_apk_build_check_over_cap_dex_is_not_ok_but_not_mislabeled_cap(tmp_path, monkeypatch):
    apk = tmp_path / "bigdex.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 60)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * (2 * 1024 * 1024))
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_ENTRY_MB", "1")
    out = ApkOpsHandler().apk_build_check({"apk_path": str(apk)})["output"]
    assert any(w["code"] == "DEX_NOT_CHECKED" for w in out["warnings"]), out
    assert not any(b["code"] == "DEX_UNREADABLE" for b in out["blockers"]), out["blockers"]
    assert out["stats"].get("dex_ok") is not True


# ── B4: apk_sign clears fake encryption bit-0 flags before signing ─────────────

def _bit0_set(path: Path) -> None:
    data = bytearray(path.read_bytes())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        pos = 0
        while True:
            pos = data.find(sig, pos)
            if pos < 0:
                break
            flags = struct.unpack_from("<H", data, pos + off)[0]
            struct.pack_into("<H", data, pos + off, flags | 1)
            pos += 4
    path.write_bytes(bytes(data))


def test_apk_sign_strips_fake_encryption_flags(tmp_path, monkeypatch):
    jar = tmp_path / "uber-apk-signer.jar"
    jar.write_bytes(b"fake")
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[signing]\njar_path = "{jar}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(cfg))

    java = tmp_path / "java"
    java.write_text(
        "#!/bin/sh\n"
        "out=''; apk=''; prev=''\n"
        "for a in \"$@\"; do\n"
        "  [ \"$prev\" = \"--out\" ] && out=\"$a\"\n"
        "  [ \"$prev\" = \"--apks\" ] && apk=\"$a\"\n"
        "  prev=\"$a\"\n"
        "done\n"
        "stem=$(basename \"$apk\" .apk)\n"
        "cp \"$apk\" \"$out/${stem}-aligned-debugSigned.apk\"\n"
        "exit 0\n")
    java.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])

    apk = tmp_path / "flagged.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 40)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
    _bit0_set(apk)

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    signed = Path(out["output"]["signed_path"])
    assert out["output"]["apk_path"] == str(apk)
    with zipfile.ZipFile(signed) as zf:
        for info in zf.infolist():
            assert not info.flag_bits & 1, f"{info.filename} still carries bit 0"
        assert zf.read("classes.dex").startswith(b"dex\n")


@LIVE_SIGNER
def test_apk_sign_live_fake_encrypted_output_opens_in_java_zip(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)
    # Point [signing].jar_path at the real uber-apk-signer jar under signing/.
    cfg = tmp_path / "cfg.toml"
    cfg.write_text(f'[signing]\njar_path = "{REAL_SIGNER_JAR}"\n')
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(cfg))
    monkeypatch.setenv("PATH", os.environ["PATH"])

    src = Path(__file__).parent / "fixtures" / "notesdemo.apk"
    apk = tmp_path / "flagged_live.apk"
    apk.write_bytes(src.read_bytes())
    _bit0_set(apk)

    out = SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "ok", out
    signed = out["output"]["signed_path"]
    check = subprocess.run(
        ["java", "-cp", str(REAL_SIGNER_JAR), "-version"], capture_output=True, text=True, timeout=30)
    assert check.returncode == 0
    with zipfile.ZipFile(signed) as zf:
        assert all(not i.flag_bits & 1 for i in zf.infolist())
        zf.read("AndroidManifest.xml")
    # Java's own ZipFile (strict CEN encryption check) must open it.
    java_src = tmp_path / "ZipProbe.java"
    java_src.write_text(
        "import java.util.zip.ZipFile;\n"
        "public class ZipProbe { public static void main(String[] a) throws Exception {\n"
        "  try (ZipFile z = new ZipFile(a[0])) { System.out.println(\"entries=\" + z.size()); }\n"
        "} }\n")
    jp = subprocess.run(["java", str(java_src), signed], capture_output=True, text=True, timeout=60)
    assert jp.returncode == 0, jp.stderr


# ── B5: dex_read_pseudocode explicit cache_dir cannot cross-poison APKs ───────

def test_pseudocode_explicit_cache_dir_isolated_per_apk(tmp_path, monkeypatch):
    a = tmp_path / "a.apk"
    b = tmp_path / "b.apk"
    a.write_bytes(b"apk-a")
    b.write_bytes(b"apk-b-different")
    shared = tmp_path / "shared-cache"

    calls = []

    def fake_run(cmd, **kw):
        out_dir = Path(cmd[cmd.index("-d") + 1])
        apk_arg = cmd[-1]
        calls.append(apk_arg)
        content = "VERSION_ONE" if Path(apk_arg) == a else "VERSION_TWO"
        f = out_dir / "sources" / "com" / "example" / "Foo.java"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"public class Foo {{ String s = \"{content}\"; }}", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(dex_mod, "find_cli", lambda name: "/fake/jadx")
    monkeypatch.setattr(dex_mod.subprocess, "run", fake_run)
    h = DexHandler()

    r1 = h.dex_read_pseudocode({"apk_path": str(a), "class_name": "com.example.Foo", "cache_dir": str(shared)})
    assert r1["status"] == "ok" and "VERSION_ONE" in r1["output"]["code"], r1
    r1b = h.dex_read_pseudocode({"apk_path": str(a), "class_name": "com.example.Foo", "cache_dir": str(shared)})
    assert r1b["status"] == "ok" and "VERSION_ONE" in r1b["output"]["code"]
    assert len(calls) == 1, f"same-APK cache miss after first read: {calls}"

    r2 = h.dex_read_pseudocode({"apk_path": str(b), "class_name": "com.example.Foo", "cache_dir": str(shared)})
    assert r2["status"] == "ok" and "VERSION_TWO" in r2["output"]["code"] and "VERSION_ONE" not in r2["output"]["code"], r2


# ── B6/B8: unique mkstemp temp files never follow pre-existing .tmp symlinks ──

def test_dex_swap_and_zip_update_ignore_preexisting_tmp_symlink(tmp_path):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
        zf.writestr("assets/a.txt", b"hello")
    new_dex = tmp_path / "new.dex"
    new_dex.write_bytes(b"dex\n035\x00" + b"\x01" * 32)

    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"VICTIM-KEEP-ME")
    out_apk = tmp_path / "out.apk"
    tmp_link = Path(str(out_apk) + ".tmp")
    tmp_link.symlink_to(victim)

    r1 = DexHandler().dex_swap({"apk_path": str(apk), "dex_path": str(new_dex), "output_apk": str(out_apk)})
    assert r1["status"] == "ok", r1
    assert victim.read_bytes() == b"VICTIM-KEEP-ME"
    assert tmp_link.is_symlink()
    with zipfile.ZipFile(out_apk) as zf:
        assert zf.read("classes.dex") == new_dex.read_bytes()

    # Pre-existing regular <target>.tmp file is not deleted either.
    target2 = tmp_path / "target2.apk"
    victim2 = tmp_path / "victim2.txt"
    victim2.write_bytes(b"PREEXISTING-TMP")
    t2_link = Path(str(target2) + ".tmp")
    t2_link.write_bytes(b"PREEXISTING-TMP")
    r2 = ApkOpsHandler().zip_update({"zip_path": str(apk), "output_apk": str(target2),
                                     "ops": [{"op": "add", "entry_path": "added.txt", "content": "ok"}]})
    assert r2["status"] == "ok", r2
    assert t2_link.read_bytes() == b"PREEXISTING-TMP"
    with zipfile.ZipFile(target2) as zf:
        assert zf.read("added.txt") == b"ok"


# ── B7: smali_patch method scoping ignores string literals ────────────────────

def test_patch_in_method_ignores_method_directives_inside_strings():
    text = (
        ".method public otherMethod()V\n"
        "    const-string v1, \".method public targetMethod()V\"\n"
        "    const-string v0, \"PATCHME\"\n"
        "    return-void\n"
        ".end method\n\n"
        ".method public targetMethod()V\n"
        "    const-string v1, \".end method\"\n"
        "    const-string v0, \"PATCHME\"\n"
        "    return-void\n"
        ".end method\n"
    )
    out, count = PatcherHandler()._patch_in_method(text, "targetMethod", "PATCHME", "PATCHED", False)
    assert count == 1, f"expected exactly 1 real in-method match, got {count}:\n{out}"
    other_block = text.split(".end method", 1)[0]
    assert other_block in out, "otherMethod was modified by mistake"
    assert '"PATCHED"' in out.split("targetMethod()V\n", 1)[1]


# ── B9: real ZipCrypto deflate entries are not misclaimed as fake encryption ──

def _zipcrypto_encrypt(password: bytes, plain: bytes, salt: bytes) -> bytes:
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)

    def upd(crc_v, b):
        return ((crc_v >> 8) ^ table[(crc_v ^ b) & 0xFF]) & 0xFFFFFFFF

    keys = [k0, k1, k2]

    def update_keys(b):
        keys[0] = upd(keys[0], b)
        keys[1] = (keys[1] + (keys[0] & 0xFF)) & 0xFFFFFFFF
        keys[1] = (keys[1] * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = upd(keys[2], (keys[1] >> 24) & 0xFF)

    for b in password:
        update_keys(b)

    def stream_byte():
        t = (keys[2] | 2) & 0xFFFF
        return ((t * (t ^ 1)) >> 8) & 0xFF

    out = bytearray()
    for b in salt + plain:
        out.append(b ^ stream_byte())
        update_keys(b)
    return bytes(out)


def _make_real_encrypted_deflate_zip(path: Path, payload: bytes, password: bytes = b"real-password",
                                    salt: bytes = bytes(11)):
    raw_deflate = zlib.compress(payload, 6)[2:-4]
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    header = salt + bytes([(crc >> 24) & 0xFF])
    enc = _zipcrypto_encrypt(password, raw_deflate, header)
    csize = len(enc)
    name = b"secret.txt"
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 8, 0, 0, crc, csize, len(payload), len(name), 0) + name + enc
    central_offset = len(local)
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 8, 0, 0, crc, csize,
                          len(payload), len(name), 0, 0, 0, 0, 0, 0) + name
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), central_offset, 0)
    path.write_bytes(local + central + eocd)


def test_zipstruct_does_not_misclassify_real_zipcrypto_deflate(tmp_path):
    import random

    rng = random.Random(42)
    for t in range(200):
        payload = (rng.randbytes(rng.randint(40, 2000)) if t % 2 == 0
                   else (b"AndroidManifest.xml text content " * rng.randint(5, 60)))
        salt = rng.randbytes(11)
        p = tmp_path / f"enc-{t}.zip"
        _make_real_encrypted_deflate_zip(p, payload, b"s3cret-password", salt=salt)
        # Sanity: stdlib zipfile reads it back with the real password (really encrypted).
        with zipfile.ZipFile(p) as zf:
            assert zf.read("secret.txt", pwd=b"s3cret-password") == payload
        result = zipstruct.fake_encryption(p)
        assert result["count"] == 0, f"real ZipCrypto entry {t} claimed as fake: {result}"


# ── B10: apk_merge_splits survives unsupported member compression ─────────────

def test_apk_merge_splits_unsupported_member_compression_is_clean_error(tmp_path):
    module = tmp_path / "m.apk"
    with zipfile.ZipFile(module, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 20)
    bundle = tmp_path / "bundle.apks"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.write(module, "base.apk")
    # Patch compression method to 98 in local and central headers of base.apk.
    data = bytearray(bundle.read_bytes())
    with zipfile.ZipFile(bundle) as zf:
        info = zf.getinfo("base.apk")
        off = info.header_offset
    l_nlen, l_elen = struct.unpack_from("<HH", data, off + 26)
    struct.pack_into("<H", data, off + 8, 98)
    # Also corrupt the outer central method field (rfind: inner base.apk also has PK\x01\x02).
    cpos = data.rfind(b"PK\x01\x02")
    struct.pack_into("<H", data, cpos + 10, 98)
    bundle.write_bytes(bytes(data))

    out = ApkEditorHandler().apk_merge_splits({"input_path": str(bundle), "output_apk": str(tmp_path / "merged.apk")})
    assert isinstance(out, dict) and out["status"] == "error", out


# ── B11: dex_merge never silently overwrites an input file ───────────────────

def test_dex_merge_refuses_output_overwriting_input(tmp_path, monkeypatch):
    a = tmp_path / "a.dex"
    b = tmp_path / "b.dex"
    a.write_bytes(b"dex\n035\x00aaa")
    b.write_bytes(b"dex\n035\x00bbb")
    called = []
    monkeypatch.setattr(DexHandler, "_run", staticmethod(lambda *a, **k: called.append(a) or {"status": "ok"}))
    out = DexHandler().dex_merge({"dex_paths": [str(a), str(b)], "output_path": str(b)})
    assert out["status"] == "error", out
    assert called == []
    assert b.read_bytes() == b"dex\n035\x00bbb"


def test_dex_merge_default_output_collision_picks_noncolliding_out(tmp_path, monkeypatch):
    """Jar-free sibling of the gated merge collision test: checks the --out argv."""
    first = tmp_path / "x.dex"
    second = tmp_path / "x.merged.dex"
    first.write_bytes(b"dex\n035\x00aaa")
    second.write_bytes(b"dex\n035\x00bbb")
    before_second = second.read_bytes()
    seen = []

    def fake_run(self, tool, cli_args):
        seen.append((tool, list(cli_args)))
        return {"status": "ok", "result": {}}

    monkeypatch.setattr(DexHandler, "_run", fake_run)
    out = DexHandler().dex_merge({"dex_paths": [str(first), str(second)]})
    assert out["status"] == "ok", out
    assert seen and seen[0][0] == "dex_merge"
    argv = seen[0][1]
    chosen_out = Path(argv[argv.index("--out") + 1])
    assert chosen_out.resolve() not in {first.resolve(), second.resolve()}
    assert second.read_bytes() == before_second


@JAR
def test_dex_merge_default_output_collision_does_not_clobber_input(tmp_path, monkeypatch):
    # Jar-free sibling above covers the argv; this proves real merged output.
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)
    # Two real classes via the jar's assemble.
    for cls_name, filename in (("First", "x.dex"), ("Second", "x.merged.dex")):
        smali = tmp_path / f"{cls_name}.smali"
        smali.write_text(
            f".class public L{cls_name};\n.super Ljava/lang/Object;\n"
            f".method public constructor <init>()V\n    .locals 0\n    invoke-direct {{p0}}, Ljava/lang/Object;-><init>()V\n    return-void\n.end method\n")
        subprocess.run(["java", "-jar", str(Path(REAL_TOOLS_DIR) / "dexfile-cli.jar"),
                        "assemble", str(smali), "--out", str(tmp_path / filename)],
                       check=True, capture_output=True, timeout=60)
    first = tmp_path / "x.dex"
    second = tmp_path / "x.merged.dex"
    before_second = second.read_bytes()

    out = DexHandler().dex_merge({"dex_paths": [str(first), str(second)]})
    assert out["status"] == "ok", out
    assert second.read_bytes() == before_second, "second input was overwritten by merge default output"


# ── B12: _validate_ops required/type checks mirror CLI rules ─────────────────

@pytest.mark.parametrize("op,ok", [
    ({"op": "rename", "target": "class", "new_name": "B"}, False),
    ({"op": "rename", "target": "class", "class": "A", "new_name": "B"}, True),
    ({"op": "return-constant", "class": "A", "method": "s()Ljava/lang/String;"}, False),
    ({"op": "return-constant", "class": "A", "method": "s()Ljava/lang/String;", "value": "x"}, True),
    ({"op": "return-constant", "class": "A", "method": "v()V"}, True),
    ({"op": "return-constant", "class": "A", "method": "v()V", "value": 0}, False),
    ({"op": "flip-flags", "class": "A", "set": ["0x"]}, False),
    ({"op": "flip-flags", "class": "A", "set": ["0x1000"]}, True),
    ({"op": "replace-const-string", "old": "a", "new": 123}, False),
])
def test_validate_ops_edge_fields(op, ok):
    err = DexHandler._validate_ops([op])
    assert (err is None) is ok, f"op={op}: expected ok={ok}, got err={err}"


# ── B13: dex_validate issues_shown and hint stay in sync under wrapper cap ───

@pytest.mark.parametrize("max_issues,env_cap,cli_n,total", [
    (5, 3, 5, 12),
    (250, 200, 250, 300),
    (1, 200, 1, 2),
])
def test_dex_validate_issues_shown_matches_list(monkeypatch, max_issues, env_cap, cli_n, total):
    monkeypatch.setenv("ANDROID_RE_MCP_MAX_OUTPUT_LINES", str(env_cap))
    monkeypatch.setattr(DexHandler, "_require", staticmethod(lambda tool: ("/fake/dexfile-cli.jar", "/fake/java")))
    payload = {
        "issues": [{"kind": "x", "i": i} for i in range(cli_n)],
        "issues_total": total, "issues_shown": cli_n, "truncated": cli_n < total,
    }
    monkeypatch.setattr(DexHandler, "_run",
                        staticmethod(lambda tool, cli_args: {"status": "ok", "tool": tool, "result": dict(payload)}))
    out = DexHandler().dex_validate({"dex_path": "/fake/a.dex", "max_issues": max_issues})
    res = out["result"]
    assert res["issues_shown"] == len(res["issues"]), res
    if len(res["issues"]) < cli_n:
        assert "ANDROID_RE_MCP_MAX_OUTPUT_LINES" in res["hint"], res
    elif cli_n < total:
        assert "raise max_issues" in res["hint"]


# ── B16: resource_xref hex boundary ───────────────────────────────────────────

def test_resource_xref_does_not_match_suffix_of_larger_hex(tmp_path):
    smali = tmp_path / "smali"
    smali.mkdir()
    (smali / "A.smali").write_text(
        "const-wide v0, 0x101080000\n"
        "const v1, 0x1080000\n"
        "const-string v2, \"0x1010800000\"\n")
    out = ApkOpsHandler().resource_xref({"resource_id": "0x01080000", "smali_dir": str(smali)})
    assert out["status"] == "ok"
    assert out["output"]["total"] == 1, out["output"]


# ── B17: zip_update META-INF guard normalization and single result per op ─────

def test_zip_update_meta_inf_warnings_consistent(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("META-INF/CERT.RSA", b"old-cert-bytes")
    out = ApkOpsHandler().zip_update({
        "zip_path": str(z), "output_path" if False else "output_apk": str(tmp_path / "out.zip"),
        "ops": [
            {"op": "add", "entry_path": "./META-INF/EXTRA.RSA", "content": "x"},
            {"op": "replace", "entry_path": "META-INF/CERT.RSA", "content": "new-cert"},
        ],
    })
    results = out["output"]["results"]
    assert len(results) == 2, f"one result per applied op expected: {results}"
    for r in results:
        assert r.get("ok") is True and "META-INF" in (r.get("warning") or ""), r


# ── B18: zip_update patch byte_offset type errors are per-op errors ───────────

def test_zip_update_bad_byte_offset_does_not_abort_valid_ops(tmp_path):
    z = tmp_path / "z.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("data.bin", b"0123456789")
    out = ApkOpsHandler().zip_update({
        "zip_path": str(z), "output_apk": str(tmp_path / "out.zip"),
        "ops": [
            {"op": "patch", "entry_path": "data.bin", "byte_offset": [1],
             "expected_hex": "30", "replacement_hex": "39"},
            {"op": "patch", "entry_path": "data.bin", "byte_offset": 1.5,
             "expected_hex": "31", "replacement_hex": "38"},
            {"op": "add", "entry_path": "added.txt", "content": "present"},
        ],
    })
    assert out["status"] in ("ok", "warning"), out
    assert len(out["output"].get("errors", [])) == 2, out["output"]
    with zipfile.ZipFile(tmp_path / "out.zip") as zf:
        assert zf.read("added.txt") == b"present"
        assert zf.read("data.bin") == b"0123456789"
