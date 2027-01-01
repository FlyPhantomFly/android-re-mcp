"""GAP-23: 16 KB page size — PT_LOAD p_align in elf_checksec, stored-.so zip offsets in apk_build_check and
vuln_sweep's native_hardening, and writers (zip_update, signing) that keep stored libraries 16 KB-aligned.

Fixtures in fixtures/page_size/ are NDK builds of tiny.c (build_page_size.sh, PROVENANCE.md); the expected
p_align values and zip offsets are what llvm-readelf and zipalign -c -P 16 printed for them.
"""
from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

from test_inject_gadget import gadget_env  # noqa: F401 — the fixture, reused
from android_re_mcp.handlers import signing
from android_re_mcp.handlers.apkops import ApkOpsHandler
from android_re_mcp.handlers.apkscan import align_zip_16k, native_lib_alignment, open_apk
from android_re_mcp.handlers.sosec import checksec_data
from android_re_mcp.handlers.sweep import SweepHandler

FIX = Path(__file__).parent / "fixtures" / "page_size"
STORED_APK = FIX / "page_size_stored.apk"


def _lib(name: str) -> bytes:
    return (FIX / f"{name}.so").read_bytes()


# ── elf_checksec ───────────────────────────────────────────────────────────

def test_checksec_reports_load_alignment_and_16k_verdict():
    four_k = checksec_data("libtiny_arm64_4k.so", _lib("libtiny_arm64_4k"))["page_size"]
    sixteen_k = checksec_data("libtiny_arm64_16k.so", _lib("libtiny_arm64_16k"))["page_size"]
    # llvm-readelf -lW: three PT_LOAD segments, Align 0x1000 and 0x4000
    assert four_k == {"load_alignments": ["0x1000"] * 3, "page_size_16k": False}
    assert sixteen_k == {"load_alignments": ["0x4000"] * 3, "page_size_16k": True}


def test_checksec_exempts_32bit_libraries():
    facts = checksec_data("libtiny_armv7_4k.so", _lib("libtiny_armv7_4k"))["page_size"]
    assert facts["load_alignments"] == ["0x1000"] * 3
    assert facts["page_size_16k"] is None
    assert "32-bit" in facts["note"]


# ── zip offsets ────────────────────────────────────────────────────────────

def test_native_lib_alignment_matches_zipalign():
    with open_apk(STORED_APK) as zf:
        facts = native_lib_alignment(zf)
    rows = {r["entry"]: r for r in facts["libraries"]}
    # zipalign -c -P 16 -v 4: 16384 OK, 19174 BAD, 21958 BAD
    assert rows["lib/arm64-v8a/libaligned.so"]["data_offset"] == 16384
    assert rows["lib/arm64-v8a/libaligned.so"]["aligned_16k"] is True
    assert rows["lib/arm64-v8a/libzzmisaligned.so"]["data_offset"] == 19174
    assert rows["lib/arm64-v8a/libzzmisaligned.so"]["aligned_16k"] is False
    assert rows["lib/armeabi-v7a/libtiny.so"]["data_offset"] == 21958
    assert rows["lib/armeabi-v7a/libtiny.so"].get("exempt") is True
    assert facts["misaligned_16k"] == ["lib/arm64-v8a/libzzmisaligned.so"]


def test_compressed_libraries_need_no_offset(tmp_path):
    apk = tmp_path / "deflated.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lib/arm64-v8a/libtiny.so", _lib("libtiny_arm64_16k"))
    with open_apk(apk) as zf:
        facts = native_lib_alignment(zf)
    assert facts["libraries"][0]["stored"] is False
    assert "data_offset" not in facts["libraries"][0]
    assert facts["misaligned_16k"] == []


# ── apk_build_check and native_hardening ─────────────────────────────────

def test_apk_build_check_warns_on_zip_offset_and_elf_alignment():
    out = ApkOpsHandler().apk_build_check({"apk_path": str(STORED_APK)})["output"]
    codes = {w["code"]: w for w in out["warnings"]}
    assert codes["SO_ZIP_OFFSET_NOT_16K"]["files"] == ["lib/arm64-v8a/libzzmisaligned.so"]
    assert codes["SO_ELF_NOT_16K"]["files"] == ["lib/arm64-v8a/libzzmisaligned.so"]
    rows = {r["entry"]: r for r in out["stats"]["native_16k"]["libraries"]}
    assert rows["lib/arm64-v8a/libaligned.so"]["page_size_16k"] is True


def test_apk_build_check_quiet_on_a_16k_apk(tmp_path):
    aligned = tmp_path / "aligned.apk"
    with zipfile.ZipFile(STORED_APK) as src, zipfile.ZipFile(aligned, "w") as dst:
        for info in src.infolist():
            if info.filename != "lib/arm64-v8a/libzzmisaligned.so":
                dst.writestr(info, src.read(info))
    fixed = tmp_path / "fixed.apk"
    align_zip_16k(str(aligned), str(fixed))
    out = ApkOpsHandler().apk_build_check({"apk_path": str(fixed)})["output"]
    assert not {"SO_ZIP_OFFSET_NOT_16K", "SO_ELF_NOT_16K"} & {w["code"] for w in out["warnings"]}


def test_native_hardening_reports_16k_problems():
    handler = SweepHandler()
    res = handler._eval_native_hardening({"apk_path": str(STORED_APK), "package": "t.pagesize",
                                          "sha256": "0" * 64})
    page = [f for f in res["findings"] if "16 KB" in f["title"]]
    assert len(page) == 1, res["findings"]
    snippets = {(e["location"], e["snippet"]) for e in page[0]["evidence"]}
    assert ("lib/arm64-v8a/libzzmisaligned.so", "PT_LOAD p_align below 16 KB") in snippets
    assert ("lib/arm64-v8a/libzzmisaligned.so", "stored; data offset not a multiple of 16384") in snippets
    libs = {d["entry"]: d for d in res["details"]["libraries"]}
    assert libs["lib/arm64-v8a/libaligned.so"]["page_size_16k"] is True
    assert res["details"]["zip_alignment_16k"]["misaligned_16k"] == ["lib/arm64-v8a/libzzmisaligned.so"]


# ── writers ────────────────────────────────────────────────────────────────

def _offsets(apk: Path) -> dict[str, int]:
    with open_apk(apk) as zf:
        return {r["entry"]: r.get("data_offset") for r in native_lib_alignment(zf)["libraries"]}


def test_zip_update_keeps_stored_libraries_16k_aligned(tmp_path):
    new_so = tmp_path / "libnew.so"
    new_so.write_bytes(_lib("libtiny_arm64_16k"))
    out = tmp_path / "out.apk"
    res = ApkOpsHandler().zip_update({"zip_path": str(STORED_APK), "output_apk": str(out), "ops": [
        {"op": "add", "entry_path": "lib/arm64-v8a/libnew.so", "from_file": str(new_so)},
        {"op": "replace", "entry_path": "lib/arm64-v8a/libaligned.so", "from_file": str(new_so)},
    ]})
    assert res["status"] == "ok", res
    offsets = _offsets(out)
    assert set(offsets) == {"lib/arm64-v8a/libaligned.so", "lib/arm64-v8a/libzzmisaligned.so",
                            "lib/armeabi-v7a/libtiny.so", "lib/arm64-v8a/libnew.so"}
    assert all(o % 16384 == 0 for o in offsets.values()), offsets
    with zipfile.ZipFile(out) as zf:
        assert zf.testzip() is None
        assert zf.read("lib/arm64-v8a/libzzmisaligned.so") == _lib("libtiny_arm64_4k")
        assert zf.read("lib/arm64-v8a/libnew.so") == _lib("libtiny_arm64_16k")


def test_align_zip_16k_matches_zipalign_rules(tmp_path):
    out = tmp_path / "aligned.apk"
    align_zip_16k(str(STORED_APK), str(out))
    assert all(o % 16384 == 0 for o in _offsets(out).values())
    with zipfile.ZipFile(STORED_APK) as a, zipfile.ZipFile(out) as b:
        assert [i.filename for i in a.infolist()] == [i.filename for i in b.infolist()]
        assert all(a.read(n) == b.read(n) for n in a.namelist())
    zipalign = shutil.which("zipalign", path=str(Path.home() / "Android/Sdk/build-tools/37.0.0"))
    if zipalign:  # the host check the fallback was written against
        import subprocess
        proc = subprocess.run([zipalign, "-c", "-P", "16", "4", str(out)], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stdout


def test_align_apk_falls_back_to_python_without_a_new_zipalign(tmp_path, monkeypatch):
    monkeypatch.setattr(signing, "zipalign_16k", lambda: None)
    out = tmp_path / "out.apk"
    how = signing.align_apk(STORED_APK, out)
    assert how.startswith("python")
    assert all(o % 16384 == 0 for o in _offsets(out).values())


def test_zipalign_16k_needs_the_p_flag(tmp_path, monkeypatch):
    # usage text of build-tools 34.0.0 (no -P) and 35.0.0+ (has -P), as each zipalign prints it with no arguments
    old = tmp_path / "zipalign34"
    old.write_text("#!/bin/sh\necho 'Usage: zipalign [-f] [-p] [-v] [-z] <align> infile.zip outfile.zip' >&2\nexit 2\n")
    new = tmp_path / "zipalign37"
    new.write_text("#!/bin/sh\necho 'Usage: zipalign [-f] [-p] [-P <pagesize_kb>] [-v] [-z] <align> infile.zip "
                   "outfile.zip' >&2\nexit 2\n")
    for f in (old, new):
        f.chmod(0o755)
    sdk = tmp_path / "sdk"
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        monkeypatch.setenv(var, str(sdk))
    monkeypatch.setattr(signing, "find_cli", lambda name: str(old))
    assert signing.zipalign_16k() is None
    monkeypatch.setattr(signing, "find_cli", lambda name: str(new))
    assert signing.zipalign_16k() == str(new)
    # PATH has the old one; the SDK's newest build-tools has -P, the older 9.0.0 does not (9 < 35 as versions)
    for ver, src in (("9.0.0", old), ("35.0.0", new)):
        (sdk / "build-tools" / ver).mkdir(parents=True)
        shutil.copy(src, sdk / "build-tools" / ver / "zipalign")
    monkeypatch.setattr(signing, "find_cli", lambda name: str(old))
    assert signing.zipalign_16k() == str(sdk / "build-tools" / "35.0.0" / "zipalign")
    # two with -P: the newest by version wins, not by string ("100.0.0" sorts below "35.0.0" as text)
    (sdk / "build-tools" / "100.0.0").mkdir()
    shutil.copy(new, sdk / "build-tools" / "100.0.0" / "zipalign")
    assert signing.zipalign_16k() == str(sdk / "build-tools" / "100.0.0" / "zipalign")


def test_sign_command_skips_the_signers_zipalign_when_pre_aligned():
    assert "--skipZipAlign" in signing.sign_command("a.apk", skip_zipalign=True)
    assert "--skipZipAlign" not in signing.sign_command("a.apk")


def test_sign_one_pre_aligns_and_skips_the_signers_4k_pass(tmp_path, monkeypatch):
    """_sign_one hands the signer a 16 KB-aligned copy with --skipZipAlign (uber-apk-signer 1.3.0's own
    zipalign -p moved the misaligned library from 19174 to 20480, a 4 KB boundary only)."""
    jar = tmp_path / "uber-apk-signer.jar"
    jar.write_bytes(b"")
    monkeypatch.setattr(signing, "_load_config", lambda: {"jar_path": str(jar)})
    monkeypatch.setattr(signing, "signing_config_error", lambda: None)
    monkeypatch.setattr(signing, "zipalign_16k", lambda: None)
    seen: dict = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        apk = Path(cmd[cmd.index("--apks") + 1])
        seen["offsets"] = _offsets(apk)
        out_dir = Path(cmd[cmd.index("--out") + 1])
        # uber-apk-signer 1.3.0 with --skipZipAlign: '<stem>-debugSigned.apk' plus its v4 sidecar
        shutil.copy(apk, out_dir / (apk.stem + "-debugSigned.apk"))
        (out_dir / (apk.stem + "-debugSigned.apk.idsig")).write_bytes(b"idsig")
        import subprocess
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(signing.subprocess, "run", fake_run)
    monkeypatch.setenv("ANDROID_RE_MCP_HOME", str(tmp_path / "home"))
    res = signing.SigningHandler()._sign_one(str(STORED_APK))
    assert res["status"] == "ok", res
    assert "--skipZipAlign" in seen["cmd"]
    assert all(o % 16384 == 0 for o in seen["offsets"].values()), seen["offsets"]
    assert res["output"]["aligned_by"].startswith("python")
    # the name callers have always had, and the sidecar follows it
    assert Path(res["output"]["signed_path"]).name == "page_size_stored-aligned-debugSigned.apk"
    assert res["output"]["idsig"] == res["output"]["signed_path"] + ".idsig"



def test_inject_gadget_signs_a_16k_aligned_copy(gadget_env, monkeypatch):  # noqa: F811
    """The single-APK inject_gadget path aligns the rebuilt APK before the signer sees it."""
    import subprocess
    from android_re_mcp.handlers.patcher import PatcherHandler
    from test_inject_gadget import _fake_java

    env = gadget_env
    _fake_java(env["tmp"], "ok")
    monkeypatch.setattr(signing, "zipalign_16k", lambda: None)
    real_run = subprocess.run
    seen: dict = {}

    def run(cmd, *a, **kw):
        if "--apks" in cmd:  # the signer: record what it was given, write its output to --out
            apk = Path(cmd[cmd.index("--apks") + 1])
            seen["cmd"], seen["offsets"] = cmd, _offsets(apk)
            out_dir = Path(cmd[cmd.index("--out") + 1])
            shutil.copy(apk, out_dir / (apk.stem + "-debugSigned.apk"))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        proc = real_run(cmd, *a, **kw)
        if "b" in cmd and "-o" in cmd:  # apktool b: the rebuilt APK is the stored-.so fixture
            shutil.copy(STORED_APK, cmd[cmd.index("-o") + 1])
        return proc

    monkeypatch.setattr(subprocess, "run", run)
    body = PatcherHandler().inject_gadget({"apk_path": str(env["apk"]), "gadget_path": str(env["gadget"])})["output"]
    assert body["signed"] is True, body
    assert "--skipZipAlign" in seen["cmd"]
    assert all(o % 16384 == 0 for o in seen["offsets"].values()), seen["offsets"]
    assert body["aligned_by"].startswith("python")
    assert not [p for p in env["apk"].parent.iterdir() if p.name.startswith("gadget-align-")], "scratch dir left"
