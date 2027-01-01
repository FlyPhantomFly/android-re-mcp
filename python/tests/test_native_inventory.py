"""Hermetic tests for the E-PY-14 native-library fold-in.

The npm android_native_libraries machinery (known-lib table, ELF header
inspection, per-ABI inventory) now lives in handlers/native.py and rides
along in rasp_identify. ELF fixtures are crafted by hand — no real .so
files needed.
"""

import os
import sys
import zipfile
from pathlib import Path

import pytest


from android_re_mcp.handlers.native import (
    _KNOWN_ANDROID_LIBS,
    apk_native_inventory,
    inspect_elf,
    match_known_lib,
)

EM_AARCH64 = 183
ET_DYN = 3


def _elf64(section_names: list[str], stripped: bool = False) -> bytes:
    """Craft a minimal 64-bit little-endian ARM64 ELF (DYN) by hand."""
    header = bytearray(0x40)
    header[:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # little-endian
    header[0x10:0x12] = ET_DYN.to_bytes(2, "little")
    header[0x12:0x14] = EM_AARCH64.to_bytes(2, "little")
    if stripped:
        # shoff (0x28) and shnum (0x3c) stay zero
        return bytes(header)

    shnum = len(section_names) + 2  # NULL + .shstrtab + named sections
    shentsize = 0x40
    shoff = 0x40
    strtab = bytearray(b"\x00.shstrtab\x00")
    name_offsets: dict[str, int] = {}
    for name in section_names:
        name_offsets[name] = len(strtab)
        strtab += name.encode() + b"\x00"
    strtab_off = shoff + shnum * shentsize

    buf = bytearray(strtab_off + len(strtab))
    buf[:0x40] = header
    buf[0x28:0x30] = shoff.to_bytes(8, "little")
    buf[0x3A:0x3C] = shentsize.to_bytes(2, "little")
    buf[0x3C:0x3E] = shnum.to_bytes(2, "little")
    buf[0x3E:0x40] = (1).to_bytes(2, "little")  # shstrndx = 1 (.shstrtab)

    def shdr(index: int, name_off: int, sh_type: int, off: int = 0, size: int = 0) -> None:
        base = shoff + index * shentsize
        buf[base:base + 4] = name_off.to_bytes(4, "little")
        buf[base + 4:base + 8] = sh_type.to_bytes(4, "little")
        buf[base + 0x18:base + 0x20] = off.to_bytes(8, "little")
        buf[base + 0x20:base + 0x28] = size.to_bytes(8, "little")

    shdr(0, 0, 0)                              # SHT_NULL
    shdr(1, 1, 3, strtab_off, len(strtab))     # .shstrtab (STRTAB); its name sits at strtab offset 1
    for j, name in enumerate(section_names):
        shdr(2 + j, name_offsets[name], 1)     # PROGBITS
    buf[strtab_off:strtab_off + len(strtab)] = strtab
    return bytes(buf)


def _write_apk(tmp_path: Path, name: str, files: dict[str, bytes]) -> str:
    apk_path = tmp_path / name
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, data in files.items():
            zf.writestr(fname, data)
    return str(apk_path)


def test_inspect_elf_parses_section_names():
    elf = inspect_elf(_elf64([".text", ".rodata", ".data"]))
    assert elf["ok"] is True
    assert elf["machine"] == "ARM64"
    assert "64-bit ARM64, DYN (shared object)" in elf["detail"]
    assert elf["shnum"] == 5  # NULL + .shstrtab + 3 named
    assert set(elf["sections"]) == {".shstrtab", ".text", ".rodata", ".data"}


def test_inspect_elf_stripped_and_32bit():
    stripped = inspect_elf(_elf64([], stripped=True))
    assert stripped["ok"] is True
    assert stripped["shnum"] == 0
    assert stripped["note"] == (
        "no section-header table (stripped or packed — common for packer/RASP payloads)"
    )

    # 32-bit variant: shoff/shnum/shstrndx at the ELF32 offsets
    buf = bytearray(0x34)
    buf[:4] = b"\x7fELF"
    buf[4] = 1  # ELFCLASS32
    buf[5] = 1
    buf[0x10:0x12] = (3).to_bytes(2, "little")
    buf[0x12:0x14] = (40).to_bytes(2, "little")  # EM_ARM
    elf32 = inspect_elf(bytes(buf))
    assert elf32["ok"] is True
    assert "32-bit ARM" in elf32["detail"]


def test_inspect_elf_degrades_without_throwing():
    assert inspect_elf(b"not an elf at all, just bytes")["ok"] is False
    assert "missing" in inspect_elf(b"\x00\x01\x02\x03")["detail"]

    # valid magic + class but truncated below the fixed header size
    truncated = bytearray(0x34)
    truncated[:4] = b"\x7fELF"
    truncated[4] = 2
    truncated[5] = 1
    out = inspect_elf(bytes(truncated))
    assert out["ok"] is False
    assert "truncated" in out["detail"]

    # big-endian ELF is rejected with the npm wording
    be = bytearray(b"\x7fELF" + bytes(0x40))
    be[4], be[5] = 2, 2
    assert "big-endian" in inspect_elf(bytes(be))["detail"]


def test_known_lib_table_matches_npm():
    """Pattern rows, labels and kinds ported verbatim from the npm table."""
    assert len(_KNOWN_ANDROID_LIBS) == 31
    cases = {
        "libjiagu_x86.so": ("Qihoo 360 Jiagu (加固)", "packer"),
        "libDexHelper.so": ("SecNeo", "packer"),
        "libSecShell-x86.so": ("Bangcle (梆梆安全)", "packer"),
        "libDexProtector.so": ("DexProtector", "packer"),
        "libAppGuard.so": ("AppGuard (INKA Entworks)", "rasp"),
        "libsgmainso-6.4.43.so": ("Alibaba SecurityGuard (聚安全)", "rasp"),
        "libflutter.so": ("Flutter engine", "framework"),
        "libunity.so": ("Unity engine", "framework"),
        "libil2cpp.so": ("Unity IL2CPP", "framework"),
        "libBugly.so": ("Tencent Bugly (crash reporting)", "sdk"),
        "libc++_shared.so": ("NDK libc++ runtime", "runtime"),
        "libhoudini.so": ("Intel ARM translation layer", "runtime"),
    }
    for basename, (label, kind) in cases.items():
        got = match_known_lib(basename)
        assert got == {"label": label, "kind": kind}, basename
    # npm's per-row case-insensitivity is preserved (only where npm set /i)
    assert match_known_lib("LIBJIAGU.so")["label"] == "Qihoo 360 Jiagu (加固)"
    assert match_known_lib("libvplayer.so") is None  # unrecognised


def test_apk_native_inventory_end_to_end(tmp_path):
    good = _elf64([".text", ".rodata"])
    stripped = _elf64([], stripped=True)
    apk = _write_apk(tmp_path, "app.apk", {
        "AndroidManifest.xml": b"stub",
        "classes.dex": b"dex",
        "lib/arm64-v8a/libflutter.so": good,
        "lib/armeabi-v7a/libjiaguv3.so": stripped,
        "lib/x86/libvendor_unknown.so": b"\x7fELF-garbage-not-really",
        "res/layout/main.xml": b"<layout/>",
    })
    inv = apk_native_inventory(apk)
    assert inv["no_native_code"] is False
    assert list(inv["by_abi"]) == ["arm64-v8a", "armeabi-v7a", "x86"]

    flutter = inv["by_abi"]["arm64-v8a"][0]
    assert flutter["identified"] == {"label": "Flutter engine", "kind": "framework"}
    assert flutter["elf"]["machine"] == "ARM64"

    jiagu = inv["by_abi"]["armeabi-v7a"][0]
    assert jiagu["identified"]["kind"] == "packer"
    assert jiagu["elf"]["note"] and "no section-header table" in jiagu["elf"]["note"]

    unknown = inv["by_abi"]["x86"][0]
    assert unknown["identified"] is None
    assert unknown["elf"]["ok"] is False  # truncated garbage → degraded, not thrown

    # packer hit (with the ELF note) and only that one → protection signals
    assert inv["protection_signals"] == [
        "libjiaguv3.so: Qihoo 360 Jiagu (加固) (packer) — "
        "no section-header table (stripped or packed — common for packer/RASP payloads)"
    ]
    s = inv["summary"]
    assert (s["total"], s["abis"], s["identified"]) == (3, 3, 2)
    assert (s["packer"], s["framework"], s["rasp"], s["sdk"], s["runtime"]) == (1, 1, 0, 0, 0)


def test_apk_native_inventory_empty_and_missing(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda *_a, **_k: None)
    apk = _write_apk(tmp_path, "plain.apk", {"AndroidManifest.xml": b"stub", "classes.dex": b"dex"})
    inv = apk_native_inventory(apk)
    assert inv["no_native_code"] is True
    assert inv["note"] == "No lib/<abi>/*.so entries — the APK ships no native code."
    assert inv["protection_signals"] == [] and inv["summary"]["total"] == 0

    bad = apk_native_inventory(str(tmp_path / "missing.apk"))
    assert "error" in bad and "not found" in bad["error"] or "No such file" in bad["error"]


def test_rasp_identify_folds_in_native_inventory(tmp_path, monkeypatch):
    from android_re_mcp.handlers.rasp import RaspHandler

    monkeypatch.setattr("shutil.which", lambda *_a, **_k: None)  # skip the apkid strategy
    apk = _write_apk(tmp_path, "packed.apk", {
        "AndroidManifest.xml": b"stub",
        "lib/arm64-v8a/libjiaguv3.so": _elf64([], stripped=True),
        "lib/arm64-v8a/libflutter.so": _elf64([".text"]),
    })
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    hit = next(d for d in out["detected"] if d["vendor"] == "Qihoo 360 Jiagu (加固)")
    assert hit["confidence"] == "high" and hit["signals"] == ["libjiaguv3.so"]
    assert out["protection_tier"] == "protected"
    assert out["primary_rasp"] == "Qihoo 360 Jiagu (加固)"

    native = out["native_libraries"]
    assert native["summary"]["total"] == 2
    assert native["summary"]["packer"] == 1 and native["summary"]["framework"] == 1
    assert len(native["protection_signals"]) == 1


def test_rasp_identify_missing_apk_is_an_error(tmp_path, monkeypatch):
    """A missing or unreadable APK is an error, not a silent ok/tier:none."""
    from android_re_mcp.handlers.rasp import RaspHandler

    monkeypatch.setattr("shutil.which", lambda *_a, **_k: None)
    out = RaspHandler().rasp_identify({"apk_path": str(tmp_path / "nope.apk")})
    assert out["status"] == "error", out
    assert "not found" in out["error"]
    out2 = RaspHandler().rasp_identify({"apk_path": ""})
    assert out2["status"] == "error", out2


def test_rasp_identify_matches_whole_basenames_not_substrings(tmp_path, monkeypatch):
    from android_re_mcp.handlers.rasp import RaspHandler

    monkeypatch.setattr("shutil.which", lambda *_a, **_k: None)
    # "libguard" (an Arxan pattern) must not match libguardian_sdk.so
    apk = _write_apk(tmp_path, "guardian.apk", {
        "AndroidManifest.xml": b"stub",
        "lib/arm64-v8a/libguardian_sdk.so": _elf64([], stripped=True),
    })
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    assert out["detected"] == [], out["detected"]

    # ...but the real libguard.so still identifies Arxan
    apk2 = _write_apk(tmp_path, "guard.apk", {
        "AndroidManifest.xml": b"stub",
        "lib/arm64-v8a/libguard.so": _elf64([], stripped=True),
    })
    out2 = RaspHandler().rasp_identify({"apk_path": apk2})["output"]
    assert any(d["vendor"] == "arxan" for d in out2["detected"]), out2["detected"]


def test_rasp_identify_package_name_patterns_cannot_match_zip_paths(tmp_path, monkeypatch):
    """Package-name signatures (com.guardsquare, no.promon, ...) never appear
    in slash-separated zip entry names; keeping them produced phantom hits
    through dot-slash mixes and noise. They must not drive detections."""
    from android_re_mcp.handlers.rasp import RaspHandler

    monkeypatch.setattr("shutil.which", lambda *_a, **_k: None)
    apk = _write_apk(tmp_path, "pkgs.apk", {
        "AndroidManifest.xml": b"stub",
        "com/guardsquare/kit/assets.bin": b"marker",
        "no/promon/shield.cfg": b"marker",
        "lib/arm64-v8a/libzimperium.so": _elf64([], stripped=True),
    })
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    vendors = {d["vendor"] for d in out["detected"]}
    assert vendors == {"zimperium"}, vendors


def test_rasp_identify_apkid_matches_only_finding_lines(tmp_path, monkeypatch):
    """apkid echoes the input path in its output; a path carrying a vendor
    word must not become a detection."""
    import os as _os
    from android_re_mcp.handlers.rasp import RaspHandler

    fake = tmp_path / "bin"
    fake.mkdir()
    script = fake / "apkid"
    script.write_text(
        "#!/bin/sh\n"
        'echo "[+] $1"\n'
        'echo " |- lib/arm64-v8a/libx.so | packer | SomeVendor"\n')
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(fake) + _os.pathsep + _os.environ["PATH"])

    lab = tmp_path / "zimperium_lab"
    lab.mkdir()
    apk = lab / "app.apk"
    apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    out = RaspHandler().rasp_identify({"apk_path": str(apk)})["output"]
    # the path is printed but contains no finding line vendor words
    vendors = {d["vendor"] for d in out["detected"] if d["confidence"] == "medium"}
    assert vendors == set(), vendors


def test_protection_tier_depends_on_kind_and_confidence(tmp_path, monkeypatch):
    from android_re_mcp.handlers.rasp import RaspHandler

    monkeypatch.setattr("shutil.which", lambda *_a, **_k: None)
    # one packer (high confidence, kind=packer) is not an "enterprise" tier
    apk = _write_apk(tmp_path, "one.apk", {
        "AndroidManifest.xml": b"stub",
        "lib/arm64-v8a/libjiaguv3.so": _elf64([], stripped=True),
    })
    out = RaspHandler().rasp_identify({"apk_path": apk})["output"]
    assert out["protection_tier"] == "protected", out["protection_tier"]
    assert out["protection_tier_detail"], out

    # two detections (RASP + packer) stay enterprise
    apk2 = _write_apk(tmp_path, "two.apk", {
        "AndroidManifest.xml": b"stub",
        "lib/arm64-v8a/libjiaguv3.so": _elf64([], stripped=True),
        "lib/arm64-v8a/libshieldit.so": _elf64([], stripped=True),
    })
    out2 = RaspHandler().rasp_identify({"apk_path": apk2})["output"]
    assert out2["protection_tier"] == "enterprise", out2["protection_tier"]


def test_rasp_bypass_labels_the_generic_fallback():
    """promon has no integrity script; the generic fallback used to wear the
    requested vendor's name with no indication it was generic."""
    from android_re_mcp.handlers.rasp import RaspHandler

    out = RaspHandler().rasp_bypass({"rasp_type": "promon", "protection": "frida_detection"})
    assert out["status"] == "ok", out
    assert out["output"].get("fallback") is True, out["output"]
    assert "generic" in out["output"].get("note", "").lower(), out["output"]
    # a vendor-specific hit is NOT a fallback
    out2 = RaspHandler().rasp_bypass({"rasp_type": "promon", "protection": "root_detection"})
    assert out2["output"].get("fallback") is False, out2["output"]


# ── R4-7: native_disasm target keeps radare2 operators out ───────────────

class FakeR2Proc:
    returncode = 0
    stdout = "disasm"
    stderr = ""


def _disasm_target(monkeypatch, target):
    """Run native_disasm with r2 'present' and subprocess captured."""
    from android_re_mcp.handlers import native as native_mod

    captured = {}
    so = native_mod.scratch_dir("r4t7") / "libprobe.so"
    so.parent.mkdir(parents=True, exist_ok=True)
    so.write_bytes(b"\x7fELF fake")

    def fake_run(argv, **kw):
        captured["argv"] = argv
        return FakeR2Proc()

    monkeypatch.setattr(native_mod.shutil, "which", lambda name: "/usr/bin/r2")
    monkeypatch.setattr(native_mod.subprocess, "run", fake_run)
    out = native_mod.NativeHandler().native_disasm(
        {"so_path": str(so), "target": target, "n_instructions": 4})
    return out, captured


def test_disasm_target_refuses_radare2_iterators(monkeypatch):
    for bad in ("foo@@bar", "@@@", "sym@x", "a;b", "x!y"):
        out, _ = _disasm_target(monkeypatch, bad)
        assert out["status"] == "error", f"{bad!r} was not refused"
        assert "target must be" in out["error"]


def test_disasm_target_accepts_plain_symbol_offset_and_plt(monkeypatch):
    # radare2 names a PLT stub sym.imp.<name>, so foo@plt seeks there
    for good, seek in (("foo", "sym.foo"), ("_Z3barv", "sym._Z3barv"), ("0x1234", "0x1234"),
                       ("0xdeadbeef", "0xdeadbeef"), ("foo@plt", "sym.imp.foo")):
        out, captured = _disasm_target(monkeypatch, good)
        assert out["status"] == "ok", f"{good!r} was refused: {out.get('error')}"
        assert f"@ {seek};" in captured["argv"][-2]  # argv: r2, options, -c, cmds, the library
        assert "@@" not in captured["argv"][-2]


def test_disasm_target_rejects_oversized_symbol(monkeypatch):
    out, _ = _disasm_target(monkeypatch, "a" * 197)
    assert out["status"] == "error"
    out, _ = _disasm_target(monkeypatch, "a" * 196 + "@plt")
    assert out["status"] == "ok"


# ── R7-5: _parse_readelf uses the -W columns; fallback still exists ──────

def test_parse_readelf_on_real_output_fixture():
    """A committed capture of real `readelf -W --dyn-syms` output."""
    from android_re_mcp.handlers.native import NativeHandler

    fixture = Path(__file__).parent / "fixtures" / "readelf_dynsyms.txt"
    exports = NativeHandler()._parse_readelf(fixture.read_text())
    assert len(exports) > 50, f"the fixture yielded {len(exports)} symbols"
    names = {e["name"] for e in exports}
    assert "inflateEnd" in names and "crc32_z" in names
    assert "free" not in names and "__snprintf_chk" not in names, "UND (imports) leaked in"
    assert not any("@" in e["name"] for e in exports), "version display suffixes not stripped"
    for e in exports:
        assert e["type"] in ("FUNC", "OBJECT")
        assert e["bind"] in ("GLOBAL", "WEAK", "LOCAL")
        assert set(e) == {"name", "type", "size", "bind"}


def test_get_exports_uses_readelf_when_present():
    """Real readelf + a real ELF: non-empty exports with the readelf shape."""
    import shutil

    from android_re_mcp.handlers import native as native_mod

    if not shutil.which("readelf"):
        pytest.skip("readelf not installed")
    elf = Path(sys.executable)
    if elf.read_bytes()[:4] != b"\x7fELF":
        pytest.skip("sys.executable is not an ELF here")
    exports = native_mod.NativeHandler()._get_exports(elf)
    assert len(exports) > 0
    assert {"name", "type", "size", "bind"} == set(exports[0])


def test_get_exports_falls_back_when_readelf_yields_nothing(tmp_path, monkeypatch):
    """A 'readelf' that succeeds and prints nothing must not be the final
    answer when the file has a dynamic symbol table: nm/pure-ELF answer."""
    from android_re_mcp.handlers import native as native_mod

    for fake_output in ("#!/bin/sh\nexit 0\n", "#!/bin/sh\nexit 1\n"):
        fake = tmp_path / "readelf"
        fake.write_text(fake_output)
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])

        elf = tmp_path / "lib.so"
        # a real ELF with a dynamic symbol table (sys.executable is Mach-O on macOS and PE on Windows)
        elf.write_bytes((Path(__file__).parent / "fixtures" / "libjni_fixture.so").read_bytes())
        exports = native_mod.NativeHandler()._get_exports(elf)
        assert exports, f"the fallback chain produced nothing (readelf script: {fake_output!r})"
