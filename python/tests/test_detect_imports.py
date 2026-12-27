"""native_detect_imports: which libraries import ptrace, access, property readers and dlopen.

The fixtures are built by fixtures/detect/build.sh. The expected import and DT_NEEDED lists are
what `readelf --dyn-syms -W` (UND entries) and `readelf -d` print for those builds.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers.sosec import SoSecHandler

FIXTURES = Path(__file__).parent / "fixtures" / "detect"
DETECT_UND = ["__cxa_atexit", "__cxa_finalize", "__register_atfork", "__system_property_get", "access", "dlopen", "ptrace"]
PLAIN_UND = ["__cxa_atexit", "__cxa_finalize", "__register_atfork", "strlen"]


def run(**args) -> dict:
    return SoSecHandler().native_detect_imports(args)


@pytest.mark.parametrize("abi", ["arm64", "armv7"])
def test_imports_match_readelf(abi):
    imports, needed = SoSecHandler._dynamic_imports(FIXTURES / f"libdetect_{abi}.so")
    assert imports == DETECT_UND and needed == ["libdl.so", "libc.so"]
    imports, needed = SoSecHandler._dynamic_imports(FIXTURES / f"libplain_{abi}.so")
    assert imports == PLAIN_UND and needed == ["libdl.so", "libc.so"]


def test_single_library():
    result = run(so_path=str(FIXTURES / "libdetect_arm64.so"))
    assert result["status"] == "ok"
    out = result["output"]
    lib = out["libs"][0]
    assert lib["imports_of_interest"] == ["__system_property_get", "access", "dlopen", "ptrace"]
    assert lib["categories"] == ["debugger", "dynamic loading", "file probe", "system property"]
    assert lib["imports_total"] == 7
    assert out["by_import"] == {"ptrace": ["libdetect_arm64.so"], "access": ["libdetect_arm64.so"],
                                "__system_property_get": ["libdetect_arm64.so"], "dlopen": ["libdetect_arm64.so"]}
    assert "abi" not in out
    plain = run(so_path=str(FIXTURES / "libplain_arm64.so"))["output"]
    assert plain["libs"][0]["imports_of_interest"] == [] and plain["with_imports_of_interest"] == 0


def _apk(tmp_path: Path) -> Path:
    apk = tmp_path / "multi.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.write(FIXTURES / "libdetect_arm64.so", "lib/arm64-v8a/libdetect.so")
        zf.write(FIXTURES / "libplain_arm64.so", "lib/arm64-v8a/libplain.so")
        zf.writestr("lib/arm64-v8a/libnotelf.so", b"PK\x03\x04 not a library")
        zf.write(FIXTURES / "libdetect_armv7.so", "lib/armeabi-v7a/libdetect.so")
        zf.write(FIXTURES / "libdetect_arm64.so", "assets/lib/arm64-v8a/libdecoy.so")
    return apk


def test_apk_reads_every_library_of_one_abi(tmp_path):
    apk = _apk(tmp_path)
    out = run(apk_path=str(apk))["output"]
    assert out["abi"] == "arm64-v8a"
    assert [lib["lib"] for lib in out["libs"]] == ["libdetect.so", "libplain.so"]
    assert out["not_elf"] == ["libnotelf.so"]
    assert out["with_imports_of_interest"] == 1
    v7 = run(apk_path=str(apk), abi="armeabi-v7a")["output"]
    assert [lib["lib"] for lib in v7["libs"]] == ["libdetect.so"] and v7["abi"] == "armeabi-v7a"
    none = run(apk_path=str(apk), abi="x86_64")["output"]
    assert none["libs_analyzed"] == 0 and none["libs"] == []


def _strip_section_headers(data: bytes) -> bytes:
    out = bytearray(data)
    if out[4] == 2:
        out[0x28:0x30] = b"\x00" * 8
        out[0x3C:0x40] = b"\x00" * 4
    else:
        out[0x20:0x24] = b"\x00" * 4
        out[0x30:0x34] = b"\x00" * 4
    return bytes(out)


@pytest.mark.parametrize("abi", ["arm64", "armv7"])
def test_sectionless_library_reads_through_pt_dynamic(tmp_path, abi):
    so = tmp_path / "libstripped.so"
    so.write_bytes(_strip_section_headers((FIXTURES / f"libdetect_{abi}.so").read_bytes()))
    assert SoSecHandler._dynamic_imports(so) == (DETECT_UND, ["libdl.so", "libc.so"])


def test_corrupted_section_headers_fall_back_to_pt_dynamic(tmp_path):
    """A packer pointed .dynsym's sh_link at a non-string section (met in a real library)."""
    data = bytearray((FIXTURES / "libdetect_arm64.so").read_bytes())
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    for i in range(shnum):
        base = shoff + i * shentsize
        if struct.unpack_from("<I", data, base + 4)[0] == 11:  # SHT_DYNSYM
            struct.pack_into("<I", data, base + 40, 0)  # sh_link -> section 0 (SHT_NULL)
    so = tmp_path / "libcorrupt.so"
    so.write_bytes(bytes(data))
    assert SoSecHandler._dynamic_imports(so) == (DETECT_UND, ["libdl.so", "libc.so"])


def test_no_dynamic_symbols_is_skipped_packed_not_empty(tmp_path):
    data = bytearray(_strip_section_headers((FIXTURES / "libdetect_arm64.so").read_bytes()))
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(phnum):
        base = phoff + i * phentsize
        if struct.unpack_from("<I", data, base)[0] == 2:  # PT_DYNAMIC -> PT_NULL
            struct.pack_into("<I", data, base, 0)
    so = tmp_path / "libpacked.so"
    so.write_bytes(bytes(data))
    out = run(so_path=str(so))["output"]
    assert out["libs"] == [] and out["libs_analyzed"] == 0
    assert out["skipped_packed"][0]["lib"] == "libpacked.so"
    assert "no dynamic symbol table" in out["skipped_packed"][0]["reason"]


def test_bad_inputs(tmp_path):
    assert run()["status"] == "error"
    assert run(so_path=str(tmp_path / "missing.so"))["status"] == "error"
    notelf = tmp_path / "x.so"
    notelf.write_bytes(b"hello")
    assert run(so_path=str(notelf))["status"] == "error"
    truncated = tmp_path / "libtrunc.so"
    truncated.write_bytes((FIXTURES / "libdetect_arm64.so").read_bytes()[:200])
    out = run(so_path=str(truncated))["output"]
    assert out["libs"] == [] and out["skipped_packed"]
    broken = tmp_path / "broken.apk"
    broken.write_bytes(b"not a zip")
    assert run(apk_path=str(broken))["status"] == "error"
