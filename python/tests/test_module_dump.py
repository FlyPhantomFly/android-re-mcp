"""module_dump and so_reconstruct (ADH-13): maps parsing, module selection, the ELF rebuild, and
the device side with adb faked. The maps text is what the Android 16 emulator printed for NIO 3.9.0
(SecNeo libDexHelper-x86.so) and Settings (libjnigraphics.so), and what f982678d printed for NIO's arm64
libDexHelper.so; the ELFs are the detect fixtures."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import module_dump as core
from android_re_mcp.handlers.dynamic import DynamicHandler

FIX = Path(__file__).parent / "fixtures"
NIO_MAPS = (FIX / "module_dump" / "nio_maps.txt").read_text()
SETTINGS_MAPS = (FIX / "module_dump" / "settings_maps.txt").read_text()
PHONE_MAPS = (FIX / "module_dump" / "nio_phone_maps.txt").read_text()
HIDDEN_HEADERS = (FIX / "module_dump" / "nio_hidden_elf_headers.bin").read_bytes()  # ELF + program headers only
PAGE = 0x1000


def test_maps_lines_parse_with_and_without_a_path():
    rows = core.parse_maps(NIO_MAPS)
    assert rows[1]["perms"] == "rwxp" and rows[1]["path"].endswith("/lib/arm64/libDexHelper-x86.so")
    assert rows[3]["file_offset"] == 0x137000
    assert rows[0]["path"] == "" and rows[4]["path"] == "[anon:.bss]"


def test_the_module_takes_its_bss_and_nothing_outside_its_span():
    picked, paths = core.select_module(core.parse_maps(NIO_MAPS), "libDexHelper-x86.so")
    assert len(paths) == 1
    assert [hex(r["start"]) for r in picked] == [
        "0x70ee95478000", "0x70ee955b0000", "0x70ee955b3000", "0x70ee955bc000", "0x70ee955c4000",
        "0x70ee955c8000", "0x70ee955dc000"]



def test_bss_after_the_last_file_mapping_is_taken():
    rows = [r for r in core.parse_maps(NIO_MAPS) if r["start"] != 0x70ee955dc000]  # as if the lib ended at .bss
    picked, _ = core.select_module(rows, "libDexHelper-x86.so")
    assert hex(picked[-1]["end"]) == "0x70ee955dc000" and len(picked) == 6

def test_page_size_compat_padding_is_kept_as_a_gap():
    picked, paths = core.select_module(core.parse_maps(SETTINGS_MAPS), "libjnigraphics.so")
    assert [r["perms"] for r in picked] == ["r--p", "---p", "r-xp", "---p", "r--p"]
    assert core.describe_region(picked[1], paths[0]).startswith("reserved gap")


def test_on_the_phone_the_image_stops_at_the_first_foreign_mapping():
    """f982678d, NIO 3.9.0, arm64 libDexHelper.so: the PT_LOADs end at 0x7637499000 + 0x1186d0; the page
    at 0x779ae7a000 (file offset 0x18000) is SecNeo mapping its own file again, 95 GB further on."""
    picked, paths = core.select_module(core.parse_maps(PHONE_MAPS), "libDexHelper.so")
    inside = [r for r in picked if not r.get("outside")]
    assert hex(inside[0]["start"]) == "0x7637465000" and hex(inside[-1]["end"]) == "0x76375b2000"
    assert [hex(r["start"]) for r in picked if r.get("outside")] == ["0x779ae7a000"]
    assert core.describe_region(picked[-1], paths[0]).startswith("another mapping of the library file")


def test_a_library_loaded_twice_is_ambiguous():
    rows = core.parse_maps(PHONE_MAPS)
    head = next(r for r in rows if r["path"].endswith("libDexHelper.so"))
    again = dict(head, start=0x10000, end=0x1b000)
    assert core.select_module(rows + [again], "libDexHelper.so") == ([], [head["path"]])


def test_a_name_mapped_from_two_paths_is_ambiguous_and_an_absent_one_is_empty():
    rows = core.parse_maps(SETTINGS_MAPS)
    twin = dict(rows[1], start=0x1000, end=0x2000, path="/vendor/lib64/libjnigraphics.so")
    assert core.select_module(rows + [twin], "libjnigraphics.so")[0] == []
    assert core.select_module(rows + [twin], "libjnigraphics.so")[1] == [
        "/system/lib64/libjnigraphics.so", "/vendor/lib64/libjnigraphics.so"]
    assert core.select_module(rows, "libnothere.so") == ([], [])


def _loads(elf: bytes):
    e = ELFFile(io.BytesIO(elf))
    return [s.header for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]


def _map_like_the_linker(elf: bytes, base: int, folder: Path, decrypt: bool = True, drop: int | None = None) -> dict:
    """Regions as the linker maps the PT_LOADs (page-rounded, BSS zero), written as a module_dump manifest.
    With *decrypt*, the executable segment's bytes are changed in "memory" so the test can tell
    memory from file; *drop* leaves one region out."""
    regions = []
    for i, p in enumerate(_loads(elf)):
        lo, hi = p.p_vaddr & ~(PAGE - 1), (p.p_vaddr + p.p_memsz + PAGE - 1) & ~(PAGE - 1)
        mem = bytearray(hi - lo)
        start = p.p_vaddr - lo
        mem[start:start + p.p_filesz] = elf[p.p_offset:p.p_offset + p.p_filesz]
        if decrypt and p.p_flags & 1:
            for k in range(start, start + p.p_filesz):
                mem[k] ^= 0x5A
        if i == drop:
            continue
        name = f"{base + lo:x}.bin"
        (folder / name).write_bytes(mem)
        regions.append({"start": f"{base + lo:#x}", "end": f"{base + hi:#x}", "perms": "r-xp", "file": name})
    manifest = {"module": "libx.so", "base": f"{base:#x}", "regions": regions}
    (folder / "manifest.json").write_text(json.dumps(manifest))
    return manifest


@pytest.mark.parametrize("lib, elf_class", [("libdetect_arm64.so", "ELF64"), ("libdetect_armv7.so", "ELF32")])
def test_the_rebuild_holds_memory_bytes_at_file_offset_equal_to_vaddr(tmp_path, lib, elf_class):
    elf = (FIX / "detect" / lib).read_bytes()
    manifest = _map_like_the_linker(elf, 0x7000_0000_0000 if elf_class == "ELF64" else 0xE000_0000, tmp_path)
    image, report = core.reconstruct(manifest, tmp_path)
    assert report["elf_class"] == elf_class and report["gaps"] == []
    out = ELFFile(io.BytesIO(image))
    assert out.num_sections() == 0 and out["e_shoff"] == 0
    for p, q in zip(_loads(elf), (s.header for s in out.iter_segments() if s["p_type"] == "PT_LOAD"), strict=True):
        assert q.p_offset == q.p_vaddr == p.p_vaddr and q.p_filesz == p.p_memsz
        # the ELF header and program headers are rewritten; everything after them is memory as dumped
        skip = out["e_phoff"] + out["e_phnum"] * out["e_phentsize"] if p.p_vaddr == 0 else 0
        got = image[p.p_vaddr + skip:p.p_vaddr + p.p_filesz]
        want = bytes(b ^ 0x5A if p.p_flags & 1 else b
                     for b in elf[p.p_offset + skip:p.p_offset + p.p_filesz])
        assert got == want
    dyn = next(s for s in out.iter_segments() if isinstance(s, DynamicSegment))
    original = next(s for s in ELFFile(io.BytesIO(elf)).iter_segments() if isinstance(s, DynamicSegment))
    assert sum(1 for _ in dyn.iter_symbols()) == sum(1 for _ in original.iter_symbols())


def test_missing_segment_bytes_are_reported_as_gaps(tmp_path):
    elf = (FIX / "detect" / "libdetect_arm64.so").read_bytes()
    last = len(_loads(elf)) - 1
    manifest = _map_like_the_linker(elf, 0x7000_0000_0000, tmp_path, drop=last)
    _, report = core.reconstruct(manifest, tmp_path)
    p = _loads(elf)[last]
    assert report["gaps"] == [{"address": f"{0x7000_0000_0000 + p.p_vaddr:#x}", "offset": f"{p.p_vaddr:#x}",
                               "size": p.p_filesz}]


def test_a_dump_without_the_elf_header_or_with_a_foreign_file_name_is_refused(tmp_path):
    elf = (FIX / "detect" / "libdetect_arm64.so").read_bytes()
    manifest = _map_like_the_linker(elf, 0x7000_0000_0000, tmp_path, drop=0)
    with pytest.raises(core.ReconstructError, match="no ELF header"):
        core.reconstruct(manifest, tmp_path)
    manifest = _map_like_the_linker(elf, 0x7000_0000_0000, tmp_path)
    manifest["regions"][0]["file"] = "../manifest.json"
    with pytest.raises(core.ReconstructError, match="plain file name"):
        core.reconstruct(manifest, tmp_path)


def test_so_reconstruct_writes_beside_the_manifest_and_names_bad_input(tmp_path):
    elf = (FIX / "detect" / "libdetect_arm64.so").read_bytes()
    _map_like_the_linker(elf, 0x7000_0000_0000, tmp_path)
    out = DynamicHandler.so_reconstruct({"manifest_path": str(tmp_path / "manifest.json")})["output"]
    assert out["output_path"] == str(tmp_path / "libx.reconstructed.so") and Path(out["output_path"]).is_file()
    assert out["dynamic_symbols"] > 0 and "warning" not in out
    (tmp_path / "bad.json").write_text("{}")
    bad = DynamicHandler.so_reconstruct({"manifest_path": str(tmp_path / "bad.json")})
    assert bad["status"] == "error" and bad["reason"] == "bad_dump"


# ── the device side, adb faked ────────────────────────────────────────────


@pytest.fixture
def device(monkeypatch, tmp_path):
    """A fake device: *root* is 'adbd', 'su' or None; dd answers *short* bytes fewer when set."""
    monkeypatch.setenv("ANDROID_RE_MCP_HOME", str(tmp_path))
    state = {"root": "adbd", "pid": "4242", "maps": NIO_MAPS, "short": 0, "shell": [], "exec": []}

    def adb(*args, serial=None, timeout=None):
        cmd = args[-1]
        state["shell"].append(cmd)
        out = ""
        if cmd == "id":
            out = "uid=0(root)" if state["root"] == "adbd" else "uid=2000(shell)"
        elif cmd == "su -c id":
            out = "uid=0(root)" if state["root"] == "su" else ""
        elif cmd.startswith("pidof"):
            out = state["pid"]
        elif "/maps" in cmd:
            out = state["maps"]
        return subprocess.CompletedProcess(args, 0, out, "")

    def run(cmd, **kwargs):
        state["exec"].append(cmd[-1])
        count = int(cmd[-1].split("count=")[1].split()[0])
        return SimpleNamespace(stdout=b"\x90" * (count * 4096 - state["short"]), returncode=0)

    monkeypatch.setattr(device_mod, "_adb", adb)
    monkeypatch.setattr(device_mod, "_adb_device_failure", lambda tool, proc, serial: None)
    monkeypatch.setattr(subprocess, "run", run)
    return state


def test_adbd_root_reads_proc_mem_directly(device):
    out = DynamicHandler().module_dump({"package": "com.nio.nioapp", "module": "libDexHelper-x86.so"})["output"]
    assert out["base"] == "0x70ee95478000" and out["regions"] == 7
    assert f"dd if=/proc/4242/mem bs=4096 skip={0x70ee95478000 // 4096} count={0x138000 // 4096} 2>/dev/null" in device["exec"]
    assert [u["reason"] for u in out["unreadable"]] == ["not readable (---p)"]
    manifest = json.loads(Path(out["manifest_path"]).read_text())
    assert manifest["path"].endswith("libDexHelper-x86.so") and len(manifest["regions"]) == 7


def test_su_wraps_each_command(device):
    device["root"] = "su"
    DynamicHandler().module_dump({"package": "com.nio.nioapp", "module": "libDexHelper-x86.so"})
    assert "su -c 'cat /proc/4242/maps'" in device["shell"]
    assert device["exec"] and all(c.startswith("su -c 'dd if=/proc/4242/mem") for c in device["exec"])


@pytest.mark.parametrize("change, reason", [
    ({"root": None}, "no_root"), ({"pid": ""}, "not_running"), ({"maps": ""}, "maps_unreadable"),
])
def test_device_refusals(device, change, reason):
    device.update(change)
    result = DynamicHandler().module_dump({"package": "com.nio.nioapp", "module": "libDexHelper-x86.so"})
    assert result["status"] == "error" and result["reason"] == reason


def test_an_unmapped_module_and_a_short_read_are_reported(device):
    missing = DynamicHandler().module_dump({"package": "com.nio.nioapp", "module": "libnothere.so"})
    assert missing["reason"] == "module_not_found"
    device["short"] = 100
    out = DynamicHandler().module_dump({"package": "com.nio.nioapp", "module": "libDexHelper-x86.so"})["output"]
    assert any("read" in u["reason"] and "of" in u["reason"] for u in out["unreadable"])


def test_method_frida_needs_a_session(device):
    result = DynamicHandler().module_dump({"package": "com.nio.nioapp", "module": "libx.so", "method": "frida"})
    assert result["reason"] == "no_session"


@pytest.mark.parametrize("args", [
    {"package": "com.nio.nioapp", "module": "../libx.so"},
    {"package": "com.nio.nioapp", "module": "libx.so", "method": "ptrace"},
    {"package": "com.nio.nioapp", "module": "libx.so", "max_mb": 4096},
])
def test_guard_refuses_bad_module_dump_arguments(monkeypatch, args):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "runtime-extra")
    with pytest.raises(guard.GuardError):
        guard.validate("module_dump", args)


def test_the_rebuilt_file_must_be_a_so(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "runtime-extra")
    with pytest.raises(guard.GuardError):
        guard.validate("so_reconstruct", {"manifest_path": str(tmp_path / "m.json"), "output_path": str(tmp_path / "x.sh")})



def test_each_nio_region_is_described():
    rows = core.parse_maps(NIO_MAPS)
    picked, paths = core.select_module(rows, "libDexHelper-x86.so")
    described = [core.describe_region(r, paths[0]) for r in picked]
    assert described[0].startswith("file-backed, writable and executable")  # the rwxp text SecNeo decrypts
    assert described[1].startswith("reserved gap")
    assert described[2].startswith("file-backed writable data")
    assert described[3] == "zero-initialised data (.bss)"
    assert described[4].startswith("anonymous executable memory")  # rwxp [anon:.bss]
    assert described[6] == "file-backed code (text)"


def test_arch_flags_an_x86_library_shipped_in_the_arm64_folder():
    header = (FIX / "module_dump" / "dexhelper_x86_ehdr.bin").read_bytes()
    path = core.parse_maps(NIO_MAPS)[1]["path"]
    on_emulator = core.arch_of(header, path, "x86_64")
    assert on_emulator["elf_machine"] == "x86_64" and on_emulator["apk_lib_dir"] == "arm64"
    assert on_emulator["arch_note"] == "an x86_64 ELF in the APK's arm64 folder"
    on_phone = core.arch_of(header, path, "arm64-v8a")
    assert "not native to it" in on_phone["arch_note"]
    arm64 = (FIX / "detect" / "libdetect_arm64.so").read_bytes()[:64]
    assert "arch_note" not in core.arch_of(arm64, "/data/app/x/lib/arm64/libfoo.so", "arm64-v8a")


def test_the_hidden_image_is_sized_by_its_own_program_headers():
    """f982678d, NIO 3.9.0: SecNeo's arm64 loader decrypts the real DexHelper into anonymous rwxp memory
    at 0x7637331000; its PT_LOADs end at 0x10b938 + 0x28428, just below libDexHelper.so's base."""
    assert core.elf_image_size(HIDDEN_HEADERS) == 0x133d60
    assert core.elf_image_size(HIDDEN_HEADERS[:100]) is None and core.elf_image_size(b"\0" * 512) is None
    picked = core.select_anonymous(core.parse_maps(PHONE_MAPS), 0x7637331000, 0x133d60)
    assert [(hex(r["start"]), r["perms"]) for r in picked] == [
        ("0x7637331000", "rwxp"), ("0x7637438000", "rw-p"), ("0x763744d000", "rwxp"), ("0x7637451000", "rw-p")]
    assert core.describe_region(picked[0], "").startswith("anonymous executable memory: the image's code")
    assert core.describe_region(picked[1], "") == "anonymous writable memory: the image's data and .bss"
    alone = core.select_anonymous(core.parse_maps(PHONE_MAPS), 0x7637400000, None)
    assert [hex(r["start"]) for r in alone] == ["0x7637331000"]
    assert core.select_anonymous(core.parse_maps(PHONE_MAPS), 0x10, None) == []


def test_anonymous_executable_mappings_are_the_scan_candidates():
    rows = core.parse_maps(PHONE_MAPS)
    assert [hex(r["start"]) for r in rows if core.is_anonymous_exec(r)] == [
        "0x7637331000", "0x763744d000", "0x7795204000", "0x7796aaf000"]


def _elf_pages(device):
    """dd of a page at the hidden image's start answers its real headers; everything else is 0x90."""
    def run(cmd, **kwargs):
        device["exec"].append(cmd[-1])
        skip, count = (int(cmd[-1].split(k)[1].split()[0]) for k in ("skip=", "count="))
        data = bytearray(b"\x90" * count * 4096)
        if skip == 0x7637331000 // 4096:
            data[:len(HIDDEN_HEADERS)] = HIDDEN_HEADERS
        return SimpleNamespace(stdout=bytes(data), returncode=0)
    return run


def test_a_by_name_dump_points_at_the_hidden_elf_and_address_dumps_it(device, monkeypatch):
    device["maps"] = PHONE_MAPS
    monkeypatch.setattr(subprocess, "run", _elf_pages(device))
    out = DynamicHandler().module_dump({"package": "com.nio.nioapp", "module": "libDexHelper.so"})["output"]
    assert out["anonymous_elf"] == [{"start": "0x7637331000", "end": "0x7637438000", "perms": "rwxp", "path": ""}]
    out = DynamicHandler().module_dump({"package": "com.nio.nioapp", "address": "0x7637331000"})["output"]
    assert out["module"] == "anon-7637331000" and out["base"] == "0x7637331000" and out["regions"] == 4
    assert out["elf_machine"] == "arm64" and out["unreadable"] == []


@pytest.mark.parametrize("args, reason", [
    ({"module": "libDexHelper.so", "address": "0x7637331000"}, "bad_arguments"),
    ({}, "bad_arguments"),
    ({"address": "0x7637331000", "method": "frida"}, "bad_arguments"),
    ({"address": "0x10"}, "module_not_found"),
])
def test_address_refusals(device, args, reason):
    device["maps"] = PHONE_MAPS
    result = DynamicHandler().module_dump({"package": "com.nio.nioapp", **args})
    assert result["status"] == "error" and result["reason"] == reason


@pytest.mark.parametrize("args", [
    {"package": "com.nio.nioapp"},
    {"package": "com.nio.nioapp", "module": "libx.so", "address": "0x1000"},
    {"package": "com.nio.nioapp", "address": "7637331000"},
])
def test_guard_wants_one_of_module_and_address(monkeypatch, args):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "runtime-extra")
    with pytest.raises(guard.GuardError):
        guard.validate("module_dump", args)
