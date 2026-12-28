"""module_dump's pure half and so_reconstruct: pick a module's mappings, rebuild an ELF from them.

The reconstruction follows AndroidDecryptHub's ``reconstructSo`` (MIT, Copyright (c) 2026 taisuii):
lay the image out so file offset equals virtual address, copy each PT_LOAD's file bytes from memory,
leave the BSS tail zero, drop the section headers (they are not loaded) and rewrite the program
headers to match. This port also takes ELF32, and reports missing bytes instead of a short read.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path, PurePosixPath

MAX_IMAGE = 512 * 1024 * 1024  # ADH's "implausible image size" bound
_MAPS_LINE = re.compile(
    r"^([0-9a-f]+)-([0-9a-f]+)\s+([r-][w-][x-][ps])\s+([0-9a-f]+)\s+\S+\s+\d+\s*(.*)$")


def parse_maps(text: str) -> list[dict]:
    """/proc/<pid>/maps as dicts: start, end, perms, file_offset, path ('' when anonymous)."""
    rows = []
    for line in text.splitlines():
        m = _MAPS_LINE.match(line.strip())
        if m:
            rows.append({"start": int(m.group(1), 16), "end": int(m.group(2), 16), "perms": m.group(3),
                         "file_offset": int(m.group(4), 16), "path": m.group(5).strip()})
    return rows


def _between(row: dict) -> bool:
    """A mapping that may sit between a library's own: anonymous, .bss, or a no-access gap."""
    return row["perms"].startswith("---") or row["path"] in ("", "[anon:.bss]")


def select_module(rows: list[dict], module: str) -> tuple[list[dict], list[str]]:
    """The mappings of *module* (a basename) as loaded: from its file-offset-0 mapping forward while
    mappings are its own, anonymous, .bss or no-access gaps, up to the first foreign one, plus a .bss
    right after. Other mappings of the same file (a packer mapping itself again) come too, with
    ``outside`` set. Empty when the name matches several paths or the file is loaded twice; the
    second value lists the distinct paths that matched."""
    rows = sorted(rows, key=lambda r: r["start"])
    paths = sorted({r["path"] for r in rows if r["path"] and PurePosixPath(r["path"]).name == module})
    if len(paths) != 1:
        return [], paths
    own = [i for i, r in enumerate(rows) if r["path"] == paths[0]]
    heads = [i for i in own if rows[i]["file_offset"] == 0]
    if len(heads) > 1:
        return [], paths
    head = heads[0] if heads else own[0]
    picked, pending = [rows[head]], []
    for r in rows[head + 1:]:
        if r["path"] == paths[0]:
            picked += pending + [r]
            pending = []
        elif _between(r):
            pending.append(r)
        else:
            break
    for r in pending:  # a trailing .bss only when it follows directly
        if r["start"] != picked[-1]["end"] or r["perms"].startswith("---"):
            break
        picked.append(r)
    inside = {id(r) for r in picked}
    picked += [dict(rows[i], outside=True) for i in own if id(rows[i]) not in inside]
    return sorted(picked, key=lambda r: r["start"]), paths


def is_anonymous_exec(row: dict) -> bool:
    """A private executable mapping with no file behind it: where a loader puts code it decrypted."""
    path = row["path"]
    return ("x" in row["perms"] and row["perms"].endswith("p")
            and (path == "" or path.startswith("[anon:") or path.startswith("/memfd:") or path.endswith("(deleted)")))


def elf_image_size(header: bytes) -> int | None:
    """The span the PT_LOADs of the ELF at the start of *header* cover, when its program headers lie in
    *header* (they sit right after the ELF header in every linker's output); None if not an ELF."""
    if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] not in (1, 2) or header[5] != 1:
        return None
    is64 = header[4] == 2
    phoff = struct.unpack_from("<Q" if is64 else "<I", header, 32 if is64 else 28)[0]
    phentsize, phnum = struct.unpack_from("<HH", header, 54 if is64 else 42)
    if not 0 < phnum <= 128 or phentsize < (56 if is64 else 32) or phoff + phnum * phentsize > len(header):
        return None
    ends = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if struct.unpack_from("<I", header, o)[0] == 1:
            vaddr, memsz = (struct.unpack_from("<Q", header, o + 16)[0], struct.unpack_from("<Q", header, o + 40)[0]) \
                if is64 else (struct.unpack_from("<I", header, o + 8)[0], struct.unpack_from("<I", header, o + 20)[0])
            ends.append(vaddr + memsz)
    return max(ends) if ends and max(ends) <= MAX_IMAGE else None


def select_anonymous(rows: list[dict], address: int, size: int | None) -> list[dict]:
    """The mappings of an image loaded without a file: from the mapping that holds *address*, the
    mappings overlapping *size* bytes from its start (that mapping alone when size is unknown)."""
    rows = sorted(rows, key=lambda r: r["start"])
    head = next((r for r in rows if r["start"] <= address < r["end"]), None)
    if head is None:
        return []
    end = head["start"] + size if size else head["end"]
    return [dict(r, anonymous_image=True) for r in rows if r["start"] < end and r["end"] > head["start"]]


_MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "arm64"}
_ABI_DIRS = {"arm64": "arm64", "arm64-v8a": "arm64", "arm": "arm", "armeabi-v7a": "arm", "armeabi": "arm",
             "x86": "x86", "x86_64": "x86_64"}


def describe_region(row: dict, module_path: str) -> str:
    """What a mapping of the module most likely is, from its permissions and backing."""
    perms, path = row["perms"], row["path"]
    if row.get("anonymous_image") and not perms.startswith("---"):
        if "x" in perms:
            return "anonymous executable memory: the image's code, loaded without a file (decrypted by a loader)"
        return "anonymous writable memory: the image's data and .bss" if "w" in perms else "anonymous read-only data"
    if row.get("outside"):
        return "another mapping of the library file, outside its loaded image (the code mapping its own file)"
    if perms.startswith("---"):
        return "reserved gap (no access): alignment padding or a guard between segments"
    if path == module_path:
        if "w" in perms and "x" in perms:
            return "file-backed, writable and executable: code changed at runtime (unpacked or patched in place)"
        if "x" in perms:
            return "file-backed code (text)"
        if "w" in perms:
            return "file-backed writable data (.data, GOT; relro until the linker protects it)"
        return ("ELF header, program headers and read-only data" if row["file_offset"] == 0
                else "file-backed read-only data (rodata, eh_frame, relro after protection)")
    if "x" in perms:
        return "anonymous executable memory inside the module span: code written at runtime"
    return "zero-initialised data (.bss)" if path in ("[anon:.bss]", "") else f"anonymous mapping {path}"


def arch_of(header: bytes, module_path: str, device_abi: str = "") -> dict:
    """The dump's architecture from its ELF header, the APK lib folder it came from, and a note when
    they disagree with each other or with the device (a translated or misplaced library)."""
    machine = _MACHINES.get(struct.unpack_from("<H", header, 18)[0]) if header[:4] == b"\x7fELF" and len(header) >= 20 else None
    m = re.search(r"/lib/([^/]+)/[^/]+$", module_path)
    abi_dir = _ABI_DIRS.get(m.group(1), m.group(1)) if m else None
    device = _ABI_DIRS.get(device_abi, device_abi) or None
    out = {"elf_machine": machine, "apk_lib_dir": m.group(1) if m else None, "device_abi": device_abi or None}
    notes = []
    if machine and abi_dir and machine != abi_dir:
        notes.append(f"an {machine} ELF in the APK's {m.group(1)} folder")
    if machine and device and machine != device:
        notes.append(f"the device runs {device}: this library is not native to it (translated or not run)")
    if notes:
        out["arch_note"] = "; ".join(notes)
    return out


class ReconstructError(ValueError):
    pass


def _reader(regions: list[dict], directory: Path):
    """read(addr, size) -> (bytes, missing ranges); bytes outside every dumped region read as zero."""
    loaded = []
    for r in regions:
        name = r.get("file")
        if not name:
            continue
        if PurePosixPath(name).name != name or name in (".", ".."):
            raise ReconstructError(f"region file {name!r} is not a plain file name in the dump folder")
        loaded.append((int(r["start"], 16), (directory / name).read_bytes()))
    loaded.sort()

    def read(addr: int, size: int) -> tuple[bytes, list[tuple[int, int]]]:
        out = bytearray(size)
        spans = []
        for start, data in loaded:
            a, b = max(addr, start), min(addr + size, start + len(data))
            if a < b:
                out[a - addr:b - addr] = data[a - start:b - start]
                spans.append((a, b))
        missing, cursor = [], addr
        for a, b in sorted(spans):
            if a > cursor:
                missing.append((cursor, a - cursor))
            cursor = max(cursor, b)
        if cursor < addr + size:
            missing.append((cursor, addr + size - cursor))
        return bytes(out), missing
    return read


def reconstruct(manifest: dict, directory: Path) -> tuple[bytes, dict]:
    """The rebuilt ELF and a report, from a module_dump manifest and the folder holding its files."""
    regions = manifest.get("regions") or []
    base = int(manifest["base"], 16)
    read = _reader(regions, directory)
    ehdr, missing = read(base, 64)
    if missing or ehdr[:4] != b"\x7fELF":
        raise ReconstructError("no ELF header at the module base in the dump")
    if ehdr[4] not in (1, 2) or ehdr[5] != 1:
        raise ReconstructError("only little-endian ELF32 and ELF64 are handled")
    is64 = ehdr[4] == 2
    if is64:
        phoff, = struct.unpack_from("<Q", ehdr, 32)
        phentsize, phnum = struct.unpack_from("<HH", ehdr, 54)
        ph_fmt, need = "<IIQQQQQQ", 56
    else:
        phoff, = struct.unpack_from("<I", ehdr, 28)
        phentsize, phnum = struct.unpack_from("<HH", ehdr, 42)
        ph_fmt, need = "<IIIIIIII", 32
    if phnum == 0 or phnum > 128 or phentsize < need:
        raise ReconstructError("bad program headers")
    phbuf, missing = read(base + phoff, phnum * phentsize)
    if missing:
        raise ReconstructError("program headers are not in the dump")

    def phdr(i):
        f = struct.unpack_from(ph_fmt, phbuf, i * phentsize)
        if is64:  # type, flags, offset, vaddr, paddr, filesz, memsz, align
            return {"type": f[0], "flags": f[1], "offset": f[2], "vaddr": f[3], "filesz": f[5], "memsz": f[6]}
        return {"type": f[0], "offset": f[1], "vaddr": f[2], "filesz": f[4], "memsz": f[5], "flags": f[6]}

    loads = [p for p in (phdr(i) for i in range(phnum)) if p["type"] == 1]
    if not loads:
        raise ReconstructError("no PT_LOAD segment")
    size = max(p["vaddr"] + p["memsz"] for p in loads)
    if size > MAX_IMAGE:
        raise ReconstructError(f"implausible image size {size:#x}")
    image = bytearray(size)
    segments, gaps = [], []
    for p in loads:
        if p["filesz"] > p["memsz"]:
            raise ReconstructError(f"PT_LOAD at {p['vaddr']:#x}: filesz exceeds memsz")
        data, missing = read(base + p["vaddr"], p["filesz"])
        image[p["vaddr"]:p["vaddr"] + p["filesz"]] = data
        segments.append({"vaddr": f"{p['vaddr']:#x}", "filesz": p["filesz"], "memsz": p["memsz"],
                         "flags": "".join(c for c, bit in (("r", 4), ("w", 2), ("x", 1)) if p["flags"] & bit)})
        gaps += [{"address": f"{a:#x}", "offset": f"{a - base:#x}", "size": n} for a, n in missing]
    image[0:64] = ehdr
    if is64:  # e_shoff, e_shnum, e_shstrndx
        struct.pack_into("<Q", image, 40, 0)
        struct.pack_into("<HH", image, 60, 0, 0)
    else:
        struct.pack_into("<I", image, 32, 0)
        struct.pack_into("<HH", image, 48, 0, 0)
    for i in range(phnum):  # p_offset = p_vaddr, p_filesz = p_memsz
        off = phoff + i * phentsize
        if off + need > len(image):
            break
        p = phdr(i)
        if is64:
            struct.pack_into("<Q", image, off + 8, p["vaddr"])
            struct.pack_into("<Q", image, off + 32, p["memsz"])
        else:
            struct.pack_into("<I", image, off + 4, p["vaddr"])
            struct.pack_into("<I", image, off + 16, p["memsz"])
    report = {"elf_class": "ELF64" if is64 else "ELF32", "machine": struct.unpack_from("<H", ehdr, 18)[0],
              "size": len(image), "sha256": hashlib.sha256(image).hexdigest(), "segments": segments,
              "gaps": gaps, "gap_bytes": sum(g["size"] for g in gaps)}
    return bytes(image), report


def load_manifest(path: str) -> tuple[dict, Path]:
    manifest_path = Path(path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or "base" not in manifest or not isinstance(manifest.get("regions"), list):
        raise ReconstructError("not a module_dump manifest (needs base and regions)")
    return manifest, manifest_path.parent
