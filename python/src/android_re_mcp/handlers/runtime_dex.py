"""Shape of a dex dumped from a running app: real code or a packer's carrier.

``classify_dex`` is AndroidDecryptHub's ``classifyDexArtifact`` (``daemon/src/dex.ts``, MIT,
Copyright (c) 2026 taisuii): a dex that declares no classes, or more than 1 MiB per class, is a
carrier. The reference case is a SecNeo carrier ART named classes.dex: 120,451,440 bytes, 17 classes,
next to 13 real dexes at about 1.5 KB per class.
"""

from __future__ import annotations

import struct

CARRIER_BYTES_PER_CLASS = 1 << 20


def classify_dex(size: int, classes: int, methods: int | None) -> dict:
    # JavaScript's Math.round: halves go up
    bytes_per_class = int((size / classes) + 0.5) if classes > 0 else 0
    carrier = classes == 0 or bytes_per_class > CARRIER_BYTES_PER_CLASS
    if not carrier:
        reason = f"{bytes_per_class} bytes per class"
    elif classes == 0:
        reason = "declares no classes"
    else:
        reason = (f"{bytes_per_class / 1048576:.1f} MiB per class (> {CARRIER_BYTES_PER_CLASS // 1048576} MiB): "
                  "a carrier, not code")
    return {"classes": classes, "methods": methods, "bytes_per_class": bytes_per_class, "carrier": carrier,
            "reason": reason}


def header_counts(data: bytes) -> dict | None:
    """Version and counts from a standard dex header (not a 041 container), or None."""
    if len(data) < 0x70 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        return None
    version = data[4:7].decode("latin1")
    if version == "041":
        return None  # a container: its header counts one part only
    method_ids, = struct.unpack_from("<I", data, 0x58)
    class_defs, = struct.unpack_from("<I", data, 0x60)
    return {"version": f"DEX{version}", "classes": class_defs, "methods": method_ids}


def cli_counts(info: dict) -> dict | None:
    """Version and counts from ``dexfile-cli info`` (a container's parts summed; methods only when
    every part reports them)."""
    parts = info.get("parts") if info.get("container") else [info]
    if not isinstance(parts, list) or not parts:
        return None
    classes = 0
    methods: int | None = 0
    for part in parts:
        counts = part.get("counts") if isinstance(part, dict) else None
        if not isinstance(counts, dict) or not isinstance(counts.get("classes"), int):
            return None
        classes += counts["classes"]
        if methods is not None and isinstance(counts.get("methods"), int):
            methods += counts["methods"]
        else:
            methods = None
    out = {"version": info.get("version"), "classes": classes, "methods": methods}
    if info.get("container"):
        out["parts"] = len(parts)
    return out
