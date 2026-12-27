"""
handlers/mapping.py — R8/ProGuard mapping.txt parsing and symbol resolution.

A release build shrunk by R8 or ProGuard renames classes and members; the
build's ``mapping.txt`` maps original names to the obfuscated ones that the
DEX actually contains. Without it, pseudocode from an R8 build is a dead end:
every class is ``a.b.c`` and every member ``a``.

This module is the remedy:

- ``parse_mapping`` reads the file once into original→obfuscated records,
  keeping header facts (compiler, compiler_version, min_api, map_version,
  ``pg_map_id``/``pg_map_hash`` when present) and a bounded sample of
  malformed lines instead of failing the whole parse,
- ``mapping_lookup`` resolves observed (obfuscated) selectors to originals.
  A class needs one record for its raw name; a method must also match its
  DEX prototype (descriptor) and a field its DEX type — a name match whose
  descriptor does not verify is never reported as mapped,
- ``annotate_result`` builds the clearly-marked ``mapping`` block the
  ``dex_read_pseudocode`` / ``dex_read_class_outline`` outputs carry when a
  ``mapping_path`` is supplied. The decompiled text keeps the raw names;
  the block carries the deobfuscated identity.

Statuses are honest facts, not best guesses:

- ``mapped`` — exactly one record matched, and every available check
  (descriptor, field type) verified,
- ``ambiguous`` — several records or a verification mismatch; the result
  lists candidate originals and a reason (``multiple-records``,
  ``descriptor-mismatch``, ``type-mismatch``), never a winner,
- ``unmapped`` — nothing matched; that is a fact about the mapping file,
  not an error.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Optional

_MAX_MAPPING_BYTES = 256 * 1024 * 1024  # honest cap, named in the error
_MALFORMED_SAMPLES = 8
_MAX_CANDIDATES = 32

_HEADER_KEYS = ("compiler", "compiler_version", "min_api", "map_version",
                "pg_map_id", "pg_map_hash")

_CLASS_LINE = re.compile(r"^(\S+)\s*->\s*(\S+):\s*$")
_METHOD_LINE = re.compile(
    r"^(\S+)\s+(\S+)\((.*)\)(?::(-?\d+)(?::(-?\d+))?)?\s*->\s*(\S+)\s*$")
_FIELD_LINE = re.compile(r"^(\S+)\s+(\S+)\s*->\s*(\S+)\s*$")
_FRAME_LINE = re.compile(r"^:\d+(?::\d+)?\s*$")

_PRIMITIVES = {"void": "V", "boolean": "Z", "byte": "B", "short": "S",
               "char": "C", "int": "I", "long": "J", "float": "F", "double": "D"}


def _java_type_to_descriptor(java_type: str) -> str:
    """`java.lang.String[]` → `[Ljava/lang/String;`; primitives map directly.
    Generics are stripped (a mapping signature's erasure is what DEX has)."""
    java_type = java_type.strip()
    dims = 0
    while java_type.endswith("[]"):
        dims += 1
        java_type = java_type[:-2].strip()
    base = java_type.split("<", 1)[0].strip()
    if base in _PRIMITIVES:
        desc = _PRIMITIVES[base]
    else:
        desc = "L" + base.replace(".", "/") + ";"
    return "[" * dims + desc


def _split_args(args: str) -> list[str]:
    """Split a signature's argument list on top-level commas only."""
    out: list[str] = []
    depth = 0
    current = ""
    for ch in args:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        out.append(current.strip())
    return [a for a in out if a]


class MethodRecord:
    __slots__ = ("ret", "name", "args", "line_start", "line_end", "obfuscated",
                 "line_no", "obfuscated_range", "inlined", "inlined_lines")

    def __init__(self, ret: str, name: str, args: str, line_start: Optional[str],
                 line_end: Optional[str], obfuscated: str, line_no: int,
                 obfuscated_range: Optional[str] = None) -> None:
        self.ret = ret
        self.name = name
        self.args = args
        self.line_start = line_start
        self.line_end = line_end
        self.obfuscated = obfuscated
        self.line_no = line_no
        self.obfuscated_range = obfuscated_range
        self.inlined: list[str] = []  # methods whose code R8 inlined here, innermost first
        self.inlined_lines: list[Optional[str]] = []  # original start line of each, same order

    @property
    def descriptor(self) -> str:
        args = "".join(_java_type_to_descriptor(a) for a in _split_args(self.args))
        return "(" + args + ")" + _java_type_to_descriptor(self.ret)

    def as_dict(self) -> dict:
        return {"original": f"{self.ret} {self.name}({self.args})", "name": self.name,
                "descriptor": self.descriptor, "obfuscated": self.obfuscated,
                "line_no": self.line_no,
                # `source_line`/`target_line` predate the honest names: both
                # are the ORIGINAL side (start/end of the original method);
                # target_line was never the obfuscated target line. Kept one
                # release for compatibility.
                **({"source_line": int(self.line_start),
                    "original_start_line": int(self.line_start)}
                   if self.line_start else {}),
                **({"target_line": int(self.line_end),
                    "original_end_line": int(self.line_end)}
                   if self.line_end else {}),
                **({"obfuscated_range": self.obfuscated_range}
                   if self.obfuscated_range else {}),
                **({"inlined_here": self.inlined[:_MAX_CANDIDATES]} if self.inlined else {})}


class FieldRecord:
    __slots__ = ("type", "name", "obfuscated", "line_no")

    def __init__(self, type_: str, name: str, obfuscated: str, line_no: int) -> None:
        self.type = type_
        self.name = name
        self.obfuscated = obfuscated
        self.line_no = line_no

    @property
    def descriptor(self) -> str:
        return _java_type_to_descriptor(self.type)

    def as_dict(self) -> dict:
        return {"original": f"{self.type} {self.name}", "name": self.name,
                "type": self.descriptor, "obfuscated": self.obfuscated,
                "line_no": self.line_no}


class ClassRecord:
    __slots__ = ("original", "obfuscated", "line_no", "methods", "fields")

    def __init__(self, original: str, obfuscated: str, line_no: int) -> None:
        self.original = original
        self.obfuscated = obfuscated
        self.line_no = line_no
        self.methods: list[MethodRecord] = []
        self.fields: list[FieldRecord] = []


class ParsedMapping:
    def __init__(self) -> None:
        self.header: dict[str, str] = {}
        self.classes: list[ClassRecord] = []
        self.by_obfuscated: dict[str, list[ClassRecord]] = {}
        self.malformed: list[dict[str, Any]] = []
        self.malformed_count = 0
        self.frame_count = 0
        self.sha256: str = ""
        self.size: int = 0

    def summary(self, path: str) -> dict:
        methods = sum(len(c.methods) for c in self.classes)
        fields = sum(len(c.fields) for c in self.classes)
        return {
            "path": path, "sha256": self.sha256, "size": self.size,
            "header": dict(self.header),
            "classes": len(self.classes), "methods": methods, "fields": fields,
            "inline_frames": self.frame_count,
            "malformed": {"count": self.malformed_count,
                          "sampled": len(self.malformed),
                          "samples": self.malformed},
        }

    def resolve_class(self, obfuscated: str) -> tuple[Optional[ClassRecord], str, list[str]]:
        """Returns (record_or_None, status, candidate_originals)."""
        hits = self.by_obfuscated.get(obfuscated, [])
        if not hits:
            return None, "unmapped", []
        if len(hits) == 1:
            return hits[0], "mapped", []
        return None, "ambiguous", [c.original for c in hits]


def parse_mapping(path: str | Path) -> ParsedMapping:
    """Parse mapping.txt, keeping what parses and sampling what does not.

    A file with no class record at all raises ValueError (usage.txt and
    seeds.txt are not mapping files)."""
    source = Path(path)
    size = source.stat().st_size
    if size > _MAX_MAPPING_BYTES:
        raise ValueError(f"mapping file is {size / (1024 * 1024):.0f} MB, above the "
                         f"{_MAX_MAPPING_BYTES // (1024 * 1024)} MB cap")
    data = source.read_bytes()
    parsed = ParsedMapping()
    parsed.sha256 = hashlib.sha256(data).hexdigest()
    parsed.size = size
    current: Optional[ClassRecord] = None
    for line_no, raw in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):  # R8 indents the comments that belong to a class or member
            body = line.lstrip("# \t")
            match = re.match(r"^([A-Za-z_][\w-]*):?\s+(.+)$", body)
            if match and match.group(1) in _HEADER_KEYS:
                parsed.header[match.group(1)] = match.group(2).strip()
            continue
        if _FRAME_LINE.match(line.strip()):
            parsed.frame_count += 1  # inline-stack continuation of the last method
            continue
        class_match = _CLASS_LINE.match(line)
        if class_match:
            current = ClassRecord(class_match.group(1), class_match.group(2), line_no)
            parsed.classes.append(current)
            parsed.by_obfuscated.setdefault(current.obfuscated, []).append(current)
            continue
        member_line = line.strip()
        # R8 prefixes member lines with inline-frame ranges: "1:6:int
        # add(int):6:6 -> a". Strip the range chain, remember it was there,
        # and match the signature on the remainder (falling back to the
        # original text for fields).
        frames = ""
        frame_match = re.match(r"^(?:\d+:\d+:)+(?!$)", member_line)
        if frame_match and "(" in member_line:
            frames = frame_match.group(0)
            parsed.frame_count += 1  # an R8 inline-frame prefix on a member line
            member_line_stripped = member_line[len(frames):]
        else:
            member_line_stripped = member_line
        method_match = _METHOD_LINE.match(member_line_stripped)
        if method_match and current is not None:
            record = MethodRecord(method_match.group(1), method_match.group(2),
                                  method_match.group(3), method_match.group(4),
                                  method_match.group(5), method_match.group(6), line_no,
                                  frames.rstrip(":") or None)
            # Lines that repeat one obfuscated range are an inline stack: only the last is the method that
            # exists in the DEX, the ones above it are methods whose code was inlined into it.
            previous = current.methods[-1] if current.methods else None
            if (previous is not None and record.obfuscated_range
                    and previous.obfuscated == record.obfuscated
                    and previous.obfuscated_range == record.obfuscated_range):
                current.methods.pop()
                record.inlined = [*previous.inlined, f"{previous.ret} {previous.name}({previous.args})"]
                record.inlined_lines = [*previous.inlined_lines, previous.line_start]
            current.methods.append(record)
            continue
        field_match = _FIELD_LINE.match(member_line)
        if field_match and current is not None and "(" not in member_line.split("->")[0]:
            record = FieldRecord(field_match.group(1), field_match.group(2),
                                 field_match.group(3), line_no)
            current.fields.append(record)
            continue
        # a member line before any class line is order-dependent junk;
        # anything else unparseable is malformed, sampled with its line number
        parsed.malformed_count += 1
        if len(parsed.malformed) < _MALFORMED_SAMPLES:
            parsed.malformed.append({"line": line_no, "text": line[:160]})
    if not parsed.classes:
        raise ValueError("no class records parsed — is this really mapping.txt? "
                         "(usage.txt and seeds.txt have no class records)")
    return parsed


# D8/R8 synthesise names that contain a hyphen — `Iface$-CC` carries Java 8
# default-interface bodies, `-$$Lambda$...` a desugared lambda, and Kotlin
# appends a hash suffix such as `-0E7RQCE`. Without `-` here those real frames
# were reported as "not_a_frame", the same label as genuine garbage.
_JAVA_FRAME = re.compile(r"^\s*at\s+([\w$.-]+)\.([\w$<>-]+)\(([^)]*)\)\s*$")
_R8_MAP_ID = re.compile(r"r8-map-id-([0-9a-f]{16,64})")


def _range_contains(obfuscated_range: Optional[str], line: int) -> Optional[int]:
    """Start of an R8 obfuscated line range that holds `line`, else None."""
    if not obfuscated_range:
        return None
    parts = obfuscated_range.split(":")
    if len(parts) < 2 or not (parts[0].isdigit() and parts[1].isdigit()):
        return None
    start, end = int(parts[0]), int(parts[1])
    return start if start <= line <= end else None


def retrace_frame(parsed: ParsedMapping, text: str) -> dict:
    """Map one Java stack frame (`at a.b.c(Source:12)`) back to its original names.

    `status` is mapped (one original, with the methods R8 inlined into that
    line, innermost first), ambiguous (several originals; `candidates`),
    unmapped (the class or method is not in the mapping, as for framework
    frames) or not_a_frame. Lines are mapped only through R8 line ranges.
    """
    match = _JAVA_FRAME.match(text)
    if not match:
        return {"frame": text.strip(), "status": "not_a_frame"}
    cls_name, method, source = match.groups()
    line_text = source.rsplit(":", 1)[-1] if ":" in source else ""
    line = int(line_text) if line_text.isdigit() else None
    base = {"frame": text.strip()}
    record, status, candidates = parsed.resolve_class(cls_name)
    if record is None:
        return {**base, "status": status, **({"candidates": candidates} if candidates else {})}
    methods = [m for m in record.methods if m.obfuscated == method]
    if line is not None:
        in_range = [m for m in methods if _range_contains(m.obfuscated_range, line) is not None]
        if in_range:
            methods = in_range
        elif any(m.obfuscated_range for m in methods):
            # Range data exists for this obfuscated method and the frame's line is
            # outside all of it: a name-only match would claim the wrong method.
            return {**base, "status": "unmapped", "class": record.original,
                    "note": f"line {line} is outside the mapped line ranges for method {method}"}
    groups = _dedupe_originals(methods) if methods else []
    if not groups:
        return {**base, "status": "unmapped", "class": record.original,
                "note": f"the class is mapped, but no method of it is renamed to {method}"}
    if len(groups) > 1:
        return {**base, "status": "ambiguous", "class": record.original,
                "candidates": [f"{g[0].ret} {g[0].name}({g[0].args})" for g in groups][:_MAX_CANDIDATES]}
    chosen = groups[0][0]
    original_line: Optional[int] = None
    start = _range_contains(chosen.obfuscated_range, line) if line is not None else None
    if start is not None and chosen.line_start and chosen.line_start.isdigit():
        original_line = int(chosen.line_start)
        if chosen.line_end and chosen.line_end.isdigit():
            span_original = int(chosen.line_end) - int(chosen.line_start)
            obf_end = int(chosen.obfuscated_range.split(":")[1])
            if span_original == obf_end - start:  # a 1:1 range maps line for line
                original_line += line - start
    inlined = [{"method": sig, **({"line": int(ln)} if ln and ln.isdigit() else {})}
               for sig, ln in zip(chosen.inlined, chosen.inlined_lines or [None] * len(chosen.inlined),
                                  strict=False)]
    return {**base, "status": "mapped", "class": record.original,
            "method": f"{chosen.ret} {chosen.name}({chosen.args})",
            **({"line": original_line} if original_line is not None else {}),
            **({"inlined": inlined} if inlined else {})}


def retrace_frames(parsed: ParsedMapping, frames: list[str]) -> dict:
    """Retrace a list of frame lines; report a frame's r8-map-id that differs from the mapping's."""
    out = [retrace_frame(parsed, f) for f in frames]
    result: dict = {"frames": out,
                    "mapped": sum(1 for f in out if f["status"] == "mapped")}
    ids = {m.group(1) for f in frames for m in [_R8_MAP_ID.search(f)] if m}
    mapping_id = parsed.header.get("pg_map_id")
    # one id may be a prefix of the other (a short pg_map_id); only a real difference warns
    if ids and mapping_id and not any(i.startswith(mapping_id) or mapping_id.startswith(i) for i in ids):
        result["warning"] = (f"mapping_mismatch: the trace was built with r8-map-id {sorted(ids)[0]}, "
                             f"this mapping is {mapping_id}; the names may be wrong")
    return result


def _dedupe_originals(records: list[Any]) -> list[list[Any]]:
    """Group records by original identity (name + descriptor).

    R8 splits one original method across several line-range records that all
    repeat the same signature — three records of `void doIt()` are one
    original method, not an ambiguity."""
    groups: dict[tuple[str, str], list[Any]] = {}
    for record in records:
        groups.setdefault((record.name, record.descriptor), []).append(record)
    return list(groups.values())


def _member_result(records: list[Any], obfuscated: str, want_descriptor: Optional[str],
                   kind: str, max_candidates: int = _MAX_CANDIDATES) -> dict:
    """Shared member resolution: name match, then descriptor/type verification.
    A name match whose descriptor does not verify is never `mapped`; no
    record at all is ``unmapped`` (a fact about the file), not ambiguous.
    Line-range records of the SAME original (R8 splits) dedupe to one."""
    limit = max(1, min(max_candidates, _MAX_CANDIDATES))
    if not records:
        return {"status": "unmapped", "candidate_count": 0,
                "note": f"no {kind} record for '{obfuscated}' in this mapping file"}
    candidates = [r.as_dict() for r in records[:limit]]
    split_note = ("R8 split one original method across line-range records; "
                  "they resolve as one")

    def _as_one(group: list[Any], extra: dict) -> dict:
        original = dict(group[0].as_dict())
        if len(group) > 1:
            original["line_records"] = [r.as_dict() for r in group]
            extra["note"] = (f"{len(group)} line-range records describe the same "
                             f"original {kind}: {split_note}")
        return extra | {"original": original}

    if want_descriptor is not None:
        verified = [r for r in records if r.descriptor == want_descriptor]
        if verified:
            groups = _dedupe_originals(verified)
            if len(groups) == 1:
                return {"status": "mapped", "verified_by": kind,
                        "candidate_count": len(records),
                        **_as_one(groups[0], {})}
        reason = "multiple-records" if verified else "descriptor-mismatch" \
            if kind == "method" else "type-mismatch"
        return {"status": "ambiguous", "reason": reason,
                "candidate_count": len(records), "candidates": candidates}
    groups = _dedupe_originals(records)
    if len(groups) == 1:
        return {"status": "mapped", "verified_by": f"unique-{kind}-name",
                "candidate_count": len(records),
                **_as_one(groups[0], {})}
    shown = [g[0].as_dict() for g in groups[:limit]]
    result = {"status": "ambiguous", "reason": "multiple-records",
              "candidate_count": len(records),
              "distinct_originals": len(groups), "candidates": shown,
              "hint": f"pass {'descriptor' if kind == 'method' else 'field_type'} to disambiguate"}
    for group in groups:
        if len(group) > 1:
            result.setdefault("note", split_note)
            break
    return result


def mapping_block(parsed: ParsedMapping, path: str, raw_class: str,
                  method_name: Optional[str] = None,
                  descriptor: Optional[str] = None,
                  max_candidates: int = 8) -> dict:
    """The clearly-marked `mapping` block the dex_* tools attach."""
    record, status, candidates = parsed.resolve_class(raw_class)
    block: dict[str, Any] = {
        "raw_class": raw_class,
        "status": status,
        "note": ("deobfuscated identity from mapping.txt — the code text keeps "
                 "the raw (obfuscated) names"),
    }
    if status == "mapped":
        block["original_class"] = record.original  # type: ignore[union-attr]
        block["mapping_line"] = record.line_no  # type: ignore[union-attr]
        if method_name and record is not None:
            hits = [m for m in record.methods if m.obfuscated == method_name]
            block["method"] = _member_result(hits, method_name, descriptor, "method",
                                             max_candidates)
    elif status == "ambiguous":
        shown = candidates[:max(1, min(max_candidates, _MAX_CANDIDATES))]
        block["reason"] = "multiple-records"
        block["candidate_count"] = len(candidates)
        block["candidates"] = shown
        block["hint"] = "several classes share this obfuscated name; pick via a member query"
    return block


def annotate_result(result: dict, mapping_path: str, class_name: str,
                    method_name: Optional[str] = None,
                    descriptor: Optional[str] = None) -> dict:
    """Attach the mapping block to a dex_* result, or return an honest error.

    Shared by dex_read_pseudocode and dex_read_class_outline: a missing or
    unreadable mapping is an error naming the path; a parseable-but-messy
    mapping is surfaced (malformed samples) with the resolution."""
    source = Path(mapping_path)
    if not source.is_file():
        return {"status": "error",
                "error": f"mapping_path '{mapping_path}' does not exist",
                "hint": "mapping.txt ships next to the release APK (R8: --pg-map-output)"}
    try:
        parsed = parse_mapping(source)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    result["mapping"] = parsed.summary(str(source))
    result["mapping"]["resolution"] = mapping_block(
        parsed, str(source), class_name, method_name, descriptor)
    return result


def mapping_lookup(args: dict) -> dict:
    """[TOOL] Resolve observed (obfuscated) symbols against mapping.txt."""
    mapping_path = args.get("mapping_path", "")
    if not mapping_path:
        return {"status": "error", "tool": "mapping_lookup",
                "error": "mapping_path is required (absolute path to mapping.txt)"}
    source = Path(mapping_path)
    if not source.is_file():
        return {"status": "error", "tool": "mapping_lookup",
                "error": f"mapping_path '{mapping_path}' does not exist",
                "hint": "mapping.txt ships next to the release APK (R8: --pg-map-output)"}
    try:
        parsed = parse_mapping(source)
    except ValueError as exc:
        return {"status": "error", "tool": "mapping_lookup", "error": str(exc)}

    class_name = args.get("class_name") or ""
    method_name = args.get("method_name") or None
    field_name = args.get("field_name") or None
    descriptor = args.get("descriptor") or None
    field_type = args.get("field_type") or None
    raw = args.get("max_candidates")
    try:
        max_candidates = max(1, min(int(raw) if raw is not None else 8, _MAX_CANDIDATES))
    except (TypeError, ValueError):
        max_candidates = 8

    output: dict[str, Any] = {"mapping": parsed.summary(str(source))}
    if not class_name:
        output["hint"] = ("pass class_name (the obfuscated name from the DEX) to resolve; "
                          "add method_name/descriptor or field_name/field_type for members")
        return {"status": "ok", "tool": "mapping_lookup", "output": output}

    record, status, candidates = parsed.resolve_class(class_name)
    class_result: dict[str, Any] = {"raw": class_name, "status": status}
    if status == "mapped":
        class_result["original"] = record.original  # type: ignore[union-attr]
        class_result["verified_by"] = "class"
        class_result["mapping_line"] = record.line_no  # type: ignore[union-attr]
    elif status == "ambiguous":
        class_result["reason"] = "multiple-records"
        class_result["candidate_count"] = len(candidates)
        class_result["candidates"] = candidates[:max_candidates]
    output["class"] = class_result

    if method_name or field_name:
        if record is None:
            output["member"] = {
                "status": "unmapped" if status == "unmapped" else "ambiguous",
                "note": "the class itself is unresolved; a member lookup cannot verify",
            }
        elif method_name:
            hits = [m for m in record.methods if m.obfuscated == method_name]
            output["member"] = _member_result(hits, method_name, descriptor, "method",
                                              max_candidates)
        else:
            hits = [f for f in record.fields if f.obfuscated == field_name]
            output["member"] = _member_result(hits, field_name, field_type, "field",
                                              max_candidates)

    statuses = [class_result["status"]] + ([output["member"]["status"]]
                                           if "member" in output else [])
    output["coverage"] = {s: statuses.count(s) for s in ("mapped", "ambiguous", "unmapped")
                          if statuses.count(s)}
    return {"status": "ok", "tool": "mapping_lookup", "output": output}


class MappingHandler:
    """Stateless mapping.txt resolver (the parser lives at module level)."""

    def mapping_lookup(self, args: dict) -> dict:
        return mapping_lookup(args)
