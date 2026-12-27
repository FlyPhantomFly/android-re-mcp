"""crypto_evidence: check explicitly paired bytes against standard digests, HMACs and byte transforms.

A symbol name, a nearby timestamp or a shared thread never proves an algorithm. This verifier takes
observations the caller paired (input chunks, output, optional key and byte masks, each with its
source), computes each candidate algorithm over the input and says ``matched``, ``mismatched`` or
``unavailable`` (incomplete, unpaired or missing bytes are never a mismatch). It also groups
observations by parameter fingerprint and links an output to any later input, key or mask with the
same bytes, which is content equality and nothing more.

Ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii), ``daemon/src/crypto_evidence.ts``
at commit a0a2077f: ``analyzeCryptoEvidence`` and its limits, with snake_case keys. The private
ledger (save/read/list/drop) and the capture selectors of the original are not ported.
JavaScript's semantics are kept where they decide a result: a missing key differs from ``null``,
strict equality compares primitives, and an empty byte string is still bytes.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re

ALGORITHMS = ("md5", "sha1", "sha256", "sha512", "hmac-md5", "hmac-sha1", "hmac-sha256",
              "hmac-sha512", "xor", "add-xor", "hex-lower", "hex-upper", "base64", "identity")
LIMITS = {"observations": 128, "chunks": 16, "field_bytes": 65536, "total_bytes": 1048576,
          "links": 256, "request_chars": 4194304}
CAVEAT = ("Verification covers only supplied complete, explicitly paired bytes. "
          "A verified intermediate primitive is not a verified final signature. Byte-equality links prove equal "
          "content, not execution order, causal flow, parameter derivation or coverage of missing captures.")
SOURCE_KINDS = ("capture", "hook-window", "oracle", "manual", "derived")
_DIGESTS = ("md5", "sha1", "sha256", "sha512")
_MAX_SAFE = 2 ** 53 - 1
_HEX = re.compile(r"[0-9a-fA-F]*")
_B64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")

_MISSING = object()


class EvidenceError(ValueError):
    """The request itself is unusable (the original throws); the tool answers ``error``."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _truthy(value: object) -> bool:
    """JavaScript truthiness for JSON values: objects and arrays are truthy even when empty."""
    if value is _MISSING or value is None or value is False:
        return False
    if isinstance(value, (dict, list)):
        return True
    if isinstance(value, float) and value != value:
        return False
    return bool(value)


def _strict_eq(a: object, b: object) -> bool:
    """JavaScript ``===``: no coercion; two objects are equal only when they are the same one."""
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if a is _MISSING or b is _MISSING:
        return a is b
    return type(a) is type(b) and a == b


def _identity(value: object) -> object:
    """A hashable stand-in with JavaScript ``Set`` identity."""
    if isinstance(value, (dict, list)):
        return ("object", id(value))
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("number", float(value))
    if value is None:
        return ("null",)
    return ("string", value)


def _get(obj: object, key: str) -> object:
    """``obj?.key`` with a missing key kept apart from ``null``."""
    return obj.get(key, _MISSING) if isinstance(obj, dict) else _MISSING


def _safe_int(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, float):
        return value.is_integer() and abs(value) <= _MAX_SAFE
    return isinstance(value, int) and abs(value) <= _MAX_SAFE


def _js_length(text: str) -> int:
    """String length in UTF-16 code units, as JavaScript counts it."""
    return len(text) + sum(1 for ch in text if ord(ch) > 0xFFFF)


class _Decoded:
    __slots__ = ("data", "complete", "reason", "source")

    def __init__(self, data: bytes | None = None, complete: bool = False,
                 reason: str | None = None, source: object = _MISSING):
        self.data, self.complete, self.reason, self.source = data, complete, reason, source

    def descriptor(self) -> dict:
        out: dict = {}
        if self.data is not None:
            out["bytes"] = len(self.data)
            out["sha256"] = _sha(self.data)
        out["complete"] = self.complete
        if self.reason:
            out["reason"] = self.reason
        if _truthy(self.source):
            out["source"] = self.source
        return out


def _decode(value: object) -> _Decoded:
    if not isinstance(value, dict):
        return _Decoded(reason="missing bytes")
    source = value.get("source", _MISSING)
    if not isinstance(source, dict) or not any(_strict_eq(source.get("kind", _MISSING), k) for k in SOURCE_KINDS):
        return _Decoded(reason="missing or invalid parameter/data source")
    fields = [k for k in ("hex", "b64", "utf8") if k in value]
    if len(fields) != 1 or not isinstance(value[fields[0]], str):
        return _Decoded(source=source, reason="choose exactly one byte encoding")
    field = fields[0]
    text = value[field]
    if _js_length(text) > LIMITS["field_bytes"] * 2:
        raise EvidenceError("evidence field exceeds byte limit")
    if field == "hex":
        if len(text) % 2 or not _HEX.fullmatch(text):
            return _Decoded(source=source, reason="invalid hex")
        data = bytes.fromhex(text)
    elif field == "b64":
        if not _B64.fullmatch(text):
            return _Decoded(source=source, reason="invalid canonical base64")
        try:
            data = base64.b64decode(text, validate=True)
        except binascii.Error:
            return _Decoded(source=source, reason="invalid canonical base64")
        if base64.b64encode(data).decode("ascii") != text:
            return _Decoded(source=source, reason="invalid canonical base64")
    else:
        data = _LONE_SURROGATE.sub("\ufffd", text).encode("utf-8")
    if len(data) > LIMITS["field_bytes"]:
        raise EvidenceError("evidence field exceeds byte limit")
    expected = value.get("expected_bytes", _MISSING)
    if expected is not _MISSING and (not _safe_int(expected) or expected < 0):
        return _Decoded(data, source=source, reason="invalid expected_bytes")
    if expected is not _MISSING and len(data) != expected:
        return _Decoded(data, source=source, reason=f"length {len(data)} differs from expected {int(expected)}")
    complete = value.get("complete", _MISSING)
    if complete is False:
        return _Decoded(data, source=source, reason="source reports incomplete/truncated bytes")
    if complete is not True and expected is _MISSING:
        return _Decoded(data, source=source, reason="byte completeness was not established")
    return _Decoded(data, complete=True, source=source)


def _pairing(data: list[_Decoded], observation: dict) -> dict:
    """Pair on recorded identities only; a shared thread or time alone deliberately pairs nothing."""
    sources = [d.source for d in data if _truthy(d.source)]

    def conflict(key: str) -> bool:
        values = {_identity(v) for s in sources
                  if (v := _get(s, key)) is not _MISSING and not _strict_eq(v, "")}
        return len(values) > 1

    def field(s: object, key: str) -> object:
        return _get(s, key)

    if conflict("session") or conflict("pid"):
        return {"paired": False, "basis": "unpaired", "reason": "input/output have conflicting session or PID identities"}
    first = sources[0] if sources else None
    everyone = len(sources) == len(data)
    if everyone and all(_truthy(field(s, "session")) and _truthy(field(s, "call_id"))
                        and _strict_eq(field(s, "session"), field(first, "session"))
                        and _strict_eq(field(s, "call_id"), field(first, "call_id")) for s in sources):
        return {"paired": True, "basis": "shared-call-id"}
    if conflict("call_id") or conflict("tid") or conflict("hook_id") or conflict("seq"):
        return {"paired": False, "basis": "unpaired",
                "reason": "input/output have conflicting invocation identities; no shared outer call_id"}
    if everyone and all(_truthy(field(s, "session")) and field(s, "capture_id") is not _MISSING
                        and _strict_eq(field(s, "capture_id"), field(first, "capture_id"))
                        and _strict_eq(field(s, "session"), field(first, "session")) for s in sources):
        return {"paired": True, "basis": "single-rich-capture"}
    if everyone and all(_truthy(field(s, "session")) and all(field(s, k) is not _MISSING for k in ("tid", "hook_id", "seq"))
                        and all(_strict_eq(field(s, k), field(first, k)) for k in ("session", "tid", "hook_id", "seq"))
                        for s in sources):
        return {"paired": True, "basis": "same-hook-invocation"}
    pairing = observation.get("pairing", _MISSING)
    note = _get(pairing, "note")
    if _strict_eq(_get(pairing, "basis"), "analyst") and isinstance(note, str) and note.strip():
        return {"paired": True, "basis": "analyst-declared", "reason": note}
    return {"paired": False, "basis": "unpaired",
            "reason": "need shared call_id, same hook invocation, rich capture or explained explicit pairing"}


def _algorithms(value: object, keyed: bool) -> list[str]:
    if value is _MISSING:
        value = list(_DIGESTS) + (["hmac-md5", "hmac-sha1", "hmac-sha256", "hmac-sha512"] if keyed else [])
    if (not isinstance(value, list) or not value or len(value) > len(ALGORITHMS)
            or any(not isinstance(v, str) or v not in ALGORITHMS for v in value)):
        raise EvidenceError("algorithms must be a non-empty list of supported explicit candidates")
    return list(dict.fromkeys(value))


def _compute(algorithm: str, data: bytes, key: _Decoded, add: _Decoded, xor: _Decoded) -> dict:
    if algorithm.startswith("hmac-"):
        needed = [("key", key)]
    elif algorithm == "xor":
        needed = [("xor", xor)]
    elif algorithm == "add-xor":
        needed = [("add", add), ("xor", xor)]
    else:
        needed = []
    for name, d in needed:
        if not d.complete or d.data is None:
            return {"reason": f"{name}: {d.reason or 'missing bytes'}"}
    fp = hashlib.sha256(algorithm.encode())
    for name, d in needed:
        fp.update(f":{name}:{len(d.data)}:".encode())
        fp.update(d.data)
    if algorithm.startswith("hmac-"):
        expected = hmac.new(key.data, data, algorithm[5:]).digest()
    elif algorithm in _DIGESTS:
        expected = hashlib.new(algorithm, data).digest()
    elif algorithm in ("hex-lower", "hex-upper"):
        text = data.hex()
        expected = (text if algorithm == "hex-lower" else text.upper()).encode("ascii")
    elif algorithm == "base64":
        expected = base64.b64encode(data)
    elif algorithm == "identity":
        expected = bytes(data)
    else:
        if len(xor.data) != len(data) or (algorithm == "add-xor" and len(add.data) != len(data)):
            return {"reason": "bytewise masks must have exactly the input length; mask repetition is never inferred"}
        plus = add.data if algorithm == "add-xor" else bytes(len(data))
        expected = bytes(((b + p) & 0xFF) ^ x for b, p, x in zip(data, plus, xor.data, strict=True))
    return {"expected": expected, "fingerprint": fp.hexdigest()}


def _request_chars(request: dict) -> int:
    return _js_length(json.dumps(request, ensure_ascii=False, separators=(",", ":"), default=str))


def analyze(request: dict) -> dict:
    """The report for ``{observations, candidates?, loss?}``; raises ``EvidenceError`` on an unusable request."""
    observations = request.get("observations", _MISSING)
    if not isinstance(observations, list) or not observations or len(observations) > LIMITS["observations"]:
        raise EvidenceError(f"observations must contain 1..{LIMITS['observations']} explicit pairs")
    if _request_chars(request) > LIMITS["request_chars"]:
        raise EvidenceError("evidence request exceeds encoded size limit")
    candidates = request.get("candidates", _MISSING)
    if candidates is not _MISSING:
        _algorithms(candidates, False)
    loss_in = request.get("loss", _MISSING)
    dropped = _get(loss_in, "dropped")
    if dropped is not _MISSING and (not _safe_int(dropped) or dropped < 0):
        raise EvidenceError("loss.dropped must be nonnegative")

    ids: set[str] = set()
    total_bytes = 0
    by_algorithm: dict[str, dict] = {}
    groups: dict[str, dict] = {}
    prepared: list[dict] = []
    for o in observations:
        oid = _get(o, "id")
        if not isinstance(oid, str) or not oid.strip() or _js_length(oid) > 128 or oid in ids:
            raise EvidenceError("each observation needs a unique id of 1..128 characters")
        ids.add(oid)
        role = o.get("role", _MISSING)
        if role is not _MISSING and not any(_strict_eq(role, r) for r in ("intermediate", "final", "unspecified")):
            raise EvidenceError("invalid observation role")
        raw_input = o.get("input", _MISSING)
        chunks = [] if raw_input is _MISSING else raw_input if isinstance(raw_input, list) else [raw_input]
        if len(chunks) > LIMITS["chunks"]:
            raise EvidenceError("too many input chunks")
        params = o.get("params", _MISSING)
        parts = [_decode(c) for c in chunks]
        output = _decode(o.get("output"))
        key = _decode(o.get("key"))
        add = _decode(_get(params, "add"))
        xor = _decode(_get(params, "xor"))
        for d in (*parts, output, key, add, xor):
            total_bytes += len(d.data) if d.data is not None else 0
        if total_bytes > LIMITS["total_bytes"]:
            raise EvidenceError("evidence request exceeds total byte limit")
        merged = b"".join(d.data for d in parts) if parts and all(d.complete and d.data is not None for d in parts) else None
        pairing = _pairing([*parts, output], o) if parts else {"paired": False, "basis": "unpaired", "reason": "missing input"}
        if not parts:
            unavailable = "missing input"
        elif merged is None:
            unavailable = "input: " + "; ".join(str(d.reason) for d in parts if not d.complete)
        elif not output.complete or output.data is None:
            unavailable = "output: " + (output.reason or "missing bytes")
        elif not pairing["paired"]:
            unavailable = pairing["reason"]
        else:
            unavailable = None
        algorithms = o.get("algorithms", _MISSING)
        if algorithms is _MISSING or algorithms is None:
            algorithms = candidates
        checks: list[dict] = []
        label = o.get("parameter_label", _MISSING)
        for algorithm in _algorithms(algorithms, _truthy(o.get("key", _MISSING))):
            if unavailable:
                check: dict = {"algorithm": algorithm, "status": "unavailable", "reason": unavailable}
            else:
                computed = _compute(algorithm, merged, key, add, xor)
                if "expected" in computed:
                    expected = computed["expected"]
                    check = {"algorithm": algorithm,
                             "status": "matched" if expected == output.data else "mismatched",
                             "parameter_fingerprint": computed["fingerprint"],
                             "expected": {"bytes": len(expected), "sha256": _sha(expected)}}
                else:
                    check = {"algorithm": algorithm, "status": "unavailable", "reason": computed["reason"]}
            group = by_algorithm.setdefault(algorithm, {"algorithm": algorithm, "tested": 0, "matched": 0,
                                                        "mismatched": 0, "unavailable": 0})
            group[check["status"]] += 1
            if check["status"] != "unavailable":
                group["tested"] += 1
            fingerprint = check.get("parameter_fingerprint")
            if fingerprint:
                p = groups.setdefault(fingerprint, {"algorithm": algorithm, "fingerprint": fingerprint,
                                                    "labels": [], "observations": [], "key_sources": []})
                if _truthy(label) and not any(_strict_eq(label, x) for x in p["labels"]):
                    p["labels"].append(label)
                p["observations"].append(oid)
                if algorithm.startswith("hmac-") and _truthy(key.source):
                    dumped = json.dumps(key.source, sort_keys=False, default=str)
                    if not any(json.dumps(s, sort_keys=False, default=str) == dumped for s in p["key_sources"]):
                        p["key_sources"].append(key.source)
            checks.append(check)
        prepared.append({"o": o, "id": oid, "parts": parts, "merged": merged, "output": output, "key": key,
                         "add": add, "xor": xor, "pairing": pairing, "checks": checks})

    links: list[dict] = []
    total_links = 0
    outputs: dict[str, list[dict]] = {}
    for p in prepared:
        if p["output"].complete and p["output"].data:
            outputs.setdefault(_sha(p["output"].data), []).append(p)

    def same_call(src: object, dest: object) -> bool:
        return bool(_truthy(_get(src, "session")) and _truthy(_get(src, "call_id"))
                    and _strict_eq(_get(src, "session"), _get(dest, "session"))
                    and _strict_eq(_get(src, "call_id"), _get(dest, "call_id")))

    for p in prepared:
        targets = (
            ("input", p["merged"], p["parts"][0].source if p["parts"] else _MISSING),
            ("key", p["key"].data if p["key"].complete else None, p["key"].source),
            ("add", p["add"].data if p["add"].complete else None, p["add"].source),
            ("xor", p["xor"].data if p["xor"].complete else None, p["xor"].source),
        )
        for destination, data, source in targets:
            if not data:
                continue
            digest = _sha(data)
            for producer in outputs.get(digest, []):
                if producer["id"] == p["id"] or producer["output"].data != data:
                    continue
                total_links += 1
                if len(links) < LIMITS["links"]:
                    origin = producer["output"].source
                    shared = (all(same_call(part.source, origin) for part in p["parts"]) if destination == "input"
                              else same_call(source, origin))
                    links.append({"from": producer["id"], "to": p["id"], "destination": destination,
                                  "bytes": len(data), "sha256": digest, "shared_call_id": shared})

    rows = []
    for p in prepared:
        o = p["o"]
        role = o.get("role", _MISSING)
        row: dict = {"id": p["id"], "role": "unspecified" if role is _MISSING or role is None else role}
        if (label := o.get("parameter_label", _MISSING)) is not _MISSING:
            row["parameter_label"] = label
        row["pairing"] = p["pairing"]
        row["input"] = [d.descriptor() for d in p["parts"]]
        row["output"] = p["output"].descriptor()
        if _truthy(o.get("key", _MISSING)):
            row["key"] = p["key"].descriptor()
        params = o.get("params", _MISSING)
        if _truthy(params):
            row["parameters"] = {}
            if _truthy(_get(params, "add")):
                row["parameters"]["add"] = p["add"].descriptor()
            if _truthy(_get(params, "xor")):
                row["parameters"]["xor"] = p["xor"].descriptor()
        row["checks"] = p["checks"]
        row["matched"] = [c["algorithm"] for c in p["checks"] if c["status"] == "matched"]
        rows.append(row)

    tested = sum(1 for r in rows if any(c["status"] != "unavailable" for c in r["checks"]))
    matched = sum(1 for r in rows if r["matched"])
    loss = loss_in if loss_in is not _MISSING and loss_in is not None else {}
    analysis_complete = not any(c["status"] == "unavailable" for r in rows for c in r["checks"])
    if (_strict_eq(_get(loss, "complete"), False) or _truthy(_get(loss, "dropped"))
            or _truthy(_get(loss, "store_loss"))):
        collection_complete: bool | None = False
    elif _strict_eq(_get(loss, "complete"), True):
        collection_complete = True
    else:
        collection_complete = None
    return {
        "version": 1,
        "caveat": CAVEAT,
        "scope": "provided paired observations only; final/intermediate roles are caller declarations",
        "analysis_complete": analysis_complete,
        "capture_collection_complete": collection_complete,
        "complete": analysis_complete and collection_complete is True,
        "loss": loss,
        "counts": {"observations": len(rows), "paired": sum(1 for r in rows if r["pairing"]["paired"]),
                   "tested": tested, "matched": matched, "mismatched": tested - matched,
                   "unavailable": len(rows) - tested, "bytes": total_bytes},
        "algorithms": list(by_algorithm.values()),
        "parameter_groups": list(groups.values()),
        "rows": rows,
        "content_links": links,
        "total_links": total_links,
        "links_truncated": total_links > len(links),
    }


class CryptoEvidenceHandler:
    def crypto_evidence(self, args: dict) -> dict:
        """[TOOL] Verify paired input/output bytes against standard digests, HMACs and transforms."""
        tool = "crypto_evidence"
        action = args.get("action", "analyze")
        if action == "algorithms":
            return {"status": "ok", "tool": tool, "output": {"algorithms": list(ALGORITHMS), "limits": LIMITS}}
        if action != "analyze":
            return {"status": "error", "tool": tool, "error": f"unknown action {action!r} (analyze or algorithms)"}
        request: dict = {}
        if "observations" in args:
            request["observations"] = args.get("observations")
        if "candidates" in args:
            request["candidates"] = args.get("candidates")
        if "loss" in args:
            request["loss"] = args.get("loss")
        try:
            report = analyze(request)
        except EvidenceError as exc:
            return {"status": "error", "tool": tool, "reason": "invalid_evidence", "error": str(exc)}
        return {"status": "ok", "tool": tool, "output": report}
