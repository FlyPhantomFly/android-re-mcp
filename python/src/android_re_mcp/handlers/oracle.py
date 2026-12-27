"""Oracle and differential harness: call one of the target's own Java methods with recorded
arguments, replay it with patched inputs and report which inputs move the output.

The pure core (path language, diff summary, first difference, stability count) is a port of
AndroidDecryptHub's ``daemon/src/oracle.ts`` (MIT, Copyright (c) 2026 taisuii) and keeps its
JavaScript semantics, so a path, patch or comparison means the same thing in both:

* ``JSON.stringify`` equality: object keys in JavaScript's own order (integer-like keys first,
  ascending, then insertion order), ``1.0`` printed as ``1``, ``undefined`` dropped from objects and
  ``null`` in arrays;
* ``===`` for ``firstDifference``: ``true`` is not ``1``;
* ``Number(key)`` for array indexes (``" 1 "``, ``"0x1"`` and ``"1e0"`` all reach index 1);
* a named key set on an array is lost when the arguments go through JSON, as in the TypeScript.

Two deliberate differences: an array index above ``MAX_INDEX`` is refused (the TypeScript grows a
sparse array that JSON then fills with nulls), and ``__proto__``/``constructor`` are plain keys here.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

MAX_INDEX = 4096


class _Undefined:
    """JavaScript's ``undefined``: a path that leads nowhere."""

    _instance: "_Undefined | None" = None

    def __new__(cls) -> "_Undefined":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "undefined"

    def __bool__(self) -> bool:
        return False


UNDEFINED = _Undefined()

# String.prototype.trim's whitespace: WhiteSpace and LineTerminator of ECMA-262.
_JS_SPACE = ("\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008"
             "\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff")
_PATH_TOKEN = re.compile(r"([^.\[\]]+)|\[([0-9]+)\]")
_DIGITS = re.compile(r"[0-9]+")
_DECIMAL = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_RADIX = {"0x": 16, "0o": 8, "0b": 2}


class OracleError(ValueError):
    """A request the oracle refuses (bad path, index too large)."""


def js_trim(s: str) -> str:
    return s.strip(_JS_SPACE)


def js_number(s: str) -> float:
    """``Number(s)`` for a string."""
    t = js_trim(s)
    if t == "":
        return 0.0
    prefix = t[:2].lower()
    if prefix in _RADIX:
        try:
            return float(int(t[2:], _RADIX[prefix])) if t[2:] and "_" not in t[2:] else math.nan
        except ValueError:
            return math.nan
    if t in ("Infinity", "+Infinity"):
        return math.inf
    if t == "-Infinity":
        return -math.inf
    if _DECIMAL.fullmatch(t):
        return float(t)
    return math.nan


def _index(key: str) -> int | None:
    """The array index ``cur[Number(key)]`` reaches, or None when it names no element."""
    n = js_number(key)
    if math.isnan(n) or math.isinf(n) or n != int(n) or n < 0:
        return None
    if n > MAX_INDEX:
        raise OracleError(f"array index {key!r} is above {MAX_INDEX}")
    return int(n)


def split_path(path: str) -> list[str]:
    """Dot/bracket notation: ``args[1][0].$bytesHex``, ``result[0].b5``, ``[0]``."""
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in _PATH_TOKEN.finditer(path)]


def _js_type(v: Any) -> str:
    if v is UNDEFINED:
        return "undefined"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    return "object"  # None (null), list, dict


def _parse_json(text: str) -> Any:
    def refuse(name: str) -> Any:
        raise ValueError(name)

    return json.loads(text, parse_constant=refuse)


def get_path(value: Any, path: str) -> Any:
    """Walk *path*; a string that looks like JSON is parsed before the next step."""
    cur = value
    for key in split_path(path):
        if isinstance(cur, str):
            t = js_trim(cur)
            if t.startswith("{") or t.startswith("["):
                try:
                    cur = _parse_json(t)
                except ValueError:
                    pass
        if cur is None or cur is UNDEFINED:
            return UNDEFINED
        if isinstance(cur, list):
            n = js_number(key)
            if math.isnan(n) or math.isinf(n) or n != int(n):
                return UNDEFINED
            i = int(n)
            cur = cur[i] if 0 <= i < len(cur) else UNDEFINED
        elif isinstance(cur, dict):
            cur = cur.get(key, UNDEFINED)
        else:
            return UNDEFINED
    return cur


def _set_index(arr: list, i: int, value: Any) -> None:
    while len(arr) <= i:
        arr.append(UNDEFINED)  # a hole: null once it goes through JSON
    arr[i] = value


def set_path(value: Any, path: str, nxt: Any) -> Any:
    """Immutable deep set: a copy with *path* replaced (arrays grow with holes as needed)."""
    keys = split_path(path)
    if not keys:
        return nxt
    if isinstance(value, list):
        root: Any = list(value)
    elif isinstance(value, dict):
        root = dict(value)
    else:
        root = {}
    cur: Any = root
    for pos, key in enumerate(keys):
        last = pos == len(keys) - 1
        if last:
            if isinstance(cur, list) and _DIGITS.fullmatch(key):
                _set_index(cur, _index(key), nxt)  # type: ignore[arg-type]
            elif isinstance(cur, dict):
                cur[key] = nxt
            # a named key on an array: JSON drops it, so it is dropped here
            break
        want_array = bool(_DIGITS.fullmatch(keys[pos + 1]))
        if isinstance(cur, list):
            i = _index(key)
            child = cur[i] if i is not None and i < len(cur) else UNDEFINED
        elif isinstance(cur, dict):
            child = cur.get(key, UNDEFINED)
        else:
            child = UNDEFINED
        child = (list(child) if isinstance(child, list) else dict(child)) if isinstance(child, (list, dict)) else (
            [] if want_array else {})
        if isinstance(cur, list):
            i = _index(key)
            if i is not None:
                _set_index(cur, i, child)
            # cur[NaN] = child: a property JSON drops; the rest of the path writes into nothing
        elif isinstance(cur, dict):
            cur[key] = child
        cur = child
    return root


def _canonical_index(key: str) -> int | None:
    if key == "0" or (key[:1] in "123456789" and key.isdigit() and key.isascii()):
        n = int(key)
        if n < 2**32 - 1:
            return n
    return None


def js_keys(obj: dict) -> list[str]:
    """``Object.keys`` order: array-index keys ascending, then the others in insertion order."""
    ints = sorted((n, k) for k in obj if (n := _canonical_index(k)) is not None)
    return [k for _, k in ints] + [k for k in obj if _canonical_index(k) is None]


def _js_num(v: float | int) -> str:
    if isinstance(v, int):
        # JavaScript holds every number as a double: 2**53 + 1 prints as 2**53
        return str(v) if abs(v) <= 2**53 else _js_num(_as_double(v))
    if math.isnan(v) or math.isinf(v):
        return "null"
    if v == 0:
        return "0"
    if v == int(v) and abs(v) < 1e21:
        return str(int(v))
    r = repr(v)
    if "e" in r:
        mant, exp = r.split("e")
        sign = "-" if exp.startswith("-") else "+"
        return f"{mant}e{sign}{exp.lstrip('+-').lstrip('0') or '0'}"
    return r


def js_stringify(v: Any) -> str | None:
    """``JSON.stringify(v)``; None where JavaScript answers ``undefined``."""
    if v is UNDEFINED:
        return None
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return _js_num(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(js_stringify(x) or "null" for x in v) + "]"
    if isinstance(v, dict):
        parts = []
        for k in js_keys(v):
            s = js_stringify(v[k])
            if s is not None:
                parts.append(json.dumps(k, ensure_ascii=False) + ":" + s)
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"not JSON: {type(v).__name__}")


def clone_json(v: Any) -> Any:
    s = js_stringify(v)
    return UNDEFINED if s is None else _parse_json(s)


def to_json(v: Any) -> Any:
    """A value for a reply: ``undefined`` becomes null, holes too, keys in JavaScript's order."""
    s = js_stringify(v)
    return None if s is None else _parse_json(s)


def summarize_diff(baseline: Any, rows: list[dict]) -> dict:
    """Baseline vs one observation per variant. A path is sensitive when it was the only patch of a
    variant whose output changed, insensitive when it was the only patch of one that did not (and
    never sensitive)."""
    base = js_stringify(baseline)
    out = [{"label": r["label"], "value": r["value"], "same": js_stringify(r["value"]) == base,
            "changedPaths": [p["path"] for p in r["patches"]]} for r in rows]
    sensitive: dict[str, None] = {}
    insensitive: dict[str, None] = {}
    for row, r in zip(out, rows, strict=True):
        if len(r["patches"]) != 1:
            continue
        p = r["patches"][0]["path"]
        (insensitive if row["same"] else sensitive)[p] = None
    for p in sensitive:
        insensitive.pop(p, None)
    return {"baseline": baseline, "rows": out, "sensitive": list(sensitive), "insensitive": list(insensitive)}


def _strict_equal(a: Any, b: Any) -> bool:
    ta, tb = _js_type(a), _js_type(b)
    if ta != tb:
        return False
    if ta == "object":
        return a is b
    if ta == "number":
        return _as_double(a) == _as_double(b)  # NaN is never equal, as with ===
    return a == b


def _as_double(v: float | int) -> float:
    """The double JavaScript holds for a JSON number (2**53 + 1 reads as 2**53)."""
    try:
        return float(v)
    except OverflowError:
        return math.inf if v > 0 else -math.inf


def first_difference(a: Any, b: Any, path: str = "") -> str | None:
    """The first path where two JSON values differ; None when equal."""
    if _strict_equal(a, b):
        return None
    if _js_type(a) != _js_type(b) or a is None or b is None:
        return path or "<root>"
    if isinstance(a, list) and isinstance(b, list):
        for i in range(max(len(a), len(b))):
            d = first_difference(a[i] if i < len(a) else UNDEFINED, b[i] if i < len(b) else UNDEFINED,
                                 f"{path}[{i}]")
            if d:
                return d
        return None
    if _js_type(a) == "object":
        left = a if isinstance(a, dict) else {str(i): x for i, x in enumerate(a) if x is not UNDEFINED}
        right = b if isinstance(b, dict) else {str(i): x for i, x in enumerate(b) if x is not UNDEFINED}
        keys = dict.fromkeys(js_keys(left) + js_keys(right))
        for key in keys:
            d = first_difference(left.get(key, UNDEFINED), right.get(key, UNDEFINED),
                                 f"{path}.{key}" if path else key)
            if d:
                return d
        return None
    return path or "<root>"


def stability_repeat(repeat: Any) -> int:
    """ADH's clamp: a positive count up to 8, else 3."""
    try:
        n = float(repeat)
    except (TypeError, ValueError):
        n = math.nan
    n = n if n > 0 else 3
    return int(math.ceil(max(1, min(8, n))))


def stability_report(values: list) -> dict:
    serialized = [js_stringify(v) for v in values]
    distinct = len(dict.fromkeys(serialized))
    first = None
    for i in range(1, len(values)):
        if serialized[i] != serialized[0]:
            first = first_difference(values[0], values[i])
            if first:
                break
    return {"distinct": distinct, "stable": distinct == 1, "firstDiff": first}


# ── templates and actions ────────────────────────────────────────────────────

MAX_TEMPLATES = 64
MAX_VARIANTS = 32


class Templates:
    """Recorded calls, each bound to the Frida session it was recorded in."""

    def __init__(self) -> None:
        self._next = 1
        self._items: dict[int, dict] = {}

    def add(self, template: dict) -> int:
        if len(self._items) >= MAX_TEMPLATES:
            raise OracleError(f"{MAX_TEMPLATES} oracles are recorded; drop one first")
        tid = self._next
        self._next += 1
        self._items[tid] = {"id": tid, **template}
        return tid

    def get(self, tid: Any) -> dict | None:
        try:
            return self._items.get(int(tid))
        except (TypeError, ValueError):
            return None

    def drop(self, tid: Any) -> bool:
        t = self.get(tid)
        return t is not None and self._items.pop(t["id"], None) is not None

    def listed(self) -> list[dict]:
        return [{k: v for k, v in t.items() if k not in ("result", "session")} for t in self._items.values()]

    def clear(self) -> int:
        n = len(self._items)
        self._items.clear()
        return n


def record(templates: Templates, invoke: Any, spec: dict, extract: str, session: Any) -> dict:
    """One call, kept as a template. *invoke(spec, args)* answers ``{ok, reply}`` or ``{ok:false, error}``."""
    r = invoke(spec, spec["args"])
    if not r["ok"]:
        return {"ok": False, "error": r["error"], **({"call": r["call"]} if r.get("call") else {})}
    baseline = get_path(r["reply"], extract)
    tid = templates.add({**spec, "extract": extract, "baseline": baseline, "result": r["reply"], "session": session})
    return {"ok": True, "id": tid, "baseline": to_json(baseline), "result": r["reply"]}


def replay(template: dict, invoke: Any, patches: list[dict]) -> dict:
    args = clone_json(template["args"])
    for p in patches:
        args = set_path(args, p["path"], p.get("value", UNDEFINED))
    r = invoke(template, to_json(args))
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    value = get_path(r["reply"], template["extract"])
    return {"ok": True, "id": template["id"], "value": value,
            "changed": js_stringify(value) != js_stringify(template["baseline"]), "patches": patches}


def diff(template: dict, invoke: Any, variants: list[dict]) -> dict:
    if not variants:
        return {"ok": False, "error": "diff needs at least one variant"}
    rows = []
    for v in variants:
        patches = v.get("patches") or []
        r = replay(template, invoke, patches)
        label = v.get("label")
        if not r["ok"]:
            return {"ok": False, "error": f"variant {label if label is not None else len(rows)}: {r['error']}"}
        rows.append({"label": str(label) if label is not None else str(len(rows)), "patches": patches,
                     "value": r["value"]})
    d = summarize_diff(template["baseline"], rows)
    d["baseline"] = to_json(d["baseline"])
    for row in d["rows"]:
        row["value"] = to_json(row["value"])
    return {"ok": True, "id": template["id"], "extract": template["extract"], "diff": d}


def stability(template: dict, invoke: Any, repeat: Any, patches: list[dict]) -> dict:
    n = stability_repeat(repeat)
    values = []
    for i in range(n):
        r = replay(template, invoke, patches)
        if not r["ok"]:
            return {"ok": False, "error": f"run {i + 1}: {r['error']}"}
        values.append(r["value"])
    return {"ok": True, "id": template["id"], "repeat": n, "runs": len(values), **stability_report(values),
            "values": [to_json(v) for v in values], "extract": template["extract"]}
