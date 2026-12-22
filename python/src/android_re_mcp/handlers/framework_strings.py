"""
handlers/framework_strings.py — unified string extraction across non-Java/native layers.

Tool: framework_strings

Scans DEX string tables, APK assets (including JS/Hermes bundles), Flutter
Dart/engine libraries, Unity IL2CPP metadata, native libraries and an optional
decoded output directory. Every hit carries its source, layer and extraction
method; extraction is heuristic printable-string scanning unless noted, and
output is capped with honest totals.
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from android_re_mcp.handlers.apkdiff import _SECRET_PATTERNS
from android_re_mcp.handlers.apkscan import (
    entry_cap_mb,
    open_apk,
    read_entry_ex,
    skip_reason_text,
)
from android_re_mcp.handlers.static import _URL_RE, _dex_strings, _host_like

_DEFAULT_MIN_LEN = 6
_MAX_MATCHES = 200
_MAX_SOURCES = 200
_MAX_STRINGS_PER_SOURCE = 250_000
_MAX_SOURCE_BYTES = 64 * 1024 * 1024
_ABI_ALIASES = {
    "arm64": "arm64-v8a",
    "arm64-v8a": "arm64-v8a",
    "arm": "armeabi-v7a",
    "armeabi-v7a": "armeabi-v7a",
    "x86_64": "x86_64",
    "x86": "x86",
}
_TEXT_SUFFIXES = {
    ".js", ".mjs", ".cjs", ".json", ".xml", ".txt", ".html", ".htm", ".plist",
    ".properties", ".yaml", ".yml", ".config", ".csv", ".md", ".env", ".jsbundle",
    ".dart", ".kt", ".java", ".cs", ".asm", ".il", ".map", ".gradle",
}
_DECODED_SUFFIXES = _TEXT_SUFFIXES | {".smali", ".c", ".h", ".cpp", ".hpp", ".py", ".log"}
_CRYPTO_PATTERNS: list[tuple[str, re.Pattern[str], str, str]] = [
    ("ECB mode", re.compile(r"(?:AES|DES|DESede|Blowfish)/ECB", re.I), "MASWE-0007", "MASTG-TEST-0232"),
    ("weak symmetric algorithm", re.compile(r"\b(?:DES|DESede|RC4|ARCFOUR)\b|/DES/|/RC4/"),
     "MASWE-0007", "MASTG-TEST-0221"),
    ("insecure random", re.compile(r"\bjava\.util\.Random\b|\bMath\.random\b"),
     "MASWE-0012", "MASTG-TEST-0204"),
    ("weak hash", re.compile(r"\b(?:MD5|SHA-1|SHA1)\b"), "MASWE-0008", ""),
]


def _printable_strings(data: bytes, min_len: int) -> list[str]:
    rx = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    return [m.group(0).decode("ascii", "ignore") for m in rx.finditer(data)]


def _utf16le_strings(data: bytes, min_len: int) -> list[str]:
    rx = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    return [m.group(0).decode("utf-16-le", "ignore") for m in rx.finditer(data)]


def _text_lines(data: bytes, limit: int) -> list[str]:
    text = data.decode("utf-8", "ignore")
    out: list[str] = []
    for line in text.splitlines():
        if line.strip():
            out.append(line.strip())  # whole: minified JS and JSON are one line of megabytes
            if len(out) >= limit:
                break
    return out


def _is_text_asset(name: str) -> bool:
    lower = name.lower()
    return Path(lower).suffix in _TEXT_SUFFIXES


def _framework_guess(entries: list[str]) -> list[str]:
    joined = "\n".join(entries)
    guesses: list[str] = []
    if "lib/arm64-v8a/libflutter.so" in joined or "libflutter.so" in joined or \
            "flutter_assets/" in joined or "libapp.so" in joined:
        guesses.append("Flutter")
    if any(x in joined for x in ("libreactnativejni.so", "index.android.bundle", "libhermes")):
        guesses.append("React Native")
    if "libil2cpp.so" in joined or "global-metadata.dat" in joined or "libunity.so" in joined:
        guesses.append("Unity")
    if "libmonosgen-2.0.so" in joined or "libxamarin-app.so" in joined or "assemblies/" in joined:
        guesses.append("Xamarin")
    if "assets/www/" in joined or "org/apache/cordova" in joined:
        guesses.append("Cordova/Ionic")
    return guesses or ["Native (Java/Kotlin)"]


class _Collector:
    def __init__(self, min_len: int, custom: re.Pattern[str] | None):
        self.min_len = min_len
        self.custom = custom
        self.sources: list[dict] = []
        self.sources_total = 0
        self.layers: dict[str, dict] = {}
        self.urls: list[str] = []
        self.urls_seen: set[str] = set()
        self.cleartext: list[str] = []
        self.cleartext_seen: set[str] = set()
        self.secret_hits: list[dict] = []
        self.secret_seen: set[tuple[str, str, str]] = set()
        self.secret_total = 0
        self.crypto_hits: list[dict] = []
        self.crypto_seen: set[tuple[str, str, str]] = set()
        self.crypto_total = 0
        self.custom_hits: list[dict] = []
        self.custom_total = 0
        self.strings_total = 0
        self.truncated = False

    def add_source(self, name: str, layer: str, method: str, strings: list[str],
                   bytes_scanned: int, notes: list[str] | None = None,
                   truncated: bool = False) -> None:
        self.sources_total += 1
        info = self.layers.setdefault(layer, {"sources": 0, "strings": 0})
        info["sources"] += 1
        info["strings"] += len(strings)
        self.strings_total += len(strings)
        for value in strings:
            self._match(name, value)
        if len(self.sources) < _MAX_SOURCES:
            entry = {
                "source": name,
                "layer": layer,
                "method": method,
                "strings": len(strings),
                "bytes_scanned": bytes_scanned,
            }
            if truncated or len(strings) >= _MAX_STRINGS_PER_SOURCE:
                entry["truncated"] = True
                self.truncated = True
            if notes:
                entry["notes"] = notes[:10]
            self.sources.append(entry)
        elif not self.truncated:
            self.truncated = True

    def _match(self, source: str, value: str) -> None:
        if not value:
            return
        for match in _URL_RE.findall(value):
            candidate = match.rstrip(".,;")
            if len(candidate) <= 6:
                continue
            if "://" not in candidate and not _host_like(candidate):
                continue
            if candidate not in self.urls_seen:
                self.urls_seen.add(candidate)
                if len(self.urls) < _MAX_MATCHES:
                    self.urls.append(candidate)
                else:
                    self.truncated = True
            if candidate.lower().startswith("http://") and candidate not in self.cleartext_seen:
                self.cleartext_seen.add(candidate)
                if len(self.cleartext) < _MAX_MATCHES:
                    self.cleartext.append(candidate)
                else:
                    self.truncated = True
        for name, rx, risk in _SECRET_PATTERNS:
            for hit in rx.finditer(value):
                raw = hit.group(1) if hit.lastindex else hit.group(0)
                raw = (raw or "").strip()
                if not raw:
                    continue
                self.secret_total += 1
                key = (name, raw, source)
                if key in self.secret_seen:
                    continue
                self.secret_seen.add(key)
                if len(self.secret_hits) < _MAX_MATCHES:
                    self.secret_hits.append({
                        "pattern": name,
                        "risk": risk,
                        "value": raw[:300],
                        "source": source,
                    })
                else:
                    self.truncated = True
        for name, rx, maswe, mastg in _CRYPTO_PATTERNS:
            # a short string is one hit; in a long one (a minified bundle) each match gets its surroundings
            whole = len(value) <= 200
            for hit in rx.finditer(value):
                raw = value if whole else value[max(0, hit.start() - 80):hit.end() + 80][:200]
                self.crypto_total += 1
                key = (name, raw, source)
                if key not in self.crypto_seen:
                    self.crypto_seen.add(key)
                    if len(self.crypto_hits) < _MAX_MATCHES:
                        self.crypto_hits.append({
                            "pattern": name,
                            "value": raw,
                            "source": source,
                            "maswe": maswe,
                            "mastg_tests": [mastg] if mastg else [],
                        })
                    else:
                        self.truncated = True
                if whole:
                    break
        if self.custom is not None:
            for hit in self.custom.finditer(value):
                raw = (hit.group(0) or "").strip()
                if not raw:
                    continue
                self.custom_total += 1
                if len(self.custom_hits) < _MAX_MATCHES:
                    self.custom_hits.append({
                        "match": raw[:300],
                        "source": source,
                    })
                else:
                    self.truncated = True


def _entry_strings(data: bytes, min_len: int, mode: str) -> tuple[list[str], int, bool]:
    """Extract strings from bytes, pausing at the per-source string cap."""
    truncated = len(data) > _MAX_SOURCE_BYTES
    chunk = data[:_MAX_SOURCE_BYTES]
    if mode == "dex":
        values = _dex_strings(chunk)
    elif mode == "text":
        values = _text_lines(chunk, _MAX_STRINGS_PER_SOURCE)
    elif mode == "ascii_utf16":
        values = _printable_strings(chunk, min_len) + _utf16le_strings(chunk, min_len)
    else:
        values = _printable_strings(chunk, min_len)
    if len(values) > _MAX_STRINGS_PER_SOURCE:
        values = values[:_MAX_STRINGS_PER_SOURCE]
        truncated = True
    return values, len(chunk), truncated


class FrameworkStringsHandler:
    """Non-Java/native layer string extraction and pattern corroboration."""

    def framework_strings(self, args: dict) -> dict:
        apk_path = args.get("apk_path", "")
        abi = args.get("abi") or "arm64-v8a"
        min_len = args.get("min_len", _DEFAULT_MIN_LEN)
        decoded_dir = args.get("decoded_dir")
        custom_pattern = args.get("pattern")

        if not apk_path or not Path(apk_path).is_file():
            return {"status": "error", "tool": "framework_strings",
                    "error": f"apk_path '{apk_path}' not found"}
        if abi not in _ABI_ALIASES:
            return {"status": "error", "tool": "framework_strings",
                    "error": "abi must be one of: " + ", ".join(sorted(_ABI_ALIASES))}
        if isinstance(min_len, bool) or not isinstance(min_len, int) or not 1 <= min_len <= 128:
            return {"status": "error", "tool": "framework_strings",
                    "error": "min_len must be an integer between 1 and 128"}
        custom = None
        if custom_pattern is not None:
            if not isinstance(custom_pattern, str) or not custom_pattern or len(custom_pattern) > 500:
                return {"status": "error", "tool": "framework_strings",
                        "error": "pattern must be a non-empty regex string of at most 500 characters"}
            try:
                custom = re.compile(custom_pattern)
            except re.error as exc:
                return {"status": "error", "tool": "framework_strings",
                        "error": f"invalid regex in pattern: {exc}"}
        decoded_root: Path | None = None
        if decoded_dir is not None:
            if not isinstance(decoded_dir, str) or not decoded_dir:
                return {"status": "error", "tool": "framework_strings",
                        "error": "decoded_dir must be a non-empty path string"}
            decoded_root = Path(decoded_dir).expanduser()
            if not decoded_root.is_dir():
                return {"status": "error", "tool": "framework_strings",
                        "error": f"decoded_dir '{decoded_dir}' not found or not a directory"}

        abi_dir = _ABI_ALIASES[abi]
        collector = _Collector(min_len, custom)
        skipped: list[dict] = []
        notes: list[str] = []
        try:
            with open_apk(apk_path) as zf:
                entries = zf.namelist()
                cap = entry_cap_mb()
                frameworks = _framework_guess(entries)
                shipped = {name.split("/")[1] for name in entries
                           if name.startswith("lib/") and name.endswith(".so") and name.count("/") == 2}
                if shipped and abi_dir not in shipped:
                    fallback = next((a for a in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86") if a in shipped), None)
                    listed = ", ".join(sorted(shipped))
                    if args.get("abi") or fallback is None:
                        notes.append(f"the APK has no lib/{abi_dir} (it ships {listed}), so no native library was scanned")
                    else:
                        notes.append(f"the APK has no lib/{abi_dir} (it ships {listed}); scanned {fallback} instead")
                        abi = abi_dir = fallback
                for info in zf.infolist():
                    name = info.filename
                    if name.endswith("/"):
                        continue
                    layer = None
                    mode = "ascii"
                    if re.match(r"^classes\d*\.dex$", name):
                        layer, mode = "dex", "dex"
                    elif name.startswith("assets/"):
                        lower = name.lower()
                        if "flutter_assets" in lower:
                            layer, mode = "flutter", "text" if _is_text_asset(name) else "ascii_utf16"
                        elif "global-metadata.dat" in lower:
                            layer, mode = "il2cpp_metadata", "ascii_utf16"
                        elif _is_text_asset(name):
                            layer, mode = ("js_bundle" if lower.endswith((".bundle", ".js", ".jsbundle"))
                                           else "asset_text"), "text"
                        elif lower.endswith((".bundle", ".hbc")):
                            layer, mode = "js_bundle", "ascii"
                        else:
                            continue
                    elif name.startswith(f"lib/{abi_dir}/") and name.endswith(".so"):
                        base = name.rsplit("/", 1)[-1]
                        if base in ("libapp.so", "libflutter.so"):
                            layer, mode = "flutter", "ascii_utf16"
                        else:
                            layer, mode = "native", "ascii"
                    else:
                        continue
                    data, why = read_entry_ex(zf, info, cap)
                    if data is None:
                        skipped.append({"entry": name, "reason": skip_reason_text(why, cap)})
                        continue
                    values, scanned, truncated = _entry_strings(data, min_len, mode)
                    if layer in ("dex", "flutter", "il2cpp_metadata", "native", "js_bundle"):
                        method = {
                            "dex": "dex_string_table",
                            "flutter": "printable_ascii+utf16le_heuristic",
                            "il2cpp_metadata": "printable_ascii+utf16le_heuristic",
                            "native": "printable_ascii_heuristic",
                            "js_bundle": "printable_ascii_heuristic",
                        }[layer] if mode != "text" else "text_utf8"
                    else:
                        method = "text_utf8"
                    collector.add_source(name, layer, method, values, scanned, truncated=truncated)
                if decoded_root is not None:
                    decoded_sources = 0  # its own budget: an APK with 200 text assets must not use it up
                    for path in sorted(decoded_root.rglob("*")):
                        if not path.is_file() or path.suffix.lower() not in _DECODED_SUFFIXES:
                            continue
                        if decoded_sources >= _MAX_SOURCES:
                            notes.append(f"decoded_dir scan stopped after {_MAX_SOURCES} files")
                            collector.truncated = True
                            break
                        decoded_sources += 1
                        try:
                            with path.open("rb") as fh:
                                raw = fh.read(_MAX_SOURCE_BYTES + 1)  # one over, so a cut file counts as truncated
                        except OSError as exc:
                            notes.append(f"decoded file unreadable: {path.name}: {exc}")
                            continue
                        values, scanned, truncated = _entry_strings(raw, min_len, "text")
                        collector.add_source("decoded:" + path.relative_to(decoded_root).as_posix(),
                                             "decoded", "text_utf8", values, scanned,
                                             truncated=truncated)
        except (OSError, zipfile.BadZipFile) as exc:
            return {"status": "error", "tool": "framework_strings",
                    "error": f"cannot open APK: {exc}"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "framework_strings", "error": str(exc)}

        output = {
            "framework_guess": frameworks,
            "abi": abi,
            "min_len": min_len,
            "sources": collector.sources,
            "sources_total": collector.sources_total,
            "layers": collector.layers,
            "strings_scanned": collector.strings_total,
            "urls": collector.urls,
            "urls_total": len(collector.urls_seen),
            "cleartext_http_urls": collector.cleartext,
            "cleartext_http_total": len(collector.cleartext_seen),
            "secret_hits": collector.secret_hits,
            "secret_total": collector.secret_total,
            "crypto_hits": collector.crypto_hits,
            "crypto_total": collector.crypto_total,
            "custom_matches": collector.custom_hits,
            "custom_total": collector.custom_total,
            "truncated": collector.truncated,
            "skipped": skipped[:50],
            "limitations": [
                "Extraction is printable-string/string-table based, not a full format-aware parser "
                "(Dart AOT object pools, Hermes bytecode function tables and IL2CPP metadata are heuristic).",
                "Absence of a match in a scanned layer is not proof of absence; encrypted, compressed or "
                "obfuscated data will not appear as plain strings.",
                "Decoded output directories (hermes_decode, Blutter, il2cpp_dump) only add coverage for "
                "the files they contain.",
            ],
        }
        if notes:
            output["notes"] = notes
        if collector.sources_total > len(collector.sources):
            output["sources_truncated"] = True
            output["truncated"] = True
        return {"status": "ok", "tool": "framework_strings", "output": output}
