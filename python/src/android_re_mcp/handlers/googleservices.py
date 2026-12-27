"""
handlers/googleservices.py — Google/Firebase configuration extraction.

Ported from the npm server's ``src/tools/android/google-services.ts``
as PyPI tool E-PY-12. Three sources, as in npm:

  * ``google-services.json`` — parsed from the APK (exact
    ``assets/google-services.json`` first, else any entry whose name
    ends with ``google-services.json``): project info, per-client
    package/app-id/API-key/OAuth client list.
  * with ``smali_dir`` (an apktool decompile): ``res/values/strings.xml``
    scanned for the ten well-known Google string-resource keys —
    structured ``key = value`` pairs.
  * without ``smali_dir``: ``resources.arsc`` scanned for the five
    Google patterns from the npm ``patterns.ts`` (names + risks kept
    verbatim) — zero-dependency printable-string extraction instead of
    the external ``strings(1)`` binary, through the shared
    :mod:`apkscan` machinery (size caps included).

Every section degrades honestly on its own: unparseable JSON, missing
strings.xml, missing resources.arsc — each reports the real reason
instead of failing the whole tool.
"""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

from android_re_mcp.handlers import apkscan
from android_re_mcp.handlers.apkscan import (
    _env_max_mb,
    _open_zip,
    _printable_strings,
    _printable_strings_utf16le,
    read_entry_ex,
    skip_reason_text,
)

# Verbatim from the npm patterns.ts GOOGLE_PATTERNS (names + risks).
_GOOGLE_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "HIGH"),
    (
        "Firebase Realtime DB URL",
        re.compile(r"https://[a-z0-9][a-z0-9\-]{1,61}\.(?:firebaseio\.com|[a-z0-9\-]+\.firebasedatabase\.app)"),
        "HIGH",
    ),
    ("Firebase Storage Bucket", re.compile(r"[a-z0-9][a-z0-9\-]{3,62}\.(?:appspot\.com|firebasestorage\.app)"), "MEDIUM"),
    ("GCP Storage URL", re.compile(r"https://storage\.googleapis\.com/[a-z0-9\-._/]{3,}"), "MEDIUM"),
    (
        "Google OAuth Client ID",
        re.compile(r"[0-9]{6,14}-[a-z0-9]{32}\.apps\.googleusercontent\.com"),
        "MEDIUM",
    ),
]

# Verbatim from the npm GOOGLE_STRING_KEYS (order = output order).
_GOOGLE_STRING_KEYS = (
    "google_app_id",
    "google_api_key",
    "google_crash_reporting_api_key",
    "google_storage_bucket",
    "project_id",
    "gcm_defaultSenderId",
    "default_web_client_id",
    "firebase_database_url",
    "google_maps_key",
    "google_maps_api_key",
)

_GS_JSON_EXACT = "assets/google-services.json"


class GoogleServicesHandler:
    """Stateless Google/Firebase config extraction."""

    def android_google_services(self, args: dict) -> dict:
        """[TOOL] Extract Google/Firebase config from an APK."""
        apk_path = args.get("apk_path", "")
        smali_dir = args.get("smali_dir", "")

        if not apk_path or not Path(apk_path).is_file():
            return {
                "status": "error",
                "tool": "android_google_services",
                "error": f"apk_path '{apk_path}' not found",
            }

        try:
            zf = _open_zip(apk_path)
        except (apkscan.PayloadTooLarge, zipfile.BadZipFile, OSError) as exc:
            return {"status": "error", "tool": "android_google_services", "error": str(exc)}

        output: dict = {"apk_path": apk_path}
        try:
            output["google_services_json"] = self._read_gs_json(zf)
            if smali_dir:
                folder = Path(smali_dir)
                if not folder.is_dir():
                    return {
                        "status": "error",
                        "tool": "android_google_services",
                        "error": f"smali_dir '{smali_dir}' not found",
                    }
                output["string_resources"] = self._strings_xml(folder)
            else:
                output["arsc_scan"] = self._scan_arsc(zf)
        finally:
            zf.close()

        return {"status": "ok", "tool": "android_google_services", "output": output}

    # ── google-services.json ─────────────────────────────────────────────
    def _read_gs_json(self, zf: zipfile.ZipFile) -> dict:
        entry = None
        for info in zf.infolist():
            if info.filename == _GS_JSON_EXACT:
                entry = info
                break  # exact location wins
            if entry is None and info.filename.endswith("google-services.json"):
                entry = info
        if entry is None:
            return {"present": False, "note": "not found in APK assets"}

        cap = _env_max_mb(apkscan.ENTRY_CAP_ENV, apkscan.DEFAULT_ENTRY_CAP_MB)
        data, why = read_entry_ex(zf, entry, cap)
        if data is None:
            return {
                "present": True,
                "entry": entry.filename,
                "parse_error": f"entry {skip_reason_text(why, cap)}",
            }
        try:
            parsed = json.loads(data.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError):
            return {
                "present": True,
                "entry": entry.filename,
                "parse_error": "could not parse google-services.json",
            }
        return {"present": True, "entry": entry.filename, **self._gs_facts(parsed)}

    @staticmethod
    def _gs_facts(parsed: object) -> dict:
        """Facts from a parsed google-services.json.

        Valid JSON that is not shaped like the file (a list, a number, ``{"client": [1, 2]}``)
        degrades per section instead of raising: an APK's asset is untrusted input
        (pass-2 F-41: ``[]`` raised ``'list' object has no attribute 'get'``).
        """
        if not isinstance(parsed, dict):
            return {"parse_error": f"google-services.json holds a JSON {type(parsed).__name__}, not an object",
                    "project_info": {}, "client_count": 0, "clients": []}

        def obj(value: object) -> dict:
            return value if isinstance(value, dict) else {}

        def items(value: object) -> list:
            return value if isinstance(value, list) else []

        problems: list[str] = []
        raw_proj = parsed.get("project_info")
        if raw_proj is not None and not isinstance(raw_proj, dict):
            problems.append("project_info is not an object")
        proj = obj(raw_proj)
        project_info = {
            key: proj[key]
            for key in ("project_number", "project_id", "firebase_url", "storage_bucket")
            if proj.get(key)
        }
        raw_clients = parsed.get("client")
        if raw_clients is not None and not isinstance(raw_clients, list):
            problems.append("client is not a list")
        clients: list[dict] = []
        skipped = 0
        for client in items(raw_clients):
            if not isinstance(client, dict):
                skipped += 1
                continue
            info = obj(client.get("client_info"))
            android_info = obj(info.get("android_client_info"))
            api_keys = items(obj(client.get("services")).get("api_key"))
            oauth = [
                {"client_id": oc.get("client_id"), "client_type": oc.get("client_type")}
                for oc in items(client.get("oauth_client"))
                if isinstance(oc, dict) and oc.get("client_id")
            ]
            clients.append({
                "package_name": android_info.get("package_name"),
                "app_id": info.get("mobilesdk_app_id"),
                "api_key": obj(api_keys[0]).get("current_key") if api_keys else None,
                "oauth_clients": oauth,
            })
        if skipped:
            problems.append(f"{skipped} client entr{'y' if skipped == 1 else 'ies'} that are not objects skipped")
        return {
            "project_info": project_info,
            "client_count": len(clients),
            "clients": clients,
            **({"note": "; ".join(problems)} if problems else {}),
        }

    # ── res/values/strings.xml (smali_dir path) ──────────────────────────
    @staticmethod
    def _strings_xml(folder: Path) -> dict:
        source = folder / "res" / "values" / "strings.xml"
        if not source.is_file():
            return {"source": str(source), "error": f"strings.xml not found at: {source}"}
        try:
            xml = source.read_text("utf-8", errors="replace")
        except OSError as exc:
            return {"source": str(source), "error": str(exc)}
        import xml.etree.ElementTree as ET

        try:
            root = ET.fromstring(xml)
        except ET.ParseError as exc:
            return {"source": str(source), "error": f"strings.xml is not valid XML: {exc}"}
        # ElementTree skips XML comments (so commented-out keys never match) and
        # decodes entities (&amp; -> &). Keep key-list order like the old loop did.
        values_by_name: dict[str, list[str]] = {}
        for el in root.iter():
            tag = el.tag if isinstance(el.tag, str) else ""
            if tag != "string" and not tag.endswith("}string"):
                continue
            name = (el.get("name") or "").lower()
            if name:
                values_by_name.setdefault(name, []).append("".join(el.itertext()).strip())
        found: list[dict] = []
        for key in _GOOGLE_STRING_KEYS:
            for val in values_by_name.get(key, []):
                found.append({"key": key, "value": val})
        return {
            "source": str(source),
            "keys_checked": len(_GOOGLE_STRING_KEYS),
            "found": found,
            **({"note": "No Google-related string resources found"} if not found else {}),
        }

    # ── resources.arsc scan (no smali_dir path) ──────────────────────────
    @staticmethod
    def _scan_arsc(zf: zipfile.ZipFile) -> dict:
        entry = next((i for i in zf.infolist() if i.filename == "resources.arsc"), None)
        if entry is None:
            return {"present": False, "note": "resources.arsc not found in APK"}
        cap = _env_max_mb(apkscan.ENTRY_CAP_ENV, apkscan.DEFAULT_ENTRY_CAP_MB)
        data, why = read_entry_ex(zf, entry, cap)
        if data is None:
            return {
                "present": True,
                "note": f"resources.arsc {skip_reason_text(why, cap)} — scan skipped",
            }
        # strings -a -n 8 over the arsc, plus its UTF-16LE runs (a UTF-16 string pool), scanned with the Google patterns
        text = _printable_strings(data) + "\n" + _printable_strings_utf16le(data)
        results = apkscan.scan_text(text, _GOOGLE_PATTERNS)
        return {
            "present": True,
            "patterns": results,
            **({"note": "No Google patterns found"} if not results else {}),
        }
