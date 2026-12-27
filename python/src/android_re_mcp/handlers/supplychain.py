"""
handlers/supplychain.py — supply-chain depth without overclaiming.

Tool: supply_chain_audit

Two tracks:
  * APK-side inventory (authoritative for what is present as bytes): native
    library hashes, embedded SDK/library markers, package/version identity.
  * Optional developer CycloneDX SBOM (authoritative for dependency identity):
    parsed components, vulnerabilities, and provenance checks against the APK.
No CVE database is bundled; vulnerabilities are only reported when the supplied
SBOM carries them.
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path

from android_re_mcp.handlers.apkscan import (
    PayloadTooLarge,
    entry_cap_mb,
    open_apk,
    read_entry_ex,
    read_file_capped,
    sha256_file,
    skip_reason_text,
)
from android_re_mcp.handlers.static import _dex_strings

_LIB_ENTRY = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")
_MAX_LIST = 250

# Markers are substring checks over APK entry names and DEX string tables.
# Presence means "candidate bundled component", never a resolved version.
_SDK_MARKERS: list[tuple[str, str, tuple[str, ...]]] = [
    ("OkHttp", "network", ("okhttp3/OkHttpClient", "okhttp3/")),
    ("Retrofit", "network", ("retrofit2/Retrofit", "retrofit2/")),
    ("Gson", "serialization", ("com/google/gson/Gson",)),
    ("Firebase", "backend", ("com/google/firebase/", "firebase-")),
    ("Crashlytics", "analytics", ("com/google/firebase/crashlytics", "com/crashlytics/")),
    ("Google Play Services", "platform", ("com/google/android/gms/",)),
    ("AdMob", "ads", ("com/google/android/gms/ads/",)),
    ("AppsFlyer", "analytics", ("com/appsflyer/", "libappsflyer")),
    ("Adjust", "analytics", ("com/adjust/sdk/",)),
    ("Sentry", "telemetry", ("io/sentry/",)),
    ("Glide", "media", ("com/bumptech/glide/",)),
    ("Picasso", "media", ("com/squareup/picasso/",)),
    ("SQLCipher", "storage", ("net/sqlcipher/", "libsqlcipher")),
    ("BouncyCastle", "crypto", ("org/bouncycastle/",)),
    ("Conscrypt", "crypto", ("org/conscrypt/",)),
    ("Flutter", "framework", ("libflutter.so", "flutter_assets/")),
    ("React Native", "framework", ("libreactnativejni.so", "assets/index.android.bundle")),
    ("Hermes", "framework", ("libhermes", "index.android.bundle")),
    ("Unity", "framework", ("libunity.so", "libil2cpp.so", "assets/bin/Data/")),
    ("Xamarin", "framework", ("libmonosgen-2.0.so", "libxamarin-app.so", "assemblies/")),
    ("Cordova/Ionic", "framework", ("org/apache/cordova", "assets/www/")),
]


def _error(tool: str, message: str) -> dict:
    return {"status": "error", "tool": tool, "error": message}


def _native_inventory(zf: zipfile.ZipFile, cap: int) -> dict:
    libraries: list[dict] = []
    skipped: list[dict] = []
    total = 0
    for info in zf.infolist():
        match = _LIB_ENTRY.match(info.filename)
        if not match:
            continue
        total += 1
        data, why = read_entry_ex(zf, info, cap)
        if data is None:
            skipped.append({"entry": info.filename, "reason": skip_reason_text(why, cap)})
            continue
        if len(libraries) < _MAX_LIST:
            libraries.append({
                "entry": info.filename,
                "abi": match.group(1),
                "basename": match.group(2),
                "size": info.file_size,
                "sha256": hashlib.sha256(data).hexdigest(),
            })
    return {
        "total": total,
        "shown": len(libraries),
        "truncated": total > len(libraries),
        "libraries": libraries,
        "skipped": skipped[:100],
    }


def _sdk_fingerprints(zf: zipfile.ZipFile, cap: int) -> tuple[list[dict], list[dict]]:
    entries = zf.namelist()
    entry_blob = "\n".join(entries)
    notes: list[dict] = []
    dex_strings: list[str] = []
    for info in zf.infolist():
        if not re.match(r"^classes\d*\.dex$", info.filename):
            continue
        data, why = read_entry_ex(zf, info, cap)
        if data is None:
            notes.append({"entry": info.filename, "reason": skip_reason_text(why, cap)})
            continue
        dex_strings.extend(_dex_strings(data))
    dex_blob = "\n".join(dex_strings)
    results: list[dict] = []
    for name, category, markers in _SDK_MARKERS:
        matched: list[dict] = []
        sources: set[str] = set()
        for marker in markers:
            m_entry = marker in entry_blob
            m_dex = marker in dex_blob
            if m_entry or m_dex:
                sources.add("entry_names" if m_entry else "dex_string_table")
                matched.append({"marker": marker, "entry_names": m_entry, "dex_string_table": m_dex})
        if matched:
            results.append({
                "name": name,
                "category": category,
                "confidence": "inferred",
                "sources": sorted(sources),
                "markers_matched": matched[:5],
            })
    results.sort(key=lambda item: item["name"])
    return results, notes


def _tool_names(tools: object) -> list[str]:
    names: list[str] = []
    items = tools if isinstance(tools, list) else (
        tools.get("components") if isinstance(tools, dict) and isinstance(tools.get("components"), list)
        else ([tools] if isinstance(tools, dict) else [])
    )
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict):
            vendor = item.get("vendor")
            name = item.get("name")
            version = item.get("version")
            if isinstance(vendor, str) and isinstance(name, str):
                label = f"{vendor}/{name}"
            elif isinstance(name, str):
                label = name
            else:
                label = str(item.get("author") or item.get("id") or "tool")
            if isinstance(version, str) and version:
                label += f"@{version}"
            if label not in names:
                names.append(label[:120])
        elif isinstance(item, str) and item not in names:
            names.append(item[:120])
    return names[:20]


def _parse_cyclonedx(path: str, identity: dict) -> dict:
    p = Path(path).expanduser()
    if not p.is_file():
        raise ValueError(f"sbom_path '{path}' not found or not a file")
    try:
        raw = read_file_capped(p)
    except PayloadTooLarge as exc:
        raise ValueError(str(exc)) from exc
    except OSError as exc:
        raise ValueError(f"cannot read sbom_path: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"sbom_path is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or str(data.get("bomFormat", "")).lower() != "cyclonedx":
        raise ValueError("sbom_path is not a CycloneDX JSON document (bomFormat != CycloneDX)")

    components_raw = data.get("components")
    components_raw = components_raw if isinstance(components_raw, list) else []
    components: list[dict] = []
    for component in components_raw:
        if not isinstance(component, dict):
            continue
        if len(components) >= _MAX_LIST:
            break
        entry = {
            "name": str(component.get("name", ""))[:200],
            "version": str(component.get("version", ""))[:120] if component.get("version") is not None else None,
            "type": str(component.get("type", ""))[:60] or None,
            "purl": str(component.get("purl", ""))[:300] or None,
            "scope": str(component.get("scope", ""))[:40] or None,
        }
        if entry["name"]:
            components.append(entry)

    vuln_raw = data.get("vulnerabilities")
    vuln_raw = vuln_raw if isinstance(vuln_raw, list) else []
    vulnerabilities: list[dict] = []
    severity_counts: dict[str, int] = {}
    for vuln in vuln_raw:
        if not isinstance(vuln, dict):
            continue
        rating = vuln.get("ratings") if isinstance(vuln.get("ratings"), list) else []
        severity = None
        if rating and isinstance(rating[0], dict):
            severity = str(rating[0].get("severity", "")).lower() or None
        severity = severity or "unknown"
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        if len(vulnerabilities) >= _MAX_LIST:
            continue
        affects = []
        for item in vuln.get("affects") if isinstance(vuln.get("affects"), list) else []:
            if isinstance(item, dict) and item.get("ref"):
                affects.append(str(item["ref"])[:200])
        source = vuln.get("source") if isinstance(vuln.get("source"), dict) else {}
        analysis = vuln.get("analysis") if isinstance(vuln.get("analysis"), dict) else {}
        analysis_state = str(analysis.get("state")).strip().lower() if analysis.get("state") else None
        vulnerabilities.append({
            "id": str(vuln.get("id", ""))[:200] or f"vuln-{len(vulnerabilities) + 1}",
            "source": str(source.get("name", "cyclonedx"))[:120],
            "severity": severity,
            "analysis_state": analysis_state,
            "description": str(vuln.get("description", ""))[:600],
            "recommendation": str(vuln.get("recommendation", ""))[:300],
            "affects": affects[:10],
        })

    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    meta_component = metadata.get("component") if isinstance(metadata.get("component"), dict) else {}
    tool_names = _tool_names(metadata.get("tools"))
    timestamp = metadata.get("timestamp") if isinstance(metadata.get("timestamp"), str) else None
    component_name = str(meta_component.get("name", "")) if meta_component else ""
    component_version = str(meta_component.get("version", "")) if meta_component.get("version") is not None else None
    apk_version = identity.get("version_name") or (
        str(identity["version_code"]) if identity.get("version_code") not in (None, "") else None
    )
    version_match = "unknown"
    if component_version and apk_version:
        version_match = "match" if component_version in {
            str(identity.get("version_name") or ""), str(identity.get("version_code") or "")
        } else "mismatch"
    provenance_checks = {
        "timestamp_present": bool(timestamp),
        "tools_present": bool(tool_names),
        "component_name_present": bool(component_name),
        "component_name_matches_apk": (
            "unknown" if not component_name or not identity.get("package_name")
            else "match" if component_name == identity.get("package_name") else "mismatch"
        ),
        "component_version_matches_apk": version_match,
    }
    return {
        "valid": True,
        "spec_version": str(data.get("specVersion", ""))[:20],
        "serial_number": str(data.get("serialNumber", ""))[:100] if data.get("serialNumber") else None,
        "metadata": {
            "timestamp": timestamp,
            "tools": tool_names,
            "component": {
                "name": component_name or None,
                "version": component_version,
            },
        },
        "provenance_checks": provenance_checks,
        "components_total": len(components_raw),
        "components_shown": len(components),
        "components_truncated": len(components_raw) > len(components),
        "components": components,
        "dependencies_total": len(data.get("dependencies")) if isinstance(data.get("dependencies"), list) else 0,
        "vulnerabilities_total": len(vuln_raw),
        "vulnerabilities_shown": len(vulnerabilities),
        "vulnerabilities_truncated": len(vuln_raw) > len(vulnerabilities),
        "vulnerabilities_by_severity": dict(sorted(severity_counts.items())),
        "vulnerabilities": vulnerabilities,
    }


class SupplyChainHandler:
    """Supply-chain inventory plus optional CycloneDX SBOM validation."""

    def supply_chain_audit(self, args: dict) -> dict:
        apk_path = args.get("apk_path", "")
        sbom_path = args.get("sbom_path")
        if not apk_path or not Path(apk_path).is_file():
            return _error("supply_chain_audit", f"apk_path '{apk_path}' not found")
        if sbom_path is not None and (not isinstance(sbom_path, str) or not sbom_path):
            return _error("supply_chain_audit", "sbom_path must be a non-empty path string")

        identity: dict = {
            "path": apk_path,
            "sha256": sha256_file(apk_path),
            "size_bytes": Path(apk_path).stat().st_size,
        }
        manifest_status = "not_run"
        try:
            from android_re_mcp.handlers.static import StaticHandler

            manifest = StaticHandler().manifest_parse({"apk_path": apk_path})
            manifest_status = str(manifest.get("status", "error"))
            if manifest.get("status") == "ok":
                out = manifest.get("output") or {}
                for key in ("package_name", "version_name", "version_code", "min_sdk", "target_sdk"):
                    identity[key] = out.get(key)
        except Exception as exc:  # noqa: BLE001
            manifest_status = f"error: {exc}"

        try:
            cap = entry_cap_mb()
            with open_apk(apk_path) as zf:
                native = _native_inventory(zf, cap)
                fingerprints, scan_notes = _sdk_fingerprints(zf, cap)
        except (OSError, zipfile.BadZipFile, PayloadTooLarge) as exc:
            return _error("supply_chain_audit", f"cannot read APK: {exc}")

        sbom = None
        if sbom_path is not None:
            try:
                sbom = _parse_cyclonedx(sbom_path, identity)
            except ValueError as exc:
                return _error("supply_chain_audit", str(exc))

        output = {
            "apk_identity": {**identity, "manifest_status": manifest_status},
            "native_libraries": native,
            "sdk_fingerprints": fingerprints,
            "sdk_scan_notes": scan_notes[:50],
            "sbom": sbom,
            "limitations": [
                "SDK fingerprints are inferred from bundled entry names and DEX strings; exact library "
                "versions and transitive Gradle/Maven dependencies are not resolved from an APK.",
                "No CVE database is queried by this tool. Vulnerability data comes only from a supplied "
                "CycloneDX SBOM; for authoritative dependency checks produce one at build time (Gradle "
                "OWASP Dependency-Check or cdxgen) and review it with a tracker such as Dependency-Track "
                "or an OSV scanner.",
                "SBOM provenance checks compare metadata against the APK but do not cryptographically "
                "bind the SBOM to this build.",
            ],
        }
        return {"status": "ok", "tool": "supply_chain_audit", "output": output}
