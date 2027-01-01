"""
handlers/sweep.py — deterministic OWASP MAS vulnerability sweep.

Tool: vuln_sweep

Reuses existing static/native/supply-chain handlers, maps checks to MASVS
v2.1.0 controls, MASWE v1.0.0 weakness IDs and MASTG v2 test IDs, fuses
corroborated observations across tools, and reports per-stage statuses,
a coverage matrix, and explicitly labelled leads (never exploitability claims).
"""

from __future__ import annotations

import hashlib
import re
import time
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from android_re_mcp.handlers.apkscan import (
    native_lib_alignment,
    entry_cap_mb,
    open_apk,
    read_entry_ex,
    sha256_file,
    skip_reason_text,
)
from android_re_mcp.handlers.findings import FindingsHandler, normalize_finding
from android_re_mcp.handlers.framework_strings import FrameworkStringsHandler
from android_re_mcp.handlers.mas_standards import MASVS_CONTROLS
from android_re_mcp.handlers.sosec import checksec_data
from android_re_mcp.handlers.supplychain import SupplyChainHandler

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_MAX_XML_SCAN = 400
_MAX_COMPONENT_FINDINGS = 50
_MAX_SECRET_FINDINGS = 50
_MAX_URL_FINDINGS = 25
_MAX_CRYPTO_FINDINGS = 10
_MAX_NATIVE_FINDINGS = 60
_MAX_VULN_FINDINGS = 50
_NATIVE_ABI_PREFERENCE = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

# findings.normalize_finding refuses a title over 300 characters. Titles quote
# app-controlled text (URLs, component names, domains, dependency ids), so the
# length is the app's to choose: elide centrally in _finding instead of letting
# one long URL raise ValueError and lose the whole sweep.
_TITLE_LIMIT = 300


def _value_tag(value: str) -> str:
    """A short hash of *value*: a finding's title is its identity, so a cut or masked value keeps one."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:8]


def _elide(value: str, limit: int) -> str:
    """Shorten *value* to *limit* characters, marking where it was cut and tagging the whole value.

    Without the tag two long URLs that differ only past the cut shared a title, hence a fingerprint,
    and a recorded sweep stored the second as a duplicate of the first."""
    if len(value) <= limit:
        return value
    tag = " #" + _value_tag(value)
    return value[: limit - 1 - len(tag)].rstrip() + "…" + tag

# android:protectionLevel: the low four bits are the base level, the rest are
# flags. Names and values from the platform's attr/protectionLevel
# (aapt2 dump resources android-36/android.jar).
_PROTECTION_BASE = {0: "normal", 1: "dangerous", 2: "signature",
                    3: "signatureOrSystem", 4: "internal"}
_PROTECTION_FLAGS = {
    0x10: "privileged", 0x20: "development", 0x40: "appop", 0x80: "pre23",
    0x100: "installer", 0x200: "verifier", 0x400: "preinstalled", 0x800: "setup",
    0x1000: "instant", 0x2000: "runtime", 0x4000: "oem", 0x8000: "vendorPrivileged",
    0x10000: "textClassifier", 0x80000: "configurator", 0x100000: "incidentReportApprover",
    0x200000: "appPredictor", 0x400000: "module", 0x800000: "companion",
    0x1000000: "retailDemo", 0x2000000: "recents", 0x4000000: "role",
    0x8000000: "knownSigner",
}
_PROTECTION_NAME_VALUES = {name: value for value, name in _PROTECTION_FLAGS.items()}
_PROTECTION_NAME_VALUES.update({name: value for value, name in _PROTECTION_BASE.items()})
_PROTECTION_NAME_VALUES["system"] = 0x10
_KNOWN_SIGNER = 0x8000000

# Permissions other packages define, with the levels Android 16 gives them
# (read on f982678d with `pm list permissions -f -g`, 2026-12-31; the extract is
# tests/fixtures/platform_permission_levels.txt). Every platform
# android.permission.BIND_* is signature-level too (101 of 101), so that prefix
# counts as protecting without a row here. appop-flagged permissions are left
# out of both tables: a user can grant them to any app.
_PLATFORM_STRONG = frozenset({
    "android.permission.BROADCAST_SMS", "android.permission.BROADCAST_WAP_PUSH",
    "android.permission.BROADCAST_PACKAGE_REMOVED", "android.permission.DUMP",
    "android.permission.INSTALL_PACKAGES", "android.permission.DELETE_PACKAGES",
    "android.permission.WRITE_SECURE_SETTINGS", "android.permission.STATUS_BAR_SERVICE",
    "android.permission.MANAGE_DOCUMENTS", "android.permission.SEND_RESPOND_VIA_MESSAGE",
    "android.permission.INTERACT_ACROSS_USERS", "android.permission.INTERACT_ACROSS_USERS_FULL",
    "android.permission.MEDIA_CONTENT_CONTROL", "android.permission.REBOOT",
    "android.permission.SHUTDOWN", "android.permission.CONNECTIVITY_INTERNAL",
    "android.permission.NETWORK_STACK", "android.permission.MANAGE_USERS",
    "android.permission.DEVICE_POWER", "android.permission.GRANT_RUNTIME_PERMISSIONS",
    "android.permission.START_TASKS_FROM_RECENTS",
    "android.permission.ACCESS_CONTENT_PROVIDERS_EXTERNALLY",
    "com.google.android.c2dm.permission.SEND",
    "com.google.android.gms.auth.api.phone.permission.SEND",
})
_PLATFORM_WEAK = {
    **{f"android.permission.{name}": "normal" for name in (
        "RECEIVE_BOOT_COMPLETED", "INTERNET", "WAKE_LOCK", "VIBRATE",
        "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE", "FOREGROUND_SERVICE",
        "BROADCAST_STICKY", "BLUETOOTH", "NFC", "USE_BIOMETRIC", "USE_FINGERPRINT")},
    **{f"android.permission.{name}": "dangerous" for name in (
        "POST_NOTIFICATIONS", "CAMERA", "RECORD_AUDIO", "READ_CONTACTS",
        "WRITE_CONTACTS", "GET_ACCOUNTS", "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
        "READ_PHONE_STATE", "CALL_PHONE", "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
        "READ_CALENDAR", "BLUETOOTH_CONNECT")},
    "com.android.vending.CHECK_LICENSE": "normal",
    "com.android.vending.BILLING": "normal",
    "com.google.android.providers.gsf.permission.READ_GSERVICES": "normal",
}


def _protection_value(raw: object) -> int | None:
    """android:protectionLevel as an int: absent is normal (Android's default); None when unreadable."""
    if raw is None or raw == "":
        return 0
    if isinstance(raw, int):
        return raw
    text = str(raw).strip()
    try:
        return int(text, 0)
    except ValueError:
        pass
    value = 0
    for part in text.split("|"):
        part = part.strip()
        if part not in _PROTECTION_NAME_VALUES:
            return None
        value |= _PROTECTION_NAME_VALUES[part]
    return value


def _protection_text(value: int) -> str:
    """The level the way the platform prints it (``signature|privileged``)."""
    base = _PROTECTION_BASE.get(value & 0xF, f"base{value & 0xF}")
    flags = [name for bit, name in sorted(_PROTECTION_FLAGS.items()) if value & bit]
    return "|".join([base, *flags])


def _protection_strength(value: int | None) -> str:
    """strong (signature, signatureOrSystem, internal, knownSigner), weak (normal, dangerous) or unknown."""
    if value is None:
        return "unknown"
    if value & _KNOWN_SIGNER or (value & 0xF) in (2, 3, 4):
        return "strong"
    if (value & 0xF) in (0, 1):
        return "weak"
    return "unknown"


def _classify_guard(permission: str, defined: dict, package: str) -> dict:
    """How well *permission* keeps other apps out of a component.

    ``guard`` is ``strong`` (only apps signed like the definer or the platform
    can hold it), ``weak`` (normal or dangerous: any app may request it),
    ``undefined`` (a name in this app's own namespace that nothing defines: the
    first app to define it gets it, at the level it chooses) or ``unknown``
    (another package's permission whose level this APK cannot show).
    """
    record: dict = {"permission": permission}
    if permission in defined:
        value = defined[permission]
        record["source"] = "apk"
        record["protection_level"] = _protection_text(value) if value is not None else None
        record["guard"] = _protection_strength(value)
        if value is None:
            record["note"] = "protectionLevel could not be read"
        return record
    if permission in _PLATFORM_STRONG or (
            permission.startswith("android.permission.BIND_")):
        record.update(source="platform", protection_level="signature", guard="strong")
        return record
    if permission in _PLATFORM_WEAK:
        record.update(source="platform", protection_level=_PLATFORM_WEAK[permission], guard="weak")
        return record
    if package and permission.startswith(package + "."):
        record.update(source="none", protection_level=None, guard="undefined",
                      note="not defined by this APK although it is in the app's own namespace")
        return record
    record.update(source="other", protection_level=None, guard="unknown")
    record["note"] = ("a platform permission outside the sweep's table"
                      if permission.startswith(("android.", "com.android."))
                      else "defined by another package, if any; its level depends on that package")
    return record


_CHECK_SPECS: list[dict] = [
    {
        "id": "manifest_debuggable",
        "title": "Debuggable flag in AndroidManifest",
        "masvs": ["MASVS-RESILIENCE-4"],
        "maswe": ["MASWE-0063"],
        "mastg_tests": ["MASTG-TEST-0226"],
        "tier": "fast",
    },
    {
        "id": "backup_allowed",
        "title": "Backup configuration check",
        "masvs": ["MASVS-STORAGE-2"],
        "maswe": ["MASWE-0006"],
        "mastg_tests": ["MASTG-TEST-0262"],
        "tier": "fast",
    },
    {
        "id": "exported_components",
        "title": "Exported unprotected components",
        "masvs": ["MASVS-AUTH-1", "MASVS-PLATFORM-1"],
        "maswe": ["MASWE-0018"],
        "mastg_tests": ["MASTG-TEST-0355", "MASTG-TEST-0357", "MASTG-TEST-0364",
                        "MASTG-TEST-0365", "MASTG-TEST-0366"],
        "tier": "fast",
    },
    {
        "id": "cleartext_traffic",
        "title": "Cleartext traffic configuration",
        "masvs": ["MASVS-NETWORK-1"],
        "maswe": ["MASWE-0026"],
        "mastg_tests": ["MASTG-TEST-0235"],
        "tier": "fast",
    },
    {
        "id": "network_security_config",
        "title": "Network security config trust and pins",
        "masvs": ["MASVS-NETWORK-1", "MASVS-NETWORK-2"],
        "maswe": ["MASWE-0027", "MASWE-0028"],
        "mastg_tests": ["MASTG-TEST-0242", "MASTG-TEST-0243", "MASTG-TEST-0286"],
        "tier": "fast",
    },
    {
        "id": "hardcoded_secrets",
        "title": "Hardcoded secrets (apkleaks + framework/native strings)",
        "masvs": ["MASVS-STORAGE-1"],
        "maswe": ["MASWE-0004"],
        "mastg_tests": [],
        "tier": "fast",
    },
    {
        "id": "cleartext_urls",
        "title": "Hardcoded cleartext HTTP URLs",
        "masvs": ["MASVS-NETWORK-1"],
        "maswe": ["MASWE-0026"],
        "mastg_tests": ["MASTG-TEST-0233"],
        "tier": "fast",
    },
    {
        "id": "weak_crypto_strings",
        "title": "Weak cryptography indicators in strings",
        "masvs": ["MASVS-CRYPTO-1"],
        "maswe": ["MASWE-0007", "MASWE-0008", "MASWE-0012"],
        "mastg_tests": ["MASTG-TEST-0204", "MASTG-TEST-0221", "MASTG-TEST-0232"],
        "tier": "fast",
    },
    {
        "id": "native_hardening",
        "title": "Native library hardening (PIE and stack canaries)",
        "masvs": ["MASVS-CODE-3", "MASVS-CODE-4"],
        "maswe": ["MASWE-0045"],
        "mastg_tests": ["MASTG-TEST-0222", "MASTG-TEST-0223"],
        "tier": "fast",
    },
    {
        "id": "signature_scheme",
        "title": "APK signature scheme and verification",
        "masvs": ["MASVS-RESILIENCE-2"],
        "maswe": ["MASWE-0056"],
        "mastg_tests": ["MASTG-TEST-0224"],
        "tier": "fast",
    },
    {
        "id": "privacy_permissions",
        "title": "Dangerous permissions requested",
        "masvs": ["MASVS-PRIVACY-1"],
        "maswe": ["MASWE-0066"],
        "mastg_tests": ["MASTG-TEST-0254"],
        "tier": "fast",
    },
    {
        "id": "dependency_sbom",
        "title": "Dependency inventory and optional SBOM vulnerabilities",
        "masvs": ["MASVS-CODE-3"],
        "maswe": ["MASWE-0044"],
        "mastg_tests": ["MASTG-TEST-0272", "MASTG-TEST-0274"],
        "tier": "fast",
    },
    {
        "id": "crypto_api_usage",
        "title": "Crypto API usage inventory (deep tier)",
        "masvs": ["MASVS-CRYPTO-1", "MASVS-CRYPTO-2"],
        "maswe": [],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "webview_config",
        "title": "WebView settings, JavaScript bridges and TLS error handling (deep tier)",
        "masvs": ["MASVS-PLATFORM-2"],
        "maswe": ["MASWE-0033", "MASWE-0034", "MASWE-0027"],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "trust_all_tls",
        "title": "Trust managers and hostname verifiers that accept everything (deep tier)",
        "masvs": ["MASVS-NETWORK-1"],
        "maswe": ["MASWE-0027"],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "crypto_misuse",
        "title": "ECB and legacy ciphers, hardcoded keys, static IVs, weak hashes and weak random (deep tier)",
        "masvs": ["MASVS-CRYPTO-1", "MASVS-CRYPTO-2"],
        "maswe": ["MASWE-0007", "MASWE-0004", "MASWE-0008", "MASWE-0012"],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "pending_intent",
        "title": "Mutable PendingIntents wrapping implicit intents (deep tier)",
        "masvs": ["MASVS-PLATFORM-1"],
        "maswe": [],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "intent_redirection",
        "title": "Exported components that launch an intent read from an extra (deep tier, intra-method)",
        "masvs": ["MASVS-PLATFORM-1"],
        "maswe": ["MASWE-0032"],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "file_provider_paths",
        "title": "FileProvider paths that share the device root or a whole storage area",
        "masvs": ["MASVS-PLATFORM-1", "MASVS-STORAGE-2"],
        "maswe": [],
        "mastg_tests": [],
        "tier": "fast",
    },
    {
        "id": "dynamic_code_loading",
        "title": "Class loaders and System.load, above all from external storage (deep tier)",
        "masvs": ["MASVS-CODE-4"],
        "maswe": ["MASWE-0049"],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "storage_modes",
        "title": "Files, preferences and databases opened world-readable or world-writable (deep tier)",
        "masvs": ["MASVS-STORAGE-2"],
        "maswe": ["MASWE-0002"],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "sql_injection",
        "title": "SQL statements built by string concatenation (deep tier, intra-method)",
        "masvs": ["MASVS-CODE-4"],
        "maswe": [],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "zip_traversal",
        "title": "Zip entry names used as paths without a canonical-path check (deep tier, intra-method)",
        "masvs": ["MASVS-CODE-4"],
        "maswe": [],
        "mastg_tests": [],
        "tier": "deep",
    },
    {
        "id": "task_hijacking",
        "title": "Task affinity and reparenting open to StrandHogg below minSdkVersion 30",
        "masvs": ["MASVS-PLATFORM-3"],
        "maswe": [],
        "mastg_tests": [],
        "tier": "fast",
    },
    {
        "id": "deep_link_verification",
        "title": "Exported http(s) deep links without android:autoVerify",
        "masvs": ["MASVS-PLATFORM-1"],
        "maswe": ["MASWE-0029"],
        "mastg_tests": [],
        "tier": "fast",
    },
    {
        "id": "test_only",
        "title": "android:testOnly build shipped",
        "masvs": ["MASVS-RESILIENCE-4"],
        "maswe": ["MASWE-0061"],
        "mastg_tests": [],
        "tier": "fast",
    },
    {
        "id": "quark_behaviour_scan",
        "title": "Quark behaviour rules (deep tier)",
        "masvs": ["MASVS-CODE-4"],
        "maswe": ["MASWE-0050"],
        "mastg_tests": [],
        "tier": "deep",
    },
]


# ---------------------------------------------------------------------------
# Manifest / XML helpers
# ---------------------------------------------------------------------------

def _local(tag: object) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.split("}")[-1]


def _attr(element, name: str) -> str | None:
    value = element.attrib.get(name)
    if value is None:
        value = element.attrib.get(_ANDROID_NS + name)
    return value


def _parse_xml_bytes(data: bytes):
    """Parse plain XML or Android binary AXML into an element tree node."""
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        try:
            return ET.fromstring(stripped)
        except ET.ParseError:
            return None
    try:
        from androguard.core.axml import AXMLPrinter

        printer = AXMLPrinter(data)
        if not printer.is_valid():
            return None
        root = printer.get_xml_obj()
        return root
    except Exception:  # noqa: BLE001
        return None


def _nsc_summary(root) -> dict:
    """Summarize a <network-security-config> tree."""
    summary: dict = {
        "cleartext_base": False,
        "cleartext_domains": [],
        "allows_user_ca": False,
        "debug_overrides_user_ca": False,
        "has_base_config": False,
        "base_cleartext_set": False,
        "pin_sets": [],
        "expired_pins": [],
        "domain_configs": [],
    }
    today = datetime.now(timezone.utc).date()

    def walk(element, in_debug: bool) -> None:
        tag = _local(element.tag)
        if tag == "debug-overrides":
            in_debug = True
        if tag == "base-config":
            summary["has_base_config"] = True
            permitted = (_attr(element, "cleartextTrafficPermitted") or "").lower()
            summary["base_cleartext_set"] = permitted in ("true", "false")
            if permitted == "true":
                summary["cleartext_base"] = True
        elif tag == "domain-config":
            domains = [
                (child.text or "").strip()
                for child in list(element)
                if _local(child.tag) == "domain" and (child.text or "").strip()
            ]
            cleartext = (_attr(element, "cleartextTrafficPermitted") or "").lower() == "true"
            if cleartext:
                summary["cleartext_domains"].append(domains or ["*"])
            if domains and len(summary["domain_configs"]) < 50:
                summary["domain_configs"].append({"domains": domains[:20], "cleartext": cleartext})
            for child in list(element):
                if _local(child.tag) != "pin-set":
                    continue
                expiration = _attr(child, "expiration")
                pin_count = sum(1 for item in list(child) if _local(item.tag) == "pin")
                summary["pin_sets"].append({
                    "domains": domains[:20],
                    "expiration": expiration,
                    "pin_count": pin_count,
                })
                if expiration:
                    try:
                        expires = datetime.strptime(expiration, "%Y-%m-%d").date()
                    except ValueError:
                        expires = None
                    if expires is not None and expires < today:
                        summary["expired_pins"].append({
                            "domains": domains[:20],
                            "expiration": expiration,
                        })
        elif tag == "certificates":
            src = (_attr(element, "src") or "").lower()
            if src == "user":
                if in_debug:
                    summary["debug_overrides_user_ca"] = True
                else:
                    summary["allows_user_ca"] = True
        for child in list(element):
            walk(child, in_debug)

    walk(root, False)
    summary["pin_sets"] = summary["pin_sets"][:50]
    summary["expired_pins"] = summary["expired_pins"][:50]
    summary["cleartext_domains"] = summary["cleartext_domains"][:50]
    return summary


def _resolved_xml_entry(apk, raw: object) -> str | None:
    """The res/ file a manifest resource reference (@7F...) names, via resources.arsc.

    Several XML files can hold a <network-security-config> (build variants,
    libraries); only the one the manifest points at is in force.
    """
    text = str(raw or "")
    if not text.startswith("@"):
        return None
    try:
        resources = apk.get_android_resources()
        configs = resources.get_resolved_res_configs(int(text[1:], 16)) if resources else []
    except Exception:  # noqa: BLE001
        return None
    files = [(config, value) for config, value in configs
             if isinstance(value, str) and value.startswith("res/")]
    if not files:
        return None
    for config, value in files:  # the default configuration first
        try:
            if not config.get_qualifier():
                return value
        except Exception:  # noqa: BLE001
            continue
    return files[0][1]


def _nsc_element(zf: zipfile.ZipFile, name: str, cap: int):
    """The parsed <network-security-config> root of entry `name`, or None."""
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    data, _why = read_entry_ex(zf, info, cap)
    element = _parse_xml_bytes(data) if data is not None else None
    if element is None or _local(element.tag) != "network-security-config":
        return None
    return element


_FILE_PROVIDER_META = "android.support.FILE_PROVIDER_PATHS"  # androidx keeps the support-library name
_PROVIDER_PATH_TAGS = ("root-path", "files-path", "cache-path", "external-path", "external-files-path",
                       "external-cache-path", "external-media-path")


def _provider_paths(apk, apk_path: str, element) -> dict | None:
    """The <paths> a FileProvider's FILE_PROVIDER_PATHS meta-data names, or None when it names none."""
    for meta in element.findall("meta-data"):
        if meta.get(_ANDROID_NS + "name") != _FILE_PROVIDER_META:
            continue
        raw = meta.get(_ANDROID_NS + "resource")
        entry = _resolved_xml_entry(apk, raw)
        if entry is None:
            return {"entry": None, "paths": [], "note": f"meta-data resource {raw!r} did not resolve"}
        try:
            with open_apk(apk_path) as zf:
                data, why = read_entry_ex(zf, zf.getinfo(entry), entry_cap_mb())
        except (OSError, KeyError, zipfile.BadZipFile) as exc:
            return {"entry": entry, "paths": [], "note": f"could not read {entry}: {exc}"}
        root = _parse_xml_bytes(data) if data is not None else None
        if root is None or _local(root.tag) != "paths":
            return {"entry": entry, "paths": [], "note": f"{entry} did not read as <paths>" + (f" ({why})" if why else "")}
        paths = [{"tag": _local(child.tag), "name": _attr(child, "name"), "path": _attr(child, "path")}
                 for child in root if _local(child.tag) in _PROVIDER_PATH_TAGS]
        return {"entry": entry, "paths": paths}
    return None


_BACKUP_DOMAINS = ("root", "file", "database", "sharedpref", "external",
                   "device_root", "device_file", "device_database", "device_sharedpref")
_WHOLE_DOMAIN = ("", ".", "./", "/")


def _backup_rule_list(section) -> dict:
    """The <include>/<exclude> rules of a <full-backup-content>, <cloud-backup> or <device-transfer>."""
    rules: dict = {"include": [], "exclude": []}
    for child in section:
        kind = _local(child.tag)
        if kind in rules:
            rule = {"domain": _attr(child, "domain"), "path": _attr(child, "path")}
            if kind == "include" and _attr(child, "requireFlags"):
                rule["require_flags"] = _attr(child, "requireFlags")
            rules[kind].append(rule)
    return rules


def _backs_up(rules: dict | None) -> list[dict]:
    """What a rule set backs up, per domain (developer.android.com Auto Backup: no <include> means
    everything; with <include> only what is named; <exclude> wins)."""
    if rules is None:
        return [{"domain": d, "scope": "all"} for d in _BACKUP_DOMAINS]
    scope: dict[str, dict] = {}
    if not rules["include"]:
        scope = {d: {"domain": d, "scope": "all"} for d in _BACKUP_DOMAINS}
    for rule in rules["include"]:
        domain, path = rule.get("domain"), (rule.get("path") or "").strip()
        if domain not in _BACKUP_DOMAINS:
            continue
        if path in _WHOLE_DOMAIN:
            scope[domain] = {"domain": domain, "scope": "all"}
        elif scope.get(domain, {}).get("scope") != "all":
            scope.setdefault(domain, {"domain": domain, "scope": "paths", "paths": []})["paths"].append(path)
    for rule in rules["exclude"]:
        domain, path = rule.get("domain"), (rule.get("path") or "").strip()
        if domain not in scope:
            continue
        if path in _WHOLE_DOMAIN:
            del scope[domain]
        else:
            scope[domain].setdefault("except", []).append(path)
    return [scope[d] for d in _BACKUP_DOMAINS if d in scope]


def _backup_rules(apk, zf: zipfile.ZipFile, attrs: dict, target_sdk: int, cap: int) -> dict:
    """Both rule files read through resources.arsc, and what backs up in each mode for this targetSdk."""
    from android_re_mcp.handlers.static import manifest_flag
    out: dict = {"target_sdk": target_sdk, "full_backup_content": None, "data_extraction_rules": None, "notes": []}

    def load(attr: str, root_tag: str):
        raw = attrs.get(attr)
        if raw is None:
            return None
        if not str(raw).startswith("@"):
            flag = manifest_flag(apk, raw)
            return {"disabled": True} if flag is False else {"note": f"{attr}={raw!r} is not a resource reference"}
        entry = _resolved_xml_entry(apk, raw)
        if entry is None:
            return {"note": f"{attr} {raw!r} did not resolve"}
        try:
            data, why = read_entry_ex(zf, zf.getinfo(entry), cap)
        except KeyError:
            return {"entry": entry, "note": f"{entry} is not in the APK"}
        root = _parse_xml_bytes(data) if data is not None else None
        if root is None or _local(root.tag) != root_tag:
            return {"entry": entry, "note": f"{entry} did not read as <{root_tag}>" + (f" ({why})" if why else "")}
        return {"entry": entry, "root": root}

    fbc = load("fullBackupContent", "full-backup-content")
    fbc_rules = None
    if fbc is not None:
        if fbc.get("root") is not None:
            fbc_rules = _backup_rule_list(fbc.pop("root"))
            fbc["rules"] = fbc_rules
        out["full_backup_content"] = fbc
    der = load("dataExtractionRules", "data-extraction-rules")
    sections: dict = {}
    if der is not None:
        root = der.pop("root", None)
        if root is not None:
            for child in root:
                kind = _local(child.tag)
                if kind in ("cloud-backup", "device-transfer"):
                    section = {"rules": _backup_rule_list(child)}
                    if kind == "cloud-backup" and _attr(child, "disableIfNoEncryptionCapabilities") is not None:
                        section["disable_if_no_encryption"] = str(
                            _attr(child, "disableIfNoEncryptionCapabilities")).lower() == "true"
                    sections[kind] = section
            der.update({k.replace("-", "_"): v for k, v in sections.items()})
        out["data_extraction_rules"] = der
    fbc_off = bool(fbc and fbc.get("disabled"))
    legacy = [] if fbc_off else _backs_up(fbc_rules)
    if target_sdk >= 31 and der is not None and der.get("entry") and "note" not in der:
        # Android 12+: fullBackupContent is ignored once dataExtractionRules is given; a missing section is fully on
        cloud = _backs_up(sections["cloud-backup"]["rules"]) if "cloud-backup" in sections else _backs_up(None)
        transfer = _backs_up(sections["device-transfer"]["rules"]) if "device-transfer" in sections else _backs_up(None)
        source = "dataExtractionRules"
    elif target_sdk >= 31:
        # no new rules: the old ones still shape cloud backup, and device-to-device transfer ignores them
        cloud, transfer, source = legacy, _backs_up(None), "fullBackupContent (cloud only)"
        if fbc_rules is not None:
            out["notes"].append("targetSdk 31+ without dataExtractionRules: fullBackupContent's rules do not apply to "
                                "device-to-device transfer on Android 12+")
    else:
        cloud, transfer, source = legacy, legacy, "fullBackupContent"
        if der is not None:
            out["notes"].append(f"dataExtractionRules is ignored at targetSdk {target_sdk} (it applies from 31)")
    out["modes"] = {"android_12_cloud_backup": cloud, "android_12_device_transfer": transfer,
                    "android_11_and_lower": legacy}
    out["android_12_rules_from"] = source
    return out


def _res_xml_infos(zf: zipfile.ZipFile) -> list:
    return sorted(
        (info for info in zf.infolist()
         if info.filename.startswith("res/") and info.filename.endswith(".xml")),
        key=lambda item: (0 if "network" in item.filename or "xml/" in item.filename else 1,
                          len(item.filename)),
    )


def load_network_security_config(apk, apk_path: str) -> dict:
    """Find and summarize the network security config an app declares.

    The manifest reference is resolved through resources.arsc (`source:
    resources`); when that fails, the first <network-security-config> found in
    res/ is used (`source: scan`) and a note says so.
    """
    raw = apk.get_attribute_value("application", "networkSecurityConfig")
    out: dict = {"declared": bool(raw), "reference": str(raw) if raw else None,
                 "entry": None, "source": None, "summary": None}
    if not raw:
        return out
    element = None
    try:
        with open_apk(apk_path) as zf:
            cap = entry_cap_mb()
            target = _resolved_xml_entry(apk, raw)
            element = _nsc_element(zf, target, cap) if target else None
            if element is not None:
                out["entry"], out["source"] = target, "resources"
            else:
                for info in _res_xml_infos(zf)[:_MAX_XML_SCAN]:
                    element = _nsc_element(zf, info.filename, cap)
                    if element is not None:
                        out["entry"], out["source"] = info.filename, "scan"
                        out["note"] = ("the manifest reference did not resolve through resources.arsc; "
                                       "this is the first network-security-config found in res/")
                        break
    except (OSError, zipfile.BadZipFile) as exc:
        out["note"] = f"resource XML read failed: {exc}"
        return out
    if element is None:
        out["note"] = "declared network security config was not found or could not be parsed"
        return out
    out["summary"] = _nsc_summary(element)
    return out


def _manifest_extras(apk_path: str) -> dict:
    """Read manifest attributes/components that manifest_parse does not surface.

    Returns the standard {status, tool, output} envelope so it can be a sweep
    stage. Parses the declared network security config XML (raw or binary AXML).
    """
    tool = "manifest_extras"
    from android_re_mcp.handlers.static import _load_androguard, manifest_flag, sdk_level

    loaded = _load_androguard()
    if loaded is None:
        return {
            "status": "missing_tool",
            "tool": tool,
            "error": "androguard is not installed in this Python environment.",
            "hint": "Run android-re-mcp --setup, or install androguard yourself.",
        }
    APK = loaded[0]
    try:
        apk = APK(apk_path)
        root = apk.get_android_manifest_xml()
        app = root.find("application")
        package = str(apk.get_package() or "")
        min_sdk = sdk_level(apk.get_min_sdk_version())
        target_sdk = sdk_level(apk.get_target_sdk_version(), min_sdk)  # Android's own default
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "tool": tool, "error": f"cannot read manifest: {exc}"}

    attrs: dict = {}
    components: list[dict] = []
    # The app's own <permission> definitions: the first definition of a name wins.
    defined: dict[str, int | None] = {}
    definitions: list[dict] = []
    for element in root.findall("permission"):
        perm_name = element.get(_ANDROID_NS + "name") or ""
        if not perm_name or perm_name in defined:
            continue
        value = _protection_value(element.get(_ANDROID_NS + "protectionLevel"))
        defined[perm_name] = value
        definitions.append({
            "name": perm_name,
            "protection_level": _protection_text(value) if value is not None else None,
            "guard": _protection_strength(value),
        })
    if app is not None:
        attrs = {str(key).split("}")[-1]: value for key, value in app.attrib.items()}
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for element in app.findall(tag):
                raw_name = element.get(_ANDROID_NS + "name") or ""
                if not raw_name:
                    continue
                if raw_name.startswith("."):
                    name = package + raw_name
                elif "." not in raw_name:
                    name = f"{package}.{raw_name}"
                else:
                    name = raw_name
                has_filter = element.find("intent-filter") is not None
                explicit = element.get(_ANDROID_NS + "exported")
                if explicit is not None:
                    exported = manifest_flag(apk, explicit) or False
                    mode = "explicit"
                elif tag == "provider":
                    exported = target_sdk < 17  # Android defaults provider export by targetSdk (targetSdk defaults to minSdk)
                    mode = "auto-pre-17" if exported else "default-false"
                else:
                    exported = has_filter and target_sdk < 31
                    mode = "auto-intent-filter" if exported else "default-false"
                # Android applies readPermission/writePermission to providers only;
                # on activities/services/receivers they protect nothing.
                perm_keys = ("permission", "readPermission", "writePermission") if tag == "provider" else ("permission",)
                permissions = [
                    value for value in (element.get(_ANDROID_NS + k) for k in perm_keys) if value
                ]
                # a component without its own inherits <application android:permission>
                if not permissions and attrs.get("permission"):
                    permissions = [attrs["permission"]]
                # A provider guards reads and writes separately: android:permission
                # covers both, but readPermission alone leaves writes open to any
                # app (and the reverse). Any other component type is covered by a
                # single permission.
                open_directions: list[str] = []
                guards = {p: _classify_guard(p, defined, package) for p in permissions}
                # Per direction (a provider's read and write, everything else
                # one "access"), the permission that guards it.
                if tag == "provider":
                    blanket = (element.get(_ANDROID_NS + "permission")
                               or attrs.get("permission"))
                    direction_perms = {
                        "read": element.get(_ANDROID_NS + "readPermission") or blanket,
                        "write": element.get(_ANDROID_NS + "writePermission") or blanket,
                    }
                else:
                    direction_perms = {"access": permissions[0] if permissions else None}
                weak_directions: list[dict] = []
                for direction, perm in direction_perms.items():
                    if not perm:
                        if tag == "provider":
                            open_directions.append(direction)
                        continue
                    guard = guards.get(perm) or _classify_guard(perm, defined, package)
                    guards.setdefault(perm, guard)
                    if guard["guard"] in ("weak", "undefined"):
                        weak_directions.append({"direction": direction, "permission": perm,
                                                "guard": guard["guard"],
                                                "protection_level": guard.get("protection_level")})
                protected = (bool(permissions) and not open_directions
                             and not weak_directions)
                components.append({
                    "name": name,
                    "type": tag,
                    "exported": bool(exported),
                    "exported_mode": mode,
                    "has_intent_filter": has_filter,
                    "permissions": permissions,
                    "protected": protected,
                    "permission_guards": list(guards.values()),
                    "open_directions": open_directions,
                    "weak_directions": weak_directions,
                    "authorities": element.get(_ANDROID_NS + "authorities"),
                    "grant_uri_permissions": manifest_flag(
                        apk, element.get(_ANDROID_NS + "grantUriPermissions")
                    ) is True,
                    **({"file_provider_paths": paths}
                       if tag == "provider" and (paths := _provider_paths(apk, apk_path, element)) is not None else {}),
                })

    raw_nsc = attrs.get("networkSecurityConfig")
    declared = bool(raw_nsc)
    backup_declared = bool(attrs.get("fullBackupContent") or attrs.get("dataExtractionRules"))
    nsc_summary = None
    nsc_entry = None
    nsc_parsed = False
    nsc_source = None
    nsc_note = None
    backup_entries: list[str] = []
    scanned_xml = 0
    if declared or backup_declared:
        try:
            with open_apk(apk_path) as zf:
                cap = entry_cap_mb()
                # The file the manifest names, before any scan: an APK can carry
                # several network-security-config XMLs.
                target = _resolved_xml_entry(apk, raw_nsc) if declared else None
                element = _nsc_element(zf, target, cap) if target else None
                if element is not None:
                    nsc_summary, nsc_entry, nsc_parsed = _nsc_summary(element), target, True
                    nsc_source = "resources"
                xml_infos = [] if nsc_parsed and not backup_declared else _res_xml_infos(zf)
                for info in xml_infos:
                    if scanned_xml >= _MAX_XML_SCAN:
                        nsc_note = f"resource XML scan stopped at {_MAX_XML_SCAN} entries"
                        break
                    data, _why = read_entry_ex(zf, info, cap)
                    if data is None:
                        continue
                    scanned_xml += 1
                    element = _parse_xml_bytes(data)
                    if element is None:
                        continue
                    tag = _local(element.tag)
                    if tag == "network-security-config" and not nsc_parsed and declared:
                        nsc_summary = _nsc_summary(element)
                        nsc_entry = info.filename
                        nsc_parsed = True
                        nsc_source = "scan"
                        if target:
                            nsc_note = f"{target} (the manifest's reference) did not read as a network-security-config"
                    elif tag in ("full-backup-content", "data-extraction-rules"):
                        backup_entries.append(info.filename)
                    if (nsc_parsed or not declared) and (not backup_declared or backup_entries):
                        break
        except (OSError, zipfile.BadZipFile) as exc:
            nsc_note = f"resource XML scan failed: {exc}"
    if declared and not nsc_parsed and nsc_note is None:
        nsc_note = "declared network security config was not found or could not be parsed"
    try:
        with open_apk(apk_path) as zf:
            backup_rules = _backup_rules(apk, zf, attrs, target_sdk, entry_cap_mb())
    except (OSError, zipfile.BadZipFile) as exc:
        backup_rules = {"note": f"backup rules not read: {exc}"}
    output = {
        "attrs": {
            "debuggable": manifest_flag(apk, attrs.get("debuggable")),
            "allowBackup": manifest_flag(apk, attrs.get("allowBackup")),
            "usesCleartextTraffic": manifest_flag(apk, attrs.get("usesCleartextTraffic")),
            "networkSecurityConfig": str(raw_nsc) if raw_nsc else None,
            "fullBackupContent": attrs.get("fullBackupContent"),
            "dataExtractionRules": attrs.get("dataExtractionRules"),
        },
        "components": components,
        "permission_definitions": definitions,
        "nsc_declared": declared,
        "nsc_parsed": nsc_parsed,
        "nsc_entry": nsc_entry,
        "nsc_source": nsc_source,
        "nsc_note": nsc_note,
        "network_security_config": nsc_summary,
        "backup_declared": backup_declared,
        "backup_rule_entries": backup_entries[:20],
        "backup_rules": backup_rules,
        "resource_xml_entries_scanned": scanned_xml,
    }
    return {"status": "ok", "tool": tool, "output": output}


# ---------------------------------------------------------------------------
# Sweep evaluation helpers
# ---------------------------------------------------------------------------

_MODE_NAMES = {"android_12_cloud_backup": "cloud backup on Android 12+",
               "android_12_device_transfer": "device-to-device transfer on Android 12+",
               "android_11_and_lower": "backup on Android 11 and lower"}


def _backup_summary(modes: dict | None) -> tuple[str, bool]:
    """One sentence per backup mode naming the domains that still back up, and whether any is sensitive."""
    if not modes:
        return "", True
    parts, sensitive = [], False
    for mode, label in _MODE_NAMES.items():
        domains = modes.get(mode) or []
        if not domains:
            parts.append(f"{label}: nothing")
            continue
        sensitive = True
        names = []
        for d in domains:
            text = d["domain"] if d["scope"] == "all" else f"{d['domain']} ({', '.join(d['paths'])})"
            if d.get("except"):
                text += f" except {', '.join(d['except'])}"
            names.append(text)
        parts.append(f"{label}: {', '.join(names)}")
    return "; ".join(parts) + ".", sensitive

def _mask(value: str) -> str:
    """The value's first four and last two characters, plus a short hash so two secrets never share a mask."""
    if len(value) <= 8:
        return "*** #" + _value_tag(value)
    return value[:4] + "..." + value[-2:] + " #" + _value_tag(value)


def _risk_to_severity(risk: object) -> str:
    text = str(risk or "").lower()
    if text in ("critical", "high", "medium", "low", "info"):
        return text
    if text == "warning":
        return "medium"
    return "medium"


def _normalize_sbom_severity(value: object) -> str:
    text = str(value or "").lower()
    if text == "none":
        return "info"  # CVSS severity 'none' (0.0) is not a medium-severity vulnerability
    if text in ("critical", "high", "medium", "low", "info"):
        return text
    return "medium"


class SweepHandler:
    """Deterministic MAS vulnerability sweep orchestrator."""

    def __init__(self, static=None, apkops=None, rasp=None, googleservices=None,
                 framework=None, supply=None, findings=None):
        if static is None:
            from android_re_mcp.handlers.static import StaticHandler
            static = StaticHandler()
        if apkops is None:
            from android_re_mcp.handlers.apkops import ApkOpsHandler
            apkops = ApkOpsHandler()
        if rasp is None:
            from android_re_mcp.handlers.rasp import RaspHandler
            rasp = RaspHandler()
        if googleservices is None:
            from android_re_mcp.handlers.googleservices import GoogleServicesHandler
            googleservices = GoogleServicesHandler()
        self.static = static
        self.apkops = apkops
        self.rasp = rasp
        self.googleservices = googleservices
        self.framework = framework or FrameworkStringsHandler()
        self.supply = supply or SupplyChainHandler()
        self.findings = findings or FindingsHandler()

    def _run_stage(self, name: str, fn, params: dict) -> tuple[dict, dict]:
        started = time.monotonic()
        try:
            result = fn(params)
        except Exception as exc:  # noqa: BLE001
            result = {"status": "error", "tool": name, "error": f"{type(exc).__name__}: {exc}"}
        duration_ms = int((time.monotonic() - started) * 1000)
        if not isinstance(result, dict):
            result = {"status": "error", "tool": name, "error": "handler returned a non-object result"}
        status = str(result.get("status", "error"))
        entry: dict = {"status": status, "duration_ms": duration_ms}
        if status != "ok":
            entry["error"] = str(result.get("error", ""))[:500]
        if result.get("hint"):
            entry["hint"] = str(result["hint"])[:300]
        output = result.get("output") if isinstance(result.get("output"), dict) else {}
        return output, entry

    def _stage_ok(self, ctx: dict, name: str) -> bool:
        return ctx["stages"].get(name, {}).get("status") == "ok"

    def _stage_reason(self, ctx: dict, name: str) -> str:
        entry = ctx["stages"].get(name, {})
        status = entry.get("status", "not_run")
        detail = entry.get("error") or ""
        return f"{name}={status}" + (f": {detail[:160]}" if detail else "")

    def _finding(self, ctx: dict, **fields) -> dict:
        evidence = fields.pop("evidence", [])
        evidence = [item for item in evidence if isinstance(item, dict)][:25]
        raw = {
            "title": _elide(str(fields.pop("title")), _TITLE_LIMIT),
            "description": fields.pop("description", ""),
            "impact": fields.pop("impact", ""),
            "recommendation": fields.pop("recommendation", ""),
            "masvs": fields.pop("masvs", []),
            "maswe": fields.pop("maswe", []),
            "mastg_tests": fields.pop("mastg_tests", []),
            "severity": fields.pop("severity", "medium"),
            "confidence": fields.pop("confidence", "medium"),
            "status": "lead",
            "evidence": evidence,
        }
        raw.update(fields)
        return normalize_finding(ctx["package"] or "unknown", raw)

    def _evidence(self, ctx: dict, tool: str, location: str, snippet: str = "",
                  provenance: str = "static_observed", artifact: str | None = None,
                  artifact_sha256: str | None = None) -> dict:
        return {
            "tool": tool,
            "artifact": artifact or ctx["apk_path"],
            "artifact_sha256": artifact_sha256 or ctx["sha256"],
            "location": location,
            "snippet": snippet[:1000],
            "provenance": provenance,
        }

    def _code_output(self, ctx: dict, needs: tuple[str, ...] = ()) -> tuple[dict | None, dict | None]:
        """The code_checks stage output, or the not_assessed result a deep check returns without it.

        A missing jar, a jar without the subcommands a check needs, or a failed run never counts as
        coverage: the check says why it did not run.
        """
        from android_re_mcp.handlers import codechecks
        if ctx.get("tier") != "deep":
            return None, {"state": "not_assessed", "reason": "tier=fast (deep check not run)", "findings": []}
        if not self._stage_ok(ctx, "code_checks"):
            return None, {"state": "not_assessed", "reason": self._stage_reason(ctx, "code_checks"), "findings": []}
        output = ctx["outputs"].get("code_checks", {}) or {}
        reason = codechecks.not_assessed_reason(output, needs)
        if reason:
            return None, {"state": "not_assessed", "reason": reason, "findings": []}
        return output, None

    # ── check evaluators ───────────────────────────────────────────────────

    def _eval_manifest_debuggable(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest"),
                    "findings": []}
        manifest = ctx["outputs"].get("manifest", {})
        if manifest.get("debuggable"):
            finding = self._finding(
                ctx,
                title="Application is debuggable",
                masvs=["MASVS-RESILIENCE-4"],
                maswe=["MASWE-0063"],
                mastg_tests=["MASTG-TEST-0226"],
                severity="high",
                confidence="high",
                description="AndroidManifest sets android:debuggable=\"true\", allowing debugger attachment and debug-only runtimes on the shipped build.",
                impact="A local attacker or another app with ADB/debug access can inspect runtime state, invoke components and bypass some client-side checks.",
                recommendation="Ship release builds with android:debuggable=\"false\".",
                evidence=[self._evidence(ctx, "manifest_parse", "AndroidManifest.xml <application>",
                                         "android:debuggable=\"true\"")],
            )
            return {"state": "checked", "findings": [finding], "details": {"debuggable": True}}
        return {"state": "checked", "findings": [], "details": {"debuggable": False}}

    def _eval_backup_allowed(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest"),
                    "findings": []}
        manifest = ctx["outputs"].get("manifest", {})
        extras = ctx["outputs"].get("manifest_extras", {}) if self._stage_ok(ctx, "manifest_extras") else {}
        rules = extras.get("backup_rules") or {}
        output = {"allow_backup": manifest.get("allow_backup"),
                  "backup_rule_entries": extras.get("backup_rule_entries", []),
                  "backup_rules": rules}
        # absent means true: Android backs an app up unless the manifest says otherwise
        declared = manifest.get("allow_backup")
        modes = rules.get("modes")
        if declared is False and modes and (rules.get("target_sdk") or 0) >= 31:
            output["note"] = ("allowBackup=false stops cloud backup, but on some manufacturers' devices Android 12+ "
                              "still does device-to-device transfer for apps targeting 31+")
        if declared is not False:
            state = "=true" if declared else " not set, true by default"
            what, sensitive = _backup_summary(modes)
            if modes and not sensitive:
                severity = "low"
                description = ("AndroidManifest allows backups, and the backup rules leave no sharedpref, database, "
                               "file, root or external data in any mode. " + what)
            else:
                severity = "medium"
                description = ("AndroidManifest allows application data in backups. What still backs up: " + what
                               if modes else "AndroidManifest allows application data in device backups; the backup "
                                             "rules could not be read, so check they exclude secrets and tokens.")
            finding = self._finding(
                ctx,
                title=f"Application backup is allowed (allowBackup{state})",
                masvs=["MASVS-STORAGE-2"],
                maswe=["MASWE-0006"],
                mastg_tests=["MASTG-TEST-0262"],
                severity=severity,
                confidence="medium",
                description=description,
                impact="Sensitive local data may be extractable from backups or transferred to another device unless excluded by backup rules.",
                recommendation="Set android:allowBackup=\"false\" or provide restrictive fullBackupContent/dataExtractionRules rules.",
                evidence=[self._evidence(ctx, "manifest_parse", "AndroidManifest.xml <application>",
                                         "android:allowBackup=\"true\"" if declared else "android:allowBackup absent")],
            )
            return {"state": "checked", "findings": [finding], "details": output}
        return {"state": "checked", "findings": [], "details": output}

    def _eval_exported_components(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest_extras"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest_extras"),
                    "findings": []}
        extras = ctx["outputs"].get("manifest_extras", {})
        components = extras.get("components") or []
        findings: list[dict] = []
        unprotected = 0
        protected = 0
        weak_guarded = 0
        undefined_guarded = 0
        unknown_guarded = 0
        flagged = 0
        for component in components:
            if not component.get("exported"):
                continue
            guards = [g for g in (component.get("permission_guards") or []) if isinstance(g, dict)]
            if component.get("protected"):
                protected += 1
                if any(g.get("guard") == "unknown" for g in guards):
                    unknown_guarded += 1
                continue
            open_directions = [d for d in (component.get("open_directions") or [])
                               if isinstance(d, str)]
            weak_directions = [w for w in (component.get("weak_directions") or [])
                               if isinstance(w, dict)]
            has_permission = bool(component.get("permissions"))
            if not has_permission:
                unprotected += 1
            elif any(w.get("guard") == "undefined" for w in weak_directions):
                undefined_guarded += 1
            elif weak_directions:
                weak_guarded += 1
            else:
                unprotected += 1
            flagged += 1
            if len(findings) >= _MAX_COMPONENT_FINDINGS:
                continue
            ctype = component.get("type", "component")
            name = component.get("name")
            if ctype in ("activity", "activity-alias"):
                tests = ["MASTG-TEST-0364"]
            elif ctype == "service":
                tests = ["MASTG-TEST-0365"]
            elif ctype == "receiver":
                tests = ["MASTG-TEST-0366"]
            else:
                tests = ["MASTG-TEST-0355", "MASTG-TEST-0357"]
            # An open direction or a guard nobody defines is as open as no
            # permission; a normal/dangerous guard is one step lower, since the
            # caller must at least request it.
            severity = "medium"
            if has_permission and not open_directions and all(
                    w.get("guard") == "weak" for w in weak_directions):
                severity = "low"
            weak_phrases = []
            for w in weak_directions:
                level = w.get("protection_level")
                kind = ("an undefined permission" if w.get("guard") == "undefined"
                        else f"a {str(level).split('|')[0]} permission" if level
                        else "a weak permission")
                where = "" if w.get("direction") == "access" else f"{w.get('direction')} "
                weak_phrases.append(f"{where}guarded by {kind} ({w.get('permission')})")
            if not has_permission:
                headline = f"Unprotected exported {ctype}: {name}"
                gap = "is exported without android:permission"
                evidence_perm = "permission=absent"
            else:
                parts = []
                if open_directions:
                    parts.append("open to " + " and ".join(open_directions))
                parts.extend(weak_phrases)
                summary = "; ".join(parts)
                headline = f"Exported {ctype} {summary}: {name}"
                if open_directions and not weak_phrases:
                    label = " and ".join(open_directions)
                    gap = (f"guards only the other direction, leaving {label} open to "
                           "any app that resolves its authority")
                else:
                    gap = summary
                    if weak_phrases:
                        gap += (". Any app may request a normal or dangerous permission, and the"
                                " first app to define an undefined one owns it at the level it picks")
                evidence_perm = "; ".join(
                    f"{g.get('permission')} protectionLevel="
                    f"{g.get('protection_level') or g.get('guard')}" for g in guards
                ) or "permission=absent"
            finding = self._finding(
                ctx,
                title=headline,
                masvs=["MASVS-AUTH-1", "MASVS-PLATFORM-1"],
                maswe=["MASWE-0018"],
                mastg_tests=tests,
                severity=severity,
                confidence="medium",
                description=(
                    f"Component {name} ({ctype}) is exported "
                    f"({component.get('exported_mode')}) and {gap}. "
                    "Exported components with sensitive functionality can be invoked by other apps."
                ),
                impact="A third-party app may reach functionality or data exposed by this component if it does not gate callers itself.",
                recommendation="Verify the exposed functionality; set android:exported=\"false\" or require a permission defined with android:protectionLevel=\"signature\".",
                evidence=[self._evidence(
                    ctx, "manifest_extras",
                    f"AndroidManifest.xml <{ctype} android:name=\"{name}\">",
                    f"exported={component.get('exported_mode')}; {evidence_perm}",
                )],
            )
            findings.append(finding)
        details = {
            "total_components": len(components),
            "exported_unprotected": unprotected,
            "exported_weak_guard": weak_guarded,
            "exported_undefined_guard": undefined_guarded,
            "exported_protected": protected,
            "exported_unknown_guard": unknown_guarded,
        }
        if flagged > len(findings):
            details["findings_truncated"] = True
            details["findings_shown"] = len(findings)
        return {"state": "checked", "findings": findings, "details": details}

    @staticmethod
    def _cleartext_by_default(ctx: dict) -> bool:
        manifest = ctx["outputs"].get("manifest", {})
        target = manifest.get("target_sdk") or manifest.get("min_sdk")
        return isinstance(target, int) and target < 28

    def _eval_cleartext_traffic(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest"),
                    "findings": []}
        if not self._stage_ok(ctx, "manifest_extras"):
            return {"state": "partial", "reason": self._stage_reason(ctx, "manifest_extras"),
                    "findings": []}
        extras = ctx["outputs"].get("manifest_extras", {})
        attrs = extras.get("attrs") or {}
        uses_cleartext = attrs.get("usesCleartextTraffic")
        nsc_declared = bool(extras.get("nsc_declared"))
        nsc_parsed = bool(extras.get("nsc_parsed"))
        nsc = extras.get("network_security_config") or {}
        findings: list[dict] = []
        details = {
            "usesCleartextTraffic": uses_cleartext,
            "nsc_declared": nsc_declared,
            "nsc_parsed": nsc_parsed,
            "nsc_entry": extras.get("nsc_entry"),
        }
        if uses_cleartext is True and not nsc_declared:
            findings.append(self._finding(
                ctx,
                title="Cleartext traffic permitted by AndroidManifest (usesCleartextTraffic=true)",
                masvs=["MASVS-NETWORK-1"],
                maswe=["MASWE-0026"],
                mastg_tests=["MASTG-TEST-0235"],
                severity="medium",
                confidence="high",
                description="android:usesCleartextTraffic=\"true\" is set and no networkSecurityConfig is declared, so XML/HTTP cleartext traffic is permitted.",
                impact="Traffic may be sent without TLS protection and observed or modified on the network path.",
                recommendation="Set usesCleartextTraffic=\"false\" and use HTTPS; if cleartext is required, define an explicit networkSecurityConfig limited to specific domains.",
                evidence=[self._evidence(ctx, "manifest_extras",
                                         "AndroidManifest.xml <application android:usesCleartextTraffic>",
                                         "android:usesCleartextTraffic=\"true\"; networkSecurityConfig absent")],
            ))
        elif uses_cleartext is None and not nsc_declared and self._cleartext_by_default(ctx):
            findings.append(self._finding(
                ctx,
                title="Cleartext traffic permitted by default (targetSdkVersion below 28)",
                masvs=["MASVS-NETWORK-1"],
                maswe=["MASWE-0026"],
                mastg_tests=["MASTG-TEST-0235"],
                severity="medium",
                confidence="high",
                description="The app targets API 27 or lower and sets neither android:usesCleartextTraffic nor a networkSecurityConfig, so Android permits cleartext traffic.",
                impact="Traffic may be sent without TLS protection and observed or modified on the network path.",
                recommendation="Target API 28 or higher, or set usesCleartextTraffic=\"false\".",
                evidence=[self._evidence(ctx, "manifest_parse",
                                         "AndroidManifest.xml <uses-sdk> and <application>",
                                         "android:usesCleartextTraffic absent; networkSecurityConfig absent; "
                                         f"targetSdkVersion={ctx['outputs']['manifest'].get('target_sdk')}")],
            ))
        elif uses_cleartext is True and nsc_declared and not nsc_parsed:
            details["note"] = "usesCleartextTraffic=true ignored for evaluation because NSC is declared but unparsed"
        if nsc_parsed:
            entry = extras.get("nsc_entry") or "res/xml/network_security_config.xml"
            # without a rule in <base-config> the platform default stands, and the
            # manifest flag is ignored once a config is declared
            if not nsc.get("base_cleartext_set") and self._cleartext_by_default(ctx):
                findings.append(self._finding(
                    ctx,
                    title="Cleartext traffic permitted by default (targetSdkVersion below 28)",
                    masvs=["MASVS-NETWORK-1"],
                    maswe=["MASWE-0026"],
                    mastg_tests=["MASTG-TEST-0235"],
                    severity="medium",
                    confidence="high",
                    description="The app targets API 27 or lower and its network security config sets no cleartextTrafficPermitted in <base-config>, so Android permits cleartext traffic.",
                    impact="Traffic may be sent without TLS protection and observed or modified on the network path.",
                    recommendation="Set cleartextTrafficPermitted=\"false\" in <base-config>, or target API 28 or higher.",
                    evidence=[self._evidence(ctx, "manifest_extras", entry,
                                             "no <base-config cleartextTrafficPermitted>; "
                                             f"targetSdkVersion={ctx['outputs']['manifest'].get('target_sdk')}")],
                ))
            if nsc.get("cleartext_base"):
                findings.append(self._finding(
                    ctx,
                    title="Network security config permits cleartext traffic in base-config",
                    masvs=["MASVS-NETWORK-1"],
                    maswe=["MASWE-0026"],
                    mastg_tests=["MASTG-TEST-0235"],
                    severity="medium",
                    confidence="high",
                    description="cleartextTrafficPermitted=\"true\" is set in <base-config>.",
                    impact="Cleartext traffic is allowed by default for all destinations covered by this configuration.",
                    recommendation="Set cleartextTrafficPermitted=\"false\" in <base-config> and restrict exceptions to narrowly scoped domains.",
                    evidence=[self._evidence(ctx, "manifest_extras", entry,
                                             "<base-config cleartextTrafficPermitted=\"true\">")],
                ))
            for domains in nsc.get("cleartext_domains") or []:
                if not isinstance(domains, list) or not domains:
                    continue
                findings.append(self._finding(
                    ctx,
                    title="Network security config permits cleartext traffic for domains: " + ", ".join(domains[:5]),
                    masvs=["MASVS-NETWORK-1"],
                    maswe=["MASWE-0026"],
                    mastg_tests=["MASTG-TEST-0235"],
                    severity="medium",
                    confidence="high",
                    description="cleartextTrafficPermitted=\"true\" is set in <domain-config> for: " + ", ".join(domains[:20]),
                    impact="Cleartext traffic is permitted to these domains.",
                    recommendation="Use HTTPS for these domains or scope the exception tightly.",
                    evidence=[self._evidence(ctx, "manifest_extras", entry,
                                             "domains=" + ", ".join(domains[:20]))],
                ))
                if len(findings) >= 20:
                    details["findings_truncated"] = True
                    break
        if nsc_declared and not nsc_parsed:
            return {"state": "partial",
                    "reason": extras.get("nsc_note") or "network security config declared but not parsed",
                    "findings": findings, "details": details}
        return {"state": "checked", "findings": findings, "details": details}

    def _eval_network_security_config(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest_extras"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest_extras"),
                    "findings": []}
        extras = ctx["outputs"]["manifest_extras"]
        declared = bool(extras.get("nsc_declared"))
        parsed = bool(extras.get("nsc_parsed"))
        nsc = extras.get("network_security_config") or {}
        entry = extras.get("nsc_entry") or "res/xml/network_security_config.xml"
        details = {
            "nsc_declared": declared,
            "nsc_parsed": parsed,
            "nsc_entry": extras.get("nsc_entry"),
            "pin_sets": len(nsc.get("pin_sets") or []),
            "domain_configs": nsc.get("domain_configs") or [],
        }
        if not declared:
            details["note"] = "no android:networkSecurityConfig declared; NSC trust/pin checks not applicable (code-based pinning was not assessed)"
            return {"state": "checked", "findings": [], "details": details}
        if not parsed:
            return {"state": "partial",
                    "reason": extras.get("nsc_note") or "network security config not parsed",
                    "findings": [], "details": details}
        findings: list[dict] = []
        if nsc.get("allows_user_ca"):
            findings.append(self._finding(
                ctx,
                title="Network security config trusts user-provided CAs",
                masvs=["MASVS-NETWORK-1"],
                maswe=["MASWE-0027"],
                mastg_tests=["MASTG-TEST-0286"],
                severity="high",
                confidence="high",
                description="The network security config includes <certificates src=\"user\"/> in trust anchors, so user-installed CAs are trusted.",
                impact="A user- or malware-installed CA can intercept HTTPS connections.",
                recommendation="Remove <certificates src=\"user\"/> from trust-anchors or restrict it to debug-only builds.",
                evidence=[self._evidence(ctx, "manifest_extras", entry,
                                         "<certificates src=\"user\"/>")],
            ))
        if nsc.get("debug_overrides_user_ca"):
            findings.append(self._finding(
                ctx,
                title="Network security config trusts user CAs in debug-overrides",
                masvs=["MASVS-NETWORK-1"],
                maswe=["MASWE-0027"],
                mastg_tests=["MASTG-TEST-0286"],
                severity="medium",
                confidence="medium",
                description="debug-overrides includes <certificates src=\"user\"/>, which applies when the app is debuggable.",
                impact="Debuggable builds trust user-installed CAs.",
                recommendation="Keep debug-overrides debug-only and out of release builds.",
                evidence=[self._evidence(ctx, "manifest_extras", entry,
                                         "debug-overrides <certificates src=\"user\"/>")],
            ))
        for expired in nsc.get("expired_pins") or []:
            domains = expired.get("domains") or []
            expiration = expired.get("expiration")
            findings.append(self._finding(
                ctx,
                title="Expired certificate pin in network security config for "
                      + (", ".join(domains[:5]) or "domain") + f" ({expiration})",
                masvs=["MASVS-NETWORK-2"],
                maswe=["MASWE-0028"],
                mastg_tests=["MASTG-TEST-0243"],
                severity="high",
                confidence="high",
                description=(
                    "A <pin-set> for " + (", ".join(domains[:20]) or "a domain") +
                    f" expired on {expiration}; Android stops enforcing an expired pin set."
                ),
                impact="Connections to these domains fall back to trust anchors instead of the intended pin.",
                recommendation="Rotate and update the expired pin set before release.",
                evidence=[self._evidence(ctx, "manifest_extras", entry,
                                         f"pin-set expiration=\"{expiration}\" domains=" + ", ".join(domains[:20]))],
            ))
            if len(findings) >= 20:
                details["findings_truncated"] = True
                break
        if not nsc.get("pin_sets"):
            details["note"] = "no <pin-set> found in the NSC; code-based pinning (TrustManager/OkHttp) was not assessed"
        return {"state": "checked", "findings": findings, "details": details}

    def _apkleaks_secret_hits(self, output: dict) -> list[dict]:
        findings = output.get("findings") if isinstance(output.get("findings"), dict) else {}
        results = findings.get("results") if isinstance(findings.get("results"), list) else []
        hits: list[dict] = []
        for item in results:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "apkleaks")
            if name.strip().lower() == "linkfinder":
                continue
            for value in item.get("matches") or []:
                if isinstance(value, str) and value.strip():
                    hits.append({"pattern": name, "value": value.strip()})
        return hits

    def _eval_hardcoded_secrets(self, ctx: dict) -> dict:
        apk_ok = self._stage_ok(ctx, "apk_scan_secrets")
        fw_ok = self._stage_ok(ctx, "framework_strings")
        if not apk_ok and not fw_ok:
            return {"state": "not_assessed",
                    "reason": "; ".join([self._stage_reason(ctx, "apk_scan_secrets"),
                                         self._stage_reason(ctx, "framework_strings")]),
                    "findings": []}
        grouped: dict[str, dict] = {}
        if apk_ok:
            for hit in self._apkleaks_secret_hits(ctx["outputs"].get("apk_scan_secrets", {})):
                value = hit["value"]
                entry = grouped.setdefault(value, {"patterns": [], "sources": [], "risk": "HIGH"})
                if hit["pattern"] not in entry["patterns"]:
                    entry["patterns"].append(hit["pattern"])
                entry["sources"].append(("apk_scan_secrets", f"apkleaks:{hit['pattern']}",
                                         {"pattern": hit["pattern"], "value": value}))
        if fw_ok:
            fw = ctx["outputs"].get("framework_strings", {})
            for hit in fw.get("secret_hits") or []:
                if not isinstance(hit, dict):
                    continue
                value = str(hit.get("value", ""))
                if not value:
                    continue
                entry = grouped.setdefault(value, {"patterns": [], "sources": [], "risk": "HIGH"})
                pattern = str(hit.get("pattern", "framework_strings"))
                if pattern not in entry["patterns"]:
                    entry["patterns"].append(pattern)
                if hit.get("risk"):
                    entry["risk"] = str(hit["risk"])
                entry["sources"].append(("framework_strings",
                                         f"framework_strings:{hit.get('source', 'unknown')}",
                                         hit))
        findings: list[dict] = []
        corroborated = 0
        for value, entry in sorted(grouped.items()):
            tool_names = {source[0] for source in entry["sources"]}
            is_corroborated = len(tool_names) > 1
            if is_corroborated:
                corroborated += 1
            if len(findings) >= _MAX_SECRET_FINDINGS:
                continue
            patterns = ", ".join(entry["patterns"][:4])
            evidence = []
            seen_ev = set()
            for tool, location, _raw in entry["sources"]:
                key = (tool, location)
                if key in seen_ev:
                    continue
                seen_ev.add(key)
                evidence.append(self._evidence(
                    ctx, tool, location,
                    f"pattern={patterns}; value={_mask(value)}",
                    provenance="static_observed",
                ))
            findings.append(self._finding(
                ctx,
                title=f"Potential hardcoded secret ({patterns}: {_mask(value)})",
                masvs=["MASVS-STORAGE-1"],
                maswe=["MASWE-0004"],
                mastg_tests=[],
                severity=_risk_to_severity(entry["risk"]),
                confidence="high" if is_corroborated else "medium",
                description=(
                    f"Pattern match for {patterns} found in "
                    + ("multiple independent scans: " if is_corroborated else "one scan: ")
                    + ", ".join(sorted(tool_names)) + "."
                ),
                impact="A shipped credential can grant access to backend services or encrypted data if it is live.",
                recommendation="Confirm whether the value is a live credential; rotate it, remove it from the app, and use server-side or dynamically provisioned credentials.",
                evidence=evidence,
            ))
        details = {
            "apkleaks_hits": len(self._apkleaks_secret_hits(ctx["outputs"].get("apk_scan_secrets", {}))) if apk_ok else 0,
            "framework_hits": len((ctx["outputs"].get("framework_strings", {}) or {}).get("secret_hits") or []) if fw_ok else 0,
            "unique_candidates": len(grouped),
            "corroborated": corroborated,
        }
        if len(grouped) > len(findings):
            details["findings_truncated"] = True
            details["findings_shown"] = len(findings)
        if not apk_ok or not fw_ok:
            reasons = []
            if not apk_ok:
                reasons.append(self._stage_reason(ctx, "apk_scan_secrets"))
            if not fw_ok:
                reasons.append(self._stage_reason(ctx, "framework_strings"))
            return {"state": "partial", "reason": "; ".join(reasons),
                    "findings": findings, "details": details}
        return {"state": "checked", "findings": findings, "details": details}

    def _eval_cleartext_urls(self, ctx: dict) -> dict:
        urls_ok = self._stage_ok(ctx, "find_urls")
        fw_ok = self._stage_ok(ctx, "framework_strings")
        if not urls_ok and not fw_ok:
            return {"state": "not_assessed",
                    "reason": "; ".join([self._stage_reason(ctx, "find_urls"),
                                         self._stage_reason(ctx, "framework_strings")]),
                    "findings": []}
        grouped: dict[str, dict] = {}
        if urls_ok:
            for url in (ctx["outputs"].get("find_urls", {}) or {}).get("all_urls") or []:
                if isinstance(url, str) and url.lower().startswith("http://"):
                    entry = grouped.setdefault(url, {"sources": []})
                    entry["sources"].append(("find_urls", "dex/assets URL scan"))
        if fw_ok:
            for url in (ctx["outputs"].get("framework_strings", {}) or {}).get("cleartext_http_urls") or []:
                if isinstance(url, str) and url.lower().startswith("http://"):
                    entry = grouped.setdefault(url, {"sources": []})
                    entry["sources"].append(("framework_strings", "framework/native layer string scan"))
        findings: list[dict] = []
        corroborated = 0
        for url, entry in sorted(grouped.items()):
            sources = []
            for item in entry["sources"]:
                if item not in sources:
                    sources.append(item)
            is_corroborated = len({s[0] for s in sources}) > 1
            if is_corroborated:
                corroborated += 1
            if len(findings) >= _MAX_URL_FINDINGS:
                continue
            evidence = [
                self._evidence(ctx, tool, location, url, provenance="static_observed")
                for tool, location in sources
            ]
            findings.append(self._finding(
                ctx,
                title=f"Hardcoded cleartext HTTP URL: {url}",
                masvs=["MASVS-NETWORK-1"],
                maswe=["MASWE-0026"],
                mastg_tests=["MASTG-TEST-0233"],
                severity="low",
                confidence="high" if is_corroborated else "medium",
                description=f"An http:// URL is present in the app: {url}",
                impact="Use of cleartext HTTP exposes requests/responses to interception or tampering if this endpoint is used.",
                recommendation="Use HTTPS for this endpoint and remove unused cleartext URLs from the shipped app.",
                evidence=evidence,
            ))
        details = {"unique_cleartext_urls": len(grouped), "corroborated": corroborated,
                   "findings_shown": len(findings)}
        if len(grouped) > len(findings):
            details["findings_truncated"] = True
        if not urls_ok or not fw_ok:
            reasons = []
            if not urls_ok:
                reasons.append(self._stage_reason(ctx, "find_urls"))
            if not fw_ok:
                reasons.append(self._stage_reason(ctx, "framework_strings"))
            return {"state": "partial", "reason": "; ".join(reasons),
                    "findings": findings, "details": details}
        return {"state": "checked", "findings": findings, "details": details}

    def _eval_weak_crypto_strings(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "framework_strings"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "framework_strings"),
                    "findings": []}
        fw = ctx["outputs"].get("framework_strings", {}) or {}
        grouped: dict[str, list[dict]] = {}
        for hit in fw.get("crypto_hits") or []:
            if isinstance(hit, dict):
                grouped.setdefault(str(hit.get("pattern", "unknown")), []).append(hit)
        findings: list[dict] = []
        for pattern, hits in sorted(grouped.items()):
            if len(findings) >= _MAX_CRYPTO_FINDINGS:
                break
            maswe = sorted({h.get("maswe") for h in hits if h.get("maswe")}) or ["MASWE-0007"]
            mastg = sorted({t for h in hits for t in (h.get("mastg_tests") or []) if t})
            examples = [str(h.get("value", ""))[:160] for h in hits[:5]]
            first_source = str(hits[0].get("source", "unknown"))
            finding = self._finding(
                ctx,
                title=f"Weak cryptography indicator in strings: {pattern}",
                masvs=["MASVS-CRYPTO-1"],
                maswe=maswe,
                mastg_tests=mastg,
                severity="medium",
                confidence="low",
                description=(
                    f"String/variant scan found {len(hits)} occurrence(s) matching '{pattern}' "
                    f"(first source: {first_source}). Examples: " + "; ".join(examples)
                ),
                impact="If reachable on a security-sensitive path, weak algorithms/modes or non-cryptographic randomness may compromise protection.",
                recommendation="Inspect the matching code and, where used for protection, replace with current strong primitives, secure random, and proper key management.",
                evidence=[
                    self._evidence(ctx, "framework_strings", f"framework_strings:{first_source}",
                                   "; ".join(examples[:3]), provenance="inferred")
                ],
            )
            findings.append(finding)
        details = {
            "patterns_matched": {name: len(hits) for name, hits in sorted(grouped.items())},
            "total_hits": int(fw.get("crypto_total", 0) or 0),
            "findings_shown": len(findings),
        }
        if len(grouped) > len(findings):
            details["findings_truncated"] = True
        return {"state": "checked", "findings": findings, "details": details}

    def _choose_native_abi(self, zf: zipfile.ZipFile) -> tuple[str | None, list[str]]:
        abis: dict[str, list[str]] = {}
        for name in zf.namelist():
            match = re.match(r"^lib/([^/]+)/([^/]+\.so)$", name)
            if match:
                abis.setdefault(match.group(1), []).append(name)
        if not abis:
            return None, []
        for abi in _NATIVE_ABI_PREFERENCE:
            if abi in abis:
                return abi, sorted(abis[abi])
        abi = sorted(abis)[0]
        return abi, sorted(abis[abi])

    def _eval_native_hardening(self, ctx: dict) -> dict:
        findings: list[dict] = []
        skipped: list[dict] = []
        assessed = 0
        abi = None
        other_abis: list[str] = []
        lib_details: list[dict] = []
        try:
            with open_apk(ctx["apk_path"]) as zf:
                cap = entry_cap_mb()
                abi, lib_entries = self._choose_native_abi(zf)
                all_abis = sorted({parts[1] for n in zf.namelist()
                                   if (parts := n.split("/")) and len(parts) == 3 and parts[0] == "lib"
                                   and parts[2].endswith(".so")})
                other_abis = [a for a in all_abis if a != abi]
                if abi and len(lib_entries) > 100:
                    skipped.append({"entry": f"{len(lib_entries) - 100} more libraries", "reason": "library list cap"})
                    lib_entries = lib_entries[:100]
                for entry in lib_entries:
                    info = zf.getinfo(entry)
                    data, why = read_entry_ex(zf, info, cap)
                    if data is None:
                        skipped.append({"entry": entry, "reason": skip_reason_text(why, cap)})
                        continue
                    try:
                        output = checksec_data(entry.rsplit("/", 1)[-1], data)
                    except Exception as exc:  # noqa: BLE001 — one malformed .so must not discard the rest
                        skipped.append({"entry": entry, "reason": str(exc) or type(exc).__name__})
                        continue
                    assessed += 1
                    features = output.get("features", {})
                    basename = entry.rsplit("/", 1)[-1]
                    lib_details.append({
                        "entry": entry,
                        "hardened": output.get("hardened"),
                        "pie": bool((features.get("pie") or {}).get("value")),
                        "canary": bool((features.get("canary") or {}).get("value")),
                        "page_size_16k": (output.get("page_size") or {}).get("page_size_16k"),
                    })
                    if not (features.get("pie") or {}).get("value") and len(findings) < _MAX_NATIVE_FINDINGS:
                        findings.append(self._finding(
                            ctx,
                            title=f"Native library built without PIE (PIC): {basename}",
                            masvs=["MASVS-CODE-3", "MASVS-CODE-4"],
                            maswe=["MASWE-0045"],
                            mastg_tests=["MASTG-TEST-0222"],
                            severity="medium",
                            confidence="high",
                            description=f"{entry} is ET_EXEC rather than PIE/PIC; MASTG-TEST-0222 flags PIC not enabled (deprecated_since API 21 note applies).",
                            impact="Non-PIC native code lacks a standard memory-corruption mitigation and may be more exploitable.",
                            recommendation="Rebuild the library as position-independent code (PIE) with the NDK defaults.",
                            evidence=[self._evidence(ctx, "elf_checksec", entry,
                                                     f"pie=false; hardened={output.get('hardened')}")],
                        ))
                    if not (features.get("canary") or {}).get("value"):
                        if basename in ("libapp.so", "libflutter.so"):
                            lib_details[-1]["canary_note"] = "Flutter false-positive case from MASTG-TEST-0223; not reported"
                        elif len(findings) < _MAX_NATIVE_FINDINGS:
                            findings.append(self._finding(
                                ctx,
                                title=f"Native library built without stack canaries: {basename}",
                                masvs=["MASVS-CODE-3", "MASVS-CODE-4"],
                                maswe=["MASWE-0045"],
                                mastg_tests=["MASTG-TEST-0223"],
                                severity="low",
                                confidence="medium",
                                description=(
                                    f"{entry} has no __stack_chk_* symbols. MASTG-TEST-0223 notes compiler optimizations "
                                    "and memory-safe runtimes can cause expected false positives; manual review is required."
                                ),
                                impact="Missing stack canaries remove a common buffer-overflow mitigation.",
                                recommendation="Verify compilation flags include -fstack-protector-strong or -fstack-protector-all where applicable.",
                                evidence=[self._evidence(ctx, "elf_checksec", entry,
                                                         "canary=false (no __stack_chk_* symbols)")],
                            ))
                alignment = native_lib_alignment(zf)
        except (OSError, zipfile.BadZipFile) as exc:
            return {"state": "not_assessed", "reason": f"native scan failed: {type(exc).__name__}: {exc}",
                    "findings": []}
        elf_4k = [d["entry"] for d in lib_details if d.get("page_size_16k") is False]
        if elf_4k or alignment["misaligned_16k"]:
            evidence = [self._evidence(ctx, "elf_checksec", e, "PT_LOAD p_align below 16 KB") for e in elf_4k[:15]]
            evidence += [self._evidence(ctx, "zip", e, "stored; data offset not a multiple of 16384")
                         for e in alignment["misaligned_16k"][:15]]
            findings.append(self._finding(
                ctx,
                title="64-bit native libraries will not load on 16 KB-page devices",
                masvs=["MASVS-CODE-1"],
                maswe=[],
                severity="low",
                confidence="high",
                description=("Android 15+ devices with 16 KB pages refuse a 64-bit library whose PT_LOAD segments are "
                             "aligned below 16 KB, or a stored (uncompressed) one whose data does not start on a 16 KB "
                             "boundary in the APK. Google Play requires 16 KB support for apps targeting Android 15+."),
                impact="The app crashes or fails to install on 16 KB-page devices.",
                recommendation="Relink with -Wl,-z,max-page-size=16384 and align the APK with zipalign -P 16.",
                evidence=evidence,
            ))
        details = {
            "abi_checked": abi,
            "libraries_assessed": assessed,
            "libraries": lib_details[:100],
            "skipped": skipped[:50],
            "zip_alignment_16k": alignment,
        }
        if other_abis:
            details["other_abis_not_checked"] = other_abis
        if abi is None:
            details["note"] = "no native libraries found in the APK"
            return {"state": "checked", "findings": [], "details": details}
        if assessed == 0:
            return {"state": "not_assessed", "reason": "no native libraries could be assessed",
                    "findings": [], "details": details}
        if other_abis:
            reason = f"checked {abi} only; other ABIs not examined: {', '.join(other_abis)}"
            if skipped:
                reason += f"; {len(skipped)} native library entries skipped"
            return {"state": "partial", "reason": reason, "findings": findings, "details": details}
        if skipped:
            return {"state": "partial",
                    "reason": f"{len(skipped)} native library entries skipped",
                    "findings": findings, "details": details}
        return {"state": "checked", "findings": findings, "details": details}

    def _eval_signature_scheme(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "apk_read_signature"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "apk_read_signature"),
                    "findings": []}
        output = ctx["outputs"].get("apk_read_signature", {}) or {}
        manifest = ctx["outputs"].get("manifest", {}) if self._stage_ok(ctx, "manifest") else {}
        warnings = [str(w) for w in (output.get("warnings") or [])]
        schemes = output.get("schemes") if isinstance(output.get("schemes"), dict) else {}
        verifies = output.get("verifies")
        details = {
            "schemes": schemes,
            "verifies": verifies,
            "min_sdk": manifest.get("min_sdk"),
            "warnings": warnings[:10],
        }
        partial_reason = None
        if any("apksigner not on PATH" in w for w in warnings):
            partial_reason = "apksigner not on PATH (scheme matrix unavailable)"
        findings: list[dict] = []
        if schemes and not partial_reason:
            v1_only = schemes.get("v1") is True and not any(
                schemes.get(key) is True for key in ("v2", "v3", "v3_1", "v4")
            )
            min_sdk = manifest.get("min_sdk")
            if v1_only and isinstance(min_sdk, int) and min_sdk >= 24:
                findings.append(self._finding(
                    ctx,
                    title="APK signed only with legacy v1 signature scheme",
                    masvs=["MASVS-RESILIENCE-2"],
                    maswe=["MASWE-0056"],
                    mastg_tests=["MASTG-TEST-0224"],
                    severity="medium",
                    confidence="high",
                    description=f"The APK verifies only with v1 (JAR signing) while minSdkVersion={min_sdk} (>=24).",
                    impact="v1-only signatures do not cover the whole APK and are vulnerable to tampering (for example Janus, CVE-2017-13156).",
                    recommendation="Sign with APK Signature Scheme v2 or newer (v2/v3/v3.1).",
                    evidence=[self._evidence(ctx, "apk_read_signature", "apksigner verify --verbose",
                                             f"schemes={schemes}; minSdk={min_sdk}")],
                ))
        if output.get("ok") and verifies is False and not partial_reason:
            verify_error = str(output.get("verify_error") or "")[:400]
            if not schemes or verify_error:
                findings.append(self._finding(
                    ctx,
                    title="APK signature does not verify",
                    masvs=["MASVS-RESILIENCE-2"],
                    maswe=["MASWE-0056"],
                    mastg_tests=[],
                    severity="high",
                    confidence="medium",
                    description="apk_read_signature reports verifies=false: " + (verify_error or "no verified signature scheme"),
                    impact="The build's origin and integrity cannot be established from its signature.",
                    recommendation="Sign the release APK with the production signing key and verify with apksigner.",
                    evidence=[self._evidence(ctx, "apk_read_signature", "apksigner verify",
                                             verify_error or "verifies=false")],
                ))
        if partial_reason:
            return {"state": "partial", "reason": partial_reason, "findings": findings, "details": details}
        return {"state": "checked", "findings": findings, "details": details}

    def _eval_privacy_permissions(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest"),
                    "findings": []}
        manifest = ctx["outputs"].get("manifest", {}) or {}
        dangerous = manifest.get("dangerous_permissions") or []
        details = {"dangerous_permissions": dangerous[:100], "dangerous_count": len(dangerous)}
        if not dangerous:
            return {"state": "checked", "findings": [], "details": details}
        finding = self._finding(
            ctx,
            title=f"Dangerous permissions requested ({len(dangerous)})",
            masvs=["MASVS-PRIVACY-1"],
            maswe=["MASWE-0066"],
            mastg_tests=["MASTG-TEST-0254"],
            severity="low",
            confidence="high",
            description="The manifest requests permissions categorized as dangerous/triage: " + ", ".join(dangerous[:30]),
            impact="Sensitive resources may be accessible; whether this is excessive requires checking runtime requests and app purpose.",
            recommendation="Minimize dangerous permissions, request them contextually, and document rationale.",
            evidence=[self._evidence(ctx, "manifest_parse", "AndroidManifest.xml <uses-permission>",
                                     ", ".join(dangerous[:30]))],
        )
        return {"state": "checked", "findings": [finding], "details": details}

    def _eval_dependency_sbom(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "supply_chain_audit"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "supply_chain_audit"),
                    "findings": []}
        output = ctx["outputs"].get("supply_chain_audit", {}) or {}
        native = output.get("native_libraries") or {}
        sdk_names = [item.get("name") for item in (output.get("sdk_fingerprints") or [])
                     if isinstance(item, dict)]
        sbom = output.get("sbom") if isinstance(output.get("sbom"), dict) else None
        details = {
            "native_libraries": native.get("total"),
            "sdk_fingerprints": sdk_names,
            "sbom_provided": sbom is not None,
        }
        if not ctx.get("sbom_path"):
            details["note"] = "no sbom_path supplied; binary inventory only (no dependency vulnerability assessment)"
            return {"state": "partial", "reason": "sbom_not_provided",
                    "findings": [], "details": details}
        if sbom is None:
            return {"state": "partial", "reason": "sbom_not_parsed", "findings": [], "details": details}
        skip_states = {"resolved", "not_affected", "false_positive"}
        applicable: list[dict] = []
        excluded = 0
        for item in sbom.get("vulnerabilities") or []:
            if not isinstance(item, dict):
                continue
            if str(item.get("analysis_state") or "").lower() in skip_states:
                excluded += 1  # CycloneDX marks these resolved / not applicable to this component
                continue
            applicable.append(item)
        details["vulnerabilities_applicable"] = len(applicable)
        if excluded:
            details["excluded_by_analysis_state"] = excluded
        findings: list[dict] = []
        for vuln in applicable:
            if len(findings) >= _MAX_VULN_FINDINGS:
                details["findings_capped"] = True
                break
            vid = str(vuln.get("id", "unknown"))
            description = str(vuln.get("description", ""))[:800]
            affects = vuln.get("affects") or []
            # Title is the finding's identity: include the affected component so the
            # same CVE hitting two packages does not dedupe into one store entry.
            label = f"{vid} ({affects[0]})" if affects else vid
            findings.append(self._finding(
                ctx,
                title=f"Known vulnerability in dependency: {label}",
                masvs=["MASVS-CODE-3"],
                maswe=["MASWE-0044"],
                mastg_tests=["MASTG-TEST-0272", "MASTG-TEST-0274"],
                severity=_normalize_sbom_severity(vuln.get("severity")),
                confidence="medium",
                description=(description or f"SBOM lists {vid}") + (
                    f" Affects: {', '.join(str(a) for a in affects[:10])}" if affects else ""
                ),
                impact="A dependency bundled in the app has a publicly reported vulnerability; reachability was not assessed.",
                recommendation=str(vuln.get("recommendation") or "Upgrade or replace the affected component and re-scan the SBOM."),
                evidence=[self._evidence(
                    ctx, "supply_chain_audit", f"SBOM vulnerability {vid}",
                    description[:400], provenance="inferred",
                    artifact=ctx.get("sbom_path"), artifact_sha256="",
                )],
            ))
        provenance = sbom.get("provenance_checks") or {}
        details.update({
            "sbom_spec_version": sbom.get("spec_version"),
            "components_total": sbom.get("components_total"),
            "vulnerabilities_total": sbom.get("vulnerabilities_total"),
            "provenance_checks": provenance,
        })
        mismatch = any(provenance.get(key) == "mismatch" for key in
                       ("component_name_matches_apk", "component_version_matches_apk"))
        if mismatch:
            details["note"] = "SBOM component name/version does not match the APK identity; treat dependency findings as unverified"
            return {"state": "partial", "reason": "sbom_provenance_mismatch",
                    "findings": findings, "details": details}
        return {"state": "checked", "findings": findings, "details": details}

    def _eval_crypto_api_usage(self, ctx: dict) -> dict:
        if ctx.get("tier") != "deep":
            return {"state": "not_assessed", "reason": "tier=fast (deep check not run)",
                    "findings": []}
        if not self._stage_ok(ctx, "find_crypto_usage"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "find_crypto_usage"),
                    "findings": []}
        output = ctx["outputs"].get("find_crypto_usage", {}) or {}
        usages = output.get("usages") if isinstance(output.get("usages"), list) else []
        details = {
            "total_usages": output.get("total_usages", len(usages)),
            "summary": output.get("summary", {}),
            "sample_usages": usages[:20],
            "note": "crypto API call sites are inventory/context; algorithm, key and IV correctness still requires code review",
        }
        return {"state": "checked", "findings": [], "details": details}

    def _eval_quark_behaviour_scan(self, ctx: dict) -> dict:
        if ctx.get("tier") != "deep":
            return {"state": "not_assessed", "reason": "tier=fast (deep check not run)",
                    "findings": []}
        if not self._stage_ok(ctx, "quark_scan"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "quark_scan"),
                    "findings": []}
        output = ctx["outputs"].get("quark_scan", {}) or {}
        matches = output.get("matches") if isinstance(output.get("matches"), list) else []
        mc = output.get("match_count")
        matches_total = mc if isinstance(mc, int) and not isinstance(mc, bool) and mc >= len(matches) else len(matches)
        details = {
            "matches_total": matches_total,
            "sample_matches": matches[:20],
            "note": "quark rule matches are behaviour leads; keyword/rule coverage depends on the installed rule set",
        }
        return {"state": "checked", "findings": [], "details": details}

    # ── code-level checks (GAP-1; the logic is in codechecks.py) ─────────────

    def _code_check(self, ctx: dict, check: str, needs: tuple[str, ...]) -> dict:
        from android_re_mcp.handlers import codechecks
        output, skipped = self._code_output(ctx, needs)
        if skipped:
            return skipped
        return getattr(codechecks, "eval_" + check)(self, ctx, output)

    def _eval_webview_config(self, ctx: dict) -> dict:
        return self._code_check(ctx, "webview_config", ("args", "hierarchy"))

    def _eval_trust_all_tls(self, ctx: dict) -> dict:
        return self._code_check(ctx, "trust_all_tls", ("hierarchy",))

    def _eval_crypto_misuse(self, ctx: dict) -> dict:
        return self._code_check(ctx, "crypto_misuse", ("args",))

    def _eval_pending_intent(self, ctx: dict) -> dict:
        return self._code_check(ctx, "pending_intent", ("args",))

    def _eval_intent_redirection(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest_extras"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest_extras"), "findings": []}
        return self._code_check(ctx, "intent_redirection", ())

    def _eval_file_provider_paths(self, ctx: dict) -> dict:
        if not self._stage_ok(ctx, "manifest_extras"):
            return {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest_extras"), "findings": []}
        providers = [c for c in (ctx["outputs"].get("manifest_extras", {}) or {}).get("components") or []
                     if c.get("file_provider_paths") is not None]
        broad: list[tuple[dict, dict, str]] = []
        for provider in providers:
            for path in provider["file_provider_paths"].get("paths", []):
                value = (path.get("path") or "").strip()
                if path["tag"] == "root-path":
                    broad.append((provider, path, "root-path shares the whole file system the app can read"))
                elif value in ("", ".", "/", "./"):
                    broad.append((provider, path, f"{path['tag']} with path {value or '(empty)'!r} shares all of it"))
        findings = []
        if broad:
            high = any(p["tag"] == "root-path" for _, p, _ in broad)
            findings.append(self._finding(
                ctx, title="FileProvider shares a whole storage area (root-path or path \".\")",
                severity="high" if high else "medium", confidence="high",
                description="A FileProvider path entry covers a whole directory tree; any URI the app grants "
                            "under it can reach every file there, and a path-traversal bug in the sharing code "
                            "reaches all of them.",
                recommendation="Share narrow subdirectories (path=\"shared/\") and never use root-path.",
                masvs=["MASVS-PLATFORM-1", "MASVS-STORAGE-2"], maswe=[],
                evidence=[self._evidence(ctx, "androguard", f"{prov['name']} ({prov['file_provider_paths']['entry']})",
                                         f"<{p['tag']} name={p.get('name')!r} path={p.get('path')!r}>: {why}")
                          for prov, p, why in broad[:25]]))
        return {"state": "checked", "findings": findings,
                "details": {"file_providers": len(providers),
                            "notes": [p["file_provider_paths"]["note"] for p in providers
                                      if p["file_provider_paths"].get("note")]}}

    def _eval_dynamic_code_loading(self, ctx: dict) -> dict:
        return self._code_check(ctx, "dynamic_code_loading", ("args",))

    def _eval_storage_modes(self, ctx: dict) -> dict:
        return self._code_check(ctx, "storage_modes", ("args", "hierarchy"))

    def _eval_sql_injection(self, ctx: dict) -> dict:
        return self._code_check(ctx, "sql_injection", ("args",))

    def _eval_zip_traversal(self, ctx: dict) -> dict:
        return self._code_check(ctx, "zip_traversal", ())

    def _surface(self, ctx: dict) -> tuple[dict | None, dict | None]:
        if not self._stage_ok(ctx, "manifest"):
            return None, {"state": "not_assessed", "reason": self._stage_reason(ctx, "manifest"), "findings": []}
        surface = (ctx["outputs"].get("manifest", {}) or {}).get("surface")
        if not isinstance(surface, dict):
            return None, {"state": "not_assessed", "reason": "manifest_parse returned no surface", "findings": []}
        return surface, None

    def _eval_task_hijacking(self, ctx: dict) -> dict:
        surface, skipped = self._surface(ctx)
        if skipped:
            return skipped
        manifest = ctx["outputs"]["manifest"]
        min_sdk = manifest.get("min_sdk")
        package = manifest.get("package_name") or ctx.get("package")
        if isinstance(min_sdk, int) and min_sdk >= 30:
            return {"state": "checked", "findings": [],
                    "details": {"min_sdk": min_sdk, "note": "Android 11 (API 30) carries the StrandHogg OS patches"}}
        app_reparent = surface.get("allow_task_reparenting") is True
        app_affinity = surface.get("task_affinity")
        risky: list[tuple[str, str]] = []
        for component in surface.get("components", []):
            if component.get("type") not in ("activity", "activity-alias"):
                continue
            affinity = component.get("task_affinity", app_affinity)
            reasons = []
            if component.get("allow_task_reparenting", app_reparent) is True:
                reasons.append("allowTaskReparenting=true")
            if affinity not in (None, "", package):
                reasons.append(f"taskAffinity={affinity!r}")
            if reasons:
                risky.append((component["name"], ", ".join(reasons)))
        findings = []
        if risky:
            findings.append(self._finding(
                ctx, title="Activity task settings open to task hijacking (StrandHogg)", severity="low",
                confidence="medium",
                description=f"minSdkVersion is {min_sdk}: on devices before Android 11 an app can take over these "
                            "activities' tasks through allowTaskReparenting and taskAffinity.",
                recommendation="Raise minSdkVersion to 30, or drop allowTaskReparenting and custom task affinities.",
                masvs=["MASVS-PLATFORM-3"], maswe=[],
                evidence=[self._evidence(ctx, "androguard", name, why) for name, why in risky[:25]]))
        return {"state": "checked", "findings": findings, "details": {"min_sdk": min_sdk}}

    def _eval_deep_link_verification(self, ctx: dict) -> dict:
        surface, skipped = self._surface(ctx)
        if skipped:
            return skipped
        links = surface.get("deep_links", [])
        unverified = [link for link in links if link.get("exported") and not link.get("auto_verify")
                      and {str(x).lower() for x in link.get("schemes", [])} & {"http", "https"}]
        findings = []
        if unverified:
            findings.append(self._finding(
                ctx, title="http(s) deep links without android:autoVerify", severity="low", confidence="high",
                description="These exported components take web links with no App Links verification, so another "
                            "app can claim the same URLs and the user may be asked which app opens them.",
                recommendation="Add android:autoVerify=\"true\" and publish assetlinks.json on each host.",
                masvs=["MASVS-PLATFORM-1"], maswe=["MASWE-0029"],
                evidence=[self._evidence(ctx, "androguard", link["component"],
                                         f"schemes {link.get('schemes')} hosts {link.get('hosts')}")
                          for link in unverified[:25]]))
        return {"state": "checked", "findings": findings,
                "details": {"deep_links": len(links), "unverified_web_links": len(unverified)}}

    def _eval_test_only(self, ctx: dict) -> dict:
        surface, skipped = self._surface(ctx)
        if skipped:
            return skipped
        findings = []
        if surface.get("test_only") is True:
            findings.append(self._finding(
                ctx, title="APK is built with android:testOnly=\"true\"", severity="medium", confidence="high",
                description="A testOnly APK installs only with adb install -t and marks a debug or test build.",
                recommendation="Ship a release build without android:testOnly.",
                masvs=["MASVS-RESILIENCE-4"], maswe=["MASWE-0061"],
                evidence=[self._evidence(ctx, "androguard", "AndroidManifest.xml <application>",
                                         'android:testOnly="true"')]))
        return {"state": "checked", "findings": findings, "details": {"test_only": surface.get("test_only")}}

    # ── public tool --------------------------------------------------------

    def vuln_sweep(self, args: dict) -> dict:
        apk_path = args.get("apk_path", "")
        tier = args.get("tier", "fast")
        sbom_path = args.get("sbom_path")
        record = bool(args.get("record", False))

        if not apk_path or not Path(apk_path).is_file():
            return {"status": "error", "tool": "vuln_sweep", "error": f"apk_path '{apk_path}' not found"}
        if tier not in ("fast", "deep"):
            return {"status": "error", "tool": "vuln_sweep", "error": "tier must be 'fast' or 'deep'"}
        if sbom_path is not None and (not isinstance(sbom_path, str) or not sbom_path):
            return {"status": "error", "tool": "vuln_sweep",
                    "error": "sbom_path must be a non-empty path string"}

        try:
            sha256 = sha256_file(apk_path)
            size_bytes = Path(apk_path).stat().st_size
        except OSError as exc:
            return {"status": "error", "tool": "vuln_sweep", "error": f"cannot read APK: {exc}"}

        stages: dict[str, dict] = {}
        outputs: dict[str, dict] = {}

        def run(name: str, fn, params: dict) -> None:
            output, entry = self._run_stage(name, fn, params)
            stages[name] = entry
            if entry["status"] == "ok":
                outputs[name] = output

        run("manifest", self.static.manifest_parse,
            {"apk_path": apk_path, "categorize_permissions": True, "include_surface": True})
        run("manifest_extras", lambda params: _manifest_extras(params["apk_path"]),
            {"apk_path": apk_path})
        run("apk_identify", self.static.apk_identify, {"apk_path": apk_path})
        run("apk_scan_secrets", self.static.apk_scan_secrets, {"apk_path": apk_path})
        run("zip_test", self.apkops.zip_test, {"apk_path": apk_path})
        run("apk_read_signature", self.apkops.apk_read_signature, {"apk_path": apk_path})
        run("rasp_identify", self.rasp.rasp_identify, {"apk_path": apk_path})
        run("find_urls", self.static.find_urls, {"apk_path": apk_path, "include_assets": True})
        run("framework_strings", self.framework.framework_strings, {"apk_path": apk_path})
        supply_params = {"apk_path": apk_path}
        if sbom_path:
            supply_params["sbom_path"] = sbom_path
        run("supply_chain_audit", self.supply.supply_chain_audit, supply_params)
        run("android_google_services", self.googleservices.android_google_services,
            {"apk_path": apk_path})
        if tier == "deep":
            run("quark_scan", self.static.quark_scan, {"apk_path": apk_path})
            run("find_crypto_usage", self.static.find_crypto_usage, {"apk_path": apk_path})
            from android_re_mcp.handlers import codechecks
            run("code_checks", lambda params: codechecks.collect(params["apk_path"]), {"apk_path": apk_path})

        manifest_out = outputs.get("manifest", {}) if stages.get("manifest", {}).get("status") == "ok" else {}
        package = manifest_out.get("package_name") or "unknown"
        ctx = {
            "apk_path": apk_path,
            "sha256": sha256,
            "size_bytes": size_bytes,
            "package": package if isinstance(package, str) else "unknown",
            "tier": tier,
            "sbom_path": sbom_path,
            "stages": stages,
            "outputs": outputs,
        }

        findings: list[dict] = []
        check_results: dict[str, dict] = {}
        for spec in _CHECK_SPECS:
            if spec["tier"] == "deep" and tier != "deep":
                result = {"state": "not_assessed", "reason": "tier=fast (deep check not run)",
                          "findings": []}
            else:
                try:
                    result = getattr(self, "_eval_" + spec["id"])(ctx)
                except Exception as exc:  # noqa: BLE001
                    # One check that raises must not discard the findings every
                    # other check already produced: degrade this check alone.
                    result = {
                        "state": "error",
                        "reason": f"the check raised {type(exc).__name__}: {exc}",
                        "findings": [],
                    }
            findings.extend(result.get("findings") or [])
            entry: dict = {"state": result.get("state", "not_assessed")}
            if result.get("reason"):
                entry["reason"] = str(result["reason"])[:500]
            if result.get("details") is not None:
                entry["details"] = result["details"]
            check_results[spec["id"]] = entry

        coverage: dict[str, dict] = {}
        for control_id, category, statement in MASVS_CONTROLS:
            relevant = [spec for spec in _CHECK_SPECS if control_id in spec["masvs"]]
            if not relevant:
                coverage[control_id] = {
                    "category": category,
                    "statement": statement,
                    "state": "not_assessed",
                    "reason": "no automated check mapped",
                    "checks": [],
                }
                continue
            states = [check_results[spec["id"]]["state"] for spec in relevant]
            reasons = [
                f"{spec['id']}: {check_results[spec['id']].get('reason', check_results[spec['id']]['state'])}"
                for spec in relevant
                if check_results[spec["id"]]["state"] != "checked"
            ]
            if all(state == "checked" for state in states):
                state = "checked"
            elif all(state in ("not_assessed", "error") for state in states):
                # a check that raised assessed nothing either; only a checked or partial one makes it partial
                state = "not_assessed"
            else:
                state = "partial"
            coverage[control_id] = {
                "category": category,
                "statement": statement,
                "state": state,
                "checks": [spec["id"] for spec in relevant],
                "maswe": sorted({w for spec in relevant for w in spec["maswe"]}),
                "mastg_tests": sorted({t for spec in relevant for t in spec["mastg_tests"]}),
                "reasons": reasons,
            }

        record_result = None
        real_pkg = (manifest_out.get("package_name")
                    if isinstance(manifest_out.get("package_name"), str) and manifest_out.get("package_name")
                    else None)
        if record and real_pkg is None:
            record_result = {
                "requested": len(findings), "added": 0, "duplicates": 0,
                "errors": [], "skipped": len(findings),
                "note": ("findings not recorded: the APK's package name is unknown (manifest stage failed); "
                         "recording into a shared 'unknown' store would mix unrelated apps and triage"),
            }
        elif record:
            added = duplicates = 0
            record_errors: list[str] = []
            for finding in findings:
                payload = {
                    "package": real_pkg,
                    "title": finding["title"],
                    "masvs": finding.get("masvs", []),
                    "maswe": finding.get("maswe", []),
                    "mastg_tests": finding.get("mastg_tests", []),
                    "severity": finding.get("severity", "medium"),
                    "confidence": finding.get("confidence", "medium"),
                    "status": finding.get("status", "lead"),
                    "description": finding.get("description"),
                    "impact": finding.get("impact"),
                    "recommendation": finding.get("recommendation"),
                    "evidence": finding.get("evidence", []),
                }
                # A sweep re-run must not undo an analyst's triage of a finding
                # it reported before.
                saved = self.findings.findings_add(payload, preserve_triage=True)
                if saved.get("status") != "ok":
                    record_errors.append(str(saved.get("error", "unknown error"))[:200])
                elif saved.get("output", {}).get("duplicate"):
                    duplicates += 1
                else:
                    added += 1
            record_result = {
                "requested": len(findings),
                "added": added,
                "duplicates": duplicates,
                "errors": record_errors[:20],
            }

        statuses = [entry["status"] for entry in stages.values()]
        if not any(status == "ok" for status in statuses):
            overall = "error"
        elif any(status != "ok" for status in statuses):
            overall = "degraded"
        else:
            overall = "ok"
        missing_tools = sorted(name for name, entry in stages.items() if entry["status"] == "missing_tool")
        errors = {
            name: entry.get("error", entry["status"])
            for name, entry in stages.items() if entry["status"] not in ("ok", "missing_tool")
        }

        inventory = {
            "manifest": {
                "package_name": manifest_out.get("package_name"),
                "version_name": manifest_out.get("version_name"),
                "version_code": manifest_out.get("version_code"),
                "min_sdk": manifest_out.get("min_sdk"),
                "target_sdk": manifest_out.get("target_sdk"),
                "debuggable": manifest_out.get("debuggable"),
                "allow_backup": manifest_out.get("allow_backup"),
                "permission_count": len(manifest_out.get("permissions") or []),
                "dangerous_permissions": manifest_out.get("dangerous_permissions") or [],
            },
            "apk_identity": {
                "path": apk_path,
                "sha256": sha256,
                "size_bytes": size_bytes,
            },
            "apk_identify": outputs.get("apk_identify", {}),
            "rasp": {
                "protection_tier": (outputs.get("rasp_identify", {}) or {}).get("protection_tier"),
                "primary_rasp": (outputs.get("rasp_identify", {}) or {}).get("primary_rasp"),
                "detected": ((outputs.get("rasp_identify", {}) or {}).get("detected") or [])[:10],
            },
            "google_services": outputs.get("android_google_services", {}),
            "urls": {
                "total": (outputs.get("find_urls", {}) or {}).get("total"),
                "api_endpoints": ((outputs.get("find_urls", {}) or {}).get("api_endpoints") or [])[:20],
                "auth_endpoints": ((outputs.get("find_urls", {}) or {}).get("auth_endpoints") or [])[:20],
            },
            "framework_strings": {
                key: (outputs.get("framework_strings", {}) or {}).get(key)
                for key in ("framework_guess", "layers", "sources_total", "strings_scanned",
                            "urls_total", "secret_total", "crypto_total", "truncated")
            },
            "manifest_extras": {
                "component_count": len((outputs.get("manifest_extras", {}) or {}).get("components") or []),
                "nsc_declared": (outputs.get("manifest_extras", {}) or {}).get("nsc_declared"),
                "nsc_parsed": (outputs.get("manifest_extras", {}) or {}).get("nsc_parsed"),
                "nsc_entry": (outputs.get("manifest_extras", {}) or {}).get("nsc_entry"),
                "nsc_note": (outputs.get("manifest_extras", {}) or {}).get("nsc_note"),
            },
            "signature": {
                "verifies": (outputs.get("apk_read_signature", {}) or {}).get("verifies"),
                "schemes": (outputs.get("apk_read_signature", {}) or {}).get("schemes"),
            },
            "zip_test": {
                key: (outputs.get("zip_test", {}) or {}).get(key)
                for key in ("ok", "structural_ok", "entries", "duplicates", "bad")
            },
            "supply_chain": {
                "native_libraries": ((outputs.get("supply_chain_audit", {}) or {}).get("native_libraries") or {}).get("total"),
                "sdk_fingerprints": [item.get("name") for item in
                                     ((outputs.get("supply_chain_audit", {}) or {}).get("sdk_fingerprints") or [])
                                     if isinstance(item, dict)],
                "sbom_provided": bool((outputs.get("supply_chain_audit", {}) or {}).get("sbom")),
            },
        }

        result_output = {
            "tier": tier,
            "status": overall,
            "target": {
                "apk_path": apk_path,
                "sha256": sha256,
                "size_bytes": size_bytes,
                "package_name": manifest_out.get("package_name"),
                "version_name": manifest_out.get("version_name"),
                "version_code": manifest_out.get("version_code"),
            },
            "stages": stages,
            "errors": errors,
            "missing_tools": missing_tools,
            "checks": check_results,
            "coverage": coverage,
            "findings": findings,
            "inventory": inventory,
            "recorded": record_result,
            "limitations": [
                "Findings are deterministic static/heuristic leads, not proof of exploitability; MASTG tests marked manual "
                "require code review or device validation, and the sweep does not implement every MASTG v2 test.",
                "Dependency findings require a supplied CycloneDX SBOM; no CVE database is bundled and transitive "
                "Gradle/Maven dependencies are not resolved from the APK.",
                "Java-only deep checks (find_crypto_usage) do not cover native, Dart/Flutter, Hermes/JS or reflection; "
                "framework_strings extraction is heuristic string-table scanning.",
                "Dynamic confirmation (runtime_monitor, mitm_*, frida_*) is separate; record device state with every capture.",
            ],
        }
        if record_result is not None:
            result_output["recorded"] = record_result
        return {"status": overall, "tool": "vuln_sweep", "output": result_output}
