"""OWASP Mobile Application Security (MAS) reference data used by the sweep/reporting tools.

Controls match the current MASVS v2.1.0 control set (8 categories, 24 controls).
Weakness/test IDs are referenced from MASWE v1.0.0 and MASTG v2 tests; this module
keeps only the stable control catalogue needed for SARIF/CycloneDX exports.
"""

from __future__ import annotations

# OWASP MASVS SARIF taxonomy GUID (from OWASP/masvs tools/generate_masvs_sarif.py).
MASVS_SARIF_TAXONOMY_GUID = "77cf1749-d61e-4cfe-98f7-a217e3b5448c"
MASVS_VERSION = "2.1.0"
MASWE_VERSION = "1.0.0"
MASTG_VERSION = "2.0.0"

MASVS_CATEGORIES: list[tuple[str, str]] = [
    ("MASVS-STORAGE", "Storage"),
    ("MASVS-CRYPTO", "Cryptography"),
    ("MASVS-AUTH", "Authentication and Authorization"),
    ("MASVS-NETWORK", "Network Communication"),
    ("MASVS-PLATFORM", "Platform Interaction"),
    ("MASVS-CODE", "Code Quality"),
    ("MASVS-RESILIENCE", "Resilience Against Reverse Engineering and Tampering"),
    ("MASVS-PRIVACY", "Privacy"),
]

# control id -> (category, statement) in canonical order
MASVS_CONTROLS: list[tuple[str, str, str]] = [
    ("MASVS-STORAGE-1", "MASVS-STORAGE", "The app securely stores sensitive data."),
    ("MASVS-STORAGE-2", "MASVS-STORAGE", "The app prevents leakage of sensitive data."),
    ("MASVS-CRYPTO-1", "MASVS-CRYPTO",
     "The app employs current strong cryptography and uses it according to industry best practices."),
    ("MASVS-CRYPTO-2", "MASVS-CRYPTO",
     "The app performs key management according to industry best practices."),
    ("MASVS-AUTH-1", "MASVS-AUTH",
     "The app uses secure authentication and authorization protocols and follows the relevant best practices."),
    ("MASVS-AUTH-2", "MASVS-AUTH",
     "The app performs local authentication securely according to the platform best practices."),
    ("MASVS-AUTH-3", "MASVS-AUTH",
     "The app secures sensitive operations with additional authentication."),
    ("MASVS-NETWORK-1", "MASVS-NETWORK",
     "The app secures all network traffic according to the current best practices."),
    ("MASVS-NETWORK-2", "MASVS-NETWORK",
     "The app performs identity pinning for all remote endpoints under the developer's control."),
    ("MASVS-PLATFORM-1", "MASVS-PLATFORM",
     "The app uses IPC mechanisms securely."),
    ("MASVS-PLATFORM-2", "MASVS-PLATFORM",
     "The app uses WebViews securely."),
    ("MASVS-PLATFORM-3", "MASVS-PLATFORM",
     "The app uses the user interface securely."),
    ("MASVS-CODE-1", "MASVS-CODE", "The app requires an up-to-date platform version."),
    ("MASVS-CODE-2", "MASVS-CODE", "The app has a mechanism for enforcing app updates."),
    ("MASVS-CODE-3", "MASVS-CODE", "The app only uses software components without known vulnerabilities."),
    ("MASVS-CODE-4", "MASVS-CODE", "The app validates and sanitizes all untrusted inputs."),
    ("MASVS-RESILIENCE-1", "MASVS-RESILIENCE", "The app validates the integrity of the platform."),
    ("MASVS-RESILIENCE-2", "MASVS-RESILIENCE", "The app implements anti-tampering mechanisms."),
    ("MASVS-RESILIENCE-3", "MASVS-RESILIENCE", "The app implements anti-static analysis mechanisms."),
    ("MASVS-RESILIENCE-4", "MASVS-RESILIENCE", "The app implements anti-dynamic analysis techniques."),
    ("MASVS-PRIVACY-1", "MASVS-PRIVACY",
     "The app minimizes access to sensitive data and resources."),
    ("MASVS-PRIVACY-2", "MASVS-PRIVACY", "The app prevents identification of the user."),
    ("MASVS-PRIVACY-3", "MASVS-PRIVACY",
     "The app is transparent about data collection and usage."),
    ("MASVS-PRIVACY-4", "MASVS-PRIVACY", "The app offers user control over their data."),
]

MASVS_CONTROL_STATEMENT = {control_id: statement for control_id, _cat, statement in MASVS_CONTROLS}
MASVS_CONTROL_CATEGORY = {control_id: category for control_id, category, _statement in MASVS_CONTROLS}
