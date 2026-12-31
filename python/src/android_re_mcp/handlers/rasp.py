"""
handlers/rasp.py — RASP identification and bypass script generation.

Tools: rasp_identify, rasp_bypass
"""

from __future__ import annotations

from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers.apkscan import entry_cap_mb, open_apk, read_entry_ex

import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# RASP signature database
# ---------------------------------------------------------------------------

# Maps RASP vendor → known package/class/library fingerprints
_RASP_SIGNATURES: dict[str, list[str]] = {
    # Library-basename patterns only. The former package-name patterns
    # (com.guardsquare, no.promon, com.zimperium, ...) could never match a
    # slash-separated zip entry name — they were dead weight that invited
    # substring false positives.
    "guardsquare": [
        "libdexguard",
    ],
    "arxan": [
        "libarxan",
        "libguard",
    ],
    "promon": [
        "libshieldit",
    ],
    "zimperium": [
        "libzimperium",
        "libdisciplinesticky",  # zShield renamed lib
        "zshield",
    ],
}

# Vendor keys whose signatures are RASP products (not packers); drives the
# protection tier.
_RASP_VENDOR_KEYS = frozenset(_RASP_SIGNATURES)

# Top-level DEX files, the way ART loads them (classes.dex, classes2.dex, …);
# a nested path is resources, not a loaded dex.
_DEX_TOP_RE = re.compile(r"^classes\d*\.dex$")

# Packer/RASP loader "stub" classes left in the primary DEX. Unlike the .so
# basenames above, a stub class survives a renamed or stripped native library
# and needs no apkid, so it is a second, apkid-independent signal. Each
# descriptor is a literal class string from APKiD 3.2.0's packer rules
# (apkid/rules/{dex,apk}/packers.yara, shipped compiled in rules.yarc) and is
# matched the way APKiD matches it — a substring search over the raw DEX bytes.
# Labels match handlers/native.py so a DEX hit merges with a .so hit for the
# same product. Only products APKiD attributes to a specific class descriptor
# are here; 360 Jiagu and SecNeo are keyed off their .so/asset names, not a
# class, so they stay in the native inventory. Never add a descriptor from
# memory: copy it from APKiD's rules (or a confirmed real sample) and keep this
# provenance true. value = (kind, (descriptor, …)).
_PACKER_DEX_CLASSES: dict[str, tuple[str, tuple[str, ...]]] = {
    "Tencent Legu (乐固)": ("packer", ("Lcom/tencent/StubShell/TxAppEntry;",)),
    "NetEase Yidun (易盾)": ("packer", ("Lcom/netease/nis/wrapper/Entry", "Lcom/netease/nis/wrapper/MyJni")),
    "Alibaba Mobisec": ("packer", ("Lcom/ali/mobisecenhance/Init;",)),
    "KiwiSec (几维安全)": ("packer", ("Lcom/kiwivm/security/StubApplication;",)),
    "AppSealing (INKA Entworks)": ("rasp", ("Lcom/inka/appsealing/AppSealingApplication;",)),
}


def _normalized_stem(entry_name: str) -> str:
    """lib/arm64-v8a/libguardian_sdk.so → 'guardian_sdk' (lib- stripped)."""
    stem = entry_name.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()
    return stem[3:] if stem.startswith("lib") else stem


def _signature_matches(entry_name: str, pattern: str) -> bool:
    """Whole-token basename match, not a substring: 'libguard' must match
    libguard.so but not libguardian_sdk.so."""
    stem = _normalized_stem(entry_name)
    want = pattern.lower()
    want = want[3:] if want.startswith("lib") else want
    tokens = set(re.split(r"[._\-]+", stem)) - {""}
    return want == stem or want in tokens

# Maps RASP vendor + protection → Frida bypass script
_GS_ROOT = """\
// Guardsquare / DexGuard root detection bypass
Java.perform(function() {
    // Hook RootBeer if present
    try {
        var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
        RootBeer.isRooted.implementation = function() { return false; };
        RootBeer.isRootedWithoutBusyBox.implementation = function() { return false; };
        console.log("[BYPASS] RootBeer hooked");
    } catch(e) {}

    // Hook DexGuard's own attestation stub if it exists
    try {
        var DG = Java.use("com.saikoa.dexguard.runtime.RootDetection");
        DG.isDeviceRooted.implementation = function() { return false; };
        console.log("[BYPASS] DexGuard RootDetection hooked");
    } catch(e) {}
});
"""

# Maps RASP vendor + protection → Frida bypass script
_BYPASS_SCRIPTS: dict[str, dict[str, str]] = {
    "guardsquare": {
        "root_detection": _GS_ROOT,
        "ssl_pinning": """\
// Guardsquare SSL pinning bypass — OkHttp + TrustManager
Java.perform(function() {
    // OkHttp CertificatePinner
    try {
        var Pinner = Java.use("okhttp3.CertificatePinner");
        Pinner.check.overload("java.lang.String", "java.util.List").implementation = function() {
            console.log("[BYPASS] OkHttp CertificatePinner.check skipped");
        };
        Pinner["check$okhttp"].implementation = function() {
            console.log("[BYPASS] OkHttp CertificatePinner.check$okhttp skipped");
        };
    } catch(e) {}

    // Generic TrustManager bypass
    var TrustManager = Java.registerClass({
        name: "com.custom.UnpinnedTrustManager",
        implements: [Java.use("javax.net.ssl.X509TrustManager")],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    var ctx = SSLContext.getInstance("TLS");
    ctx.init(null, [TrustManager.$new()], null);
    SSLContext.getDefault.implementation = function() { return ctx; };
    console.log("[BYPASS] TrustManager replaced");
});
""",
        "frida_detection": """\
// Generic Frida detection bypass: hide Frida-named paths by failing fopen (NULL)
Interceptor.attach(Process.getModuleByName("libc.so").getExportByName("fopen"), {
    onEnter: function(args) {
        this.blockFrida = false;
        try {
            var path = args[0].isNull() ? null : args[0].readUtf8String();
            this.blockFrida = !!(path && (path.indexOf("frida") !== -1 || path.indexOf("gum-js") !== -1));
        } catch (e) {}
    },
    onLeave: function(retval) {
        // Redirecting to /dev/null or /proc/self/cmdline returns a non-NULL FILE*,
        // which turns an app's `fopen(probe) != NULL` check into a true positive.
        if (this.blockFrida && retval && !retval.isNull()) {
            retval.replace(ptr(0));
        }
    }
});
""",
        "integrity": """\
// Guardsquare integrity check bypass
Java.perform(function() {
    try {
        var IC = Java.use("com.guardsquare.runtime.IntegrityCheck");
        IC.verify.implementation = function() { return true; };
        console.log("[BYPASS] IntegrityCheck.verify hooked");
    } catch(e) {
        console.log("[INFO] IntegrityCheck class not found — may use native check");
    }
});
""",
    },
    "zimperium": {
        "root_detection": """\
// Zimperium zShield root detection bypass
Java.perform(function() {
    // zIAP / zDefend API stubs
    try {
        var zDef = Java.use("com.zimperium.zdefend.ZDefend");
        zDef.isRooted.implementation = function() { return false; };
        console.log("[BYPASS] Zimperium isRooted() hooked");
    } catch(e) {}
});

// Native: intercept libzimperium integrity checks
var libz = Process.findModuleByName("libzimperium.so") ||
           Process.findModuleByName("libdisciplinesticky.so");
if (libz) {
    var exports = libz.enumerateExports();
    exports.forEach(function(exp) {
        if (exp.name.indexOf("root") !== -1 || exp.name.indexOf("check") !== -1) {
            Interceptor.replace(exp.address, new NativeCallback(function() {
                console.log("[BYPASS] Native " + exp.name + " -> 0");
                return 0;
            }, "int", []));
        }
    });
}
""",
        "frida_detection": """\
// Zimperium anti-Frida bypass — use hluda (StrongR-Frida) server for best results
// Fails fopen on frida/probe paths with NULL (like a missing file)
var fopen = Process.getModuleByName("libc.so").getExportByName("fopen");
Interceptor.attach(fopen, {
    onEnter: function(args) {
        this.blockFrida = false;
        try {
            var p = args[0].isNull() ? null : args[0].readUtf8String();
            this.blockFrida = !!(p && (p.indexOf("frida") !== -1 || p.indexOf("27042") !== -1));
        } catch (e) {}
    },
    onLeave: function(retval) {
        if (this.blockFrida && retval && !retval.isNull()) {
            retval.replace(ptr(0));
            console.log("[BYPASS] fopen frida path -> NULL");
        }
    }
});
""",
        "ssl_pinning": """\
// Zimperium SSL bypass (reuses generic OkHttp + native hook)
Java.perform(function() {
    try {
        var Pinner = Java.use("okhttp3.CertificatePinner");
        Pinner.check.overload("java.lang.String", "java.util.List").implementation = function() {};
        console.log("[BYPASS] OkHttp pinning disabled");
    } catch(e) {}
});
""",
    },
    "promon": {
        "root_detection": """\
// Promon Shield root bypass
Java.perform(function() {
    try {
        var P = Java.use("no.promon.shield.RootDetector");
        P.isRooted.implementation = function() { return false; };
        console.log("[BYPASS] Promon RootDetector.isRooted hooked");
    } catch(e) {}
});
""",
        "ssl_pinning": """\
// Promon Shield SSL bypass
Java.perform(function() {
    try {
        var Pinner = Java.use("okhttp3.CertificatePinner");
        Pinner.check.overload("java.lang.String","java.util.List").implementation = function() {};
    } catch(e) {}
    try {
        var TM = Java.use("no.promon.shield.tls.PromonTrustManager");
        TM.checkServerTrusted.implementation = function() {};
        console.log("[BYPASS] Promon TrustManager hooked");
    } catch(e) {}
});
""",
    },
    "arxan": {
        "integrity": """\
// Arxan integrity bypass — patches return value of integrity validation
Java.perform(function() {
    try {
        var A = Java.use("com.arxan.guardian.IntegrityVerification");
        A.verify.implementation = function() { return true; };
        console.log("[BYPASS] Arxan IntegrityVerification.verify hooked");
    } catch(e) {}
});
""",
    },
    "custom": {
        "root_detection": """\
// Generic root detection bypass
Java.perform(function() {
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var name = this.getAbsolutePath();
        if (name && (name === "su" || name.endsWith("/su") || name.indexOf("magisk") !== -1)) {
            console.log("[BYPASS] File.exists blocked for: " + name);
            return false;
        }
        return this.exists();
    };
});
""",
        "ssl_pinning": """\
// Generic SSL pinning bypass via TrustManager replacement
Java.perform(function() {
    var TrustManager = Java.registerClass({
        name: "com.bypass.AllTrustManager",
        implements: [Java.use("javax.net.ssl.X509TrustManager")],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    var ctx = SSLContext.getInstance("TLS");
    ctx.init(null, [TrustManager.$new()], null);
    SSLContext.getDefault.implementation = function() { return ctx; };
    console.log("[BYPASS] Generic TrustManager installed");
});
""",
        "frida_detection": """\
// Generic Frida detection bypass: fopen on Frida paths returns NULL
Interceptor.attach(Process.getModuleByName("libc.so").getExportByName("fopen"), {
    onEnter: function(args) {
        this.blockFrida = false;
        try {
            var p = args[0].isNull() ? null : args[0].readUtf8String();
            this.blockFrida = !!(p && p.indexOf("frida") !== -1);
        } catch (e) {}
    },
    onLeave: function(retval) {
        if (this.blockFrida && retval && !retval.isNull()) {
            retval.replace(ptr(0));
        }
    }
});
""",
    },
}


class RaspHandler:
    """RASP identification and bypass script generator."""

    # ── rasp_identify ──────────────────────────────────────────────────────

    def rasp_identify(self, args: dict) -> dict:
        """Identify RASP SDK from APK artefacts using apkid + string grep."""
        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).is_file():
            return {"status": "error", "tool": "rasp_identify",
                    "error": f"apk_path '{apk_path}' not found"}
        detected: list[dict] = []

        # Strategy 1: library-basename scan over the APK zip entries
        import zipfile

        try:
            with open_apk(apk_path) as zf:
                dex_entries: list[str] = []
                for name in zf.namelist():
                    if _DEX_TOP_RE.match(name):
                        dex_entries.append(name)
                    if not name.endswith(".so"):
                        continue  # res/drawable/ic_guard.png is not libguard
                    for vendor, patterns in _RASP_SIGNATURES.items():
                        if any(_signature_matches(name, p) for p in patterns):
                            existing = next((d for d in detected if d["vendor"] == vendor), None)
                            signal = name.rsplit("/", 1)[-1]
                            if existing:
                                if signal not in existing["signals"]:
                                    existing["signals"].append(signal)
                            else:
                                detected.append({"vendor": vendor, "kind": "rasp",
                                                 "confidence": "high", "signals": [signal]})

                # Strategy 1b: packer/RASP loader stub classes in the primary DEX
                # (apkid-independent; survives a renamed/stripped .so).
                cap = entry_cap_mb()
                for name in dex_entries:
                    data = read_entry_ex(zf, zf.getinfo(name), cap)[0]
                    if not data:
                        continue  # over the per-entry cap, encrypted or corrupt
                    for label, (kind, descriptors) in _PACKER_DEX_CLASSES.items():
                        hit = next((d for d in descriptors if d.encode("ascii") in data), None)
                        if hit is None:
                            continue
                        existing = next((d for d in detected if d["vendor"] == label), None)
                        signal = f"dex:{hit}"
                        if existing:
                            if signal not in existing["signals"]:
                                existing["signals"].append(signal)
                        else:
                            detected.append({"vendor": label, "kind": kind,
                                             "confidence": "high", "signals": [signal]})
        except (zipfile.BadZipFile, NotImplementedError, OSError) as exc:
            return {"status": "error", "tool": "rasp_identify",
                    "error": f"apk_path '{apk_path}' is not readable as a zip: {exc}"}

        # Strategy 2: apkid output (if available) — finding lines only; the
        # header echoes the input path, and a path carrying a vendor word
        # must not become a detection.
        apkid_cli = find_cli("apkid")
        apkid_unread: list[dict] = []
        if apkid_cli:
            import subprocess

            try:
                proc = subprocess.run(
                    [apkid_cli, apk_path],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=120,
                           stdin=subprocess.DEVNULL,
                )
                finding_lines = [line.lower() for line in (proc.stdout or "").splitlines()
                                 if "|" in line]
                for vendor in _RASP_SIGNATURES:
                    if (any(re.search(rf"\b{re.escape(vendor)}\b", line)
                            for line in finding_lines)
                            and not any(d["vendor"] == vendor for d in detected)):
                        detected.append({"vendor": vendor, "kind": "rasp",
                                         "confidence": "medium", "signals": ["apkid"]})
                # pass-5 F-87: what APKiD could not open it leaves out silently (see apk_identify, F-73)
                from android_re_mcp.handlers.static import _apkid_scan_errors

                apkid_unread = _apkid_scan_errors(proc.stderr or "")
            except Exception as exc:  # noqa: BLE001
                logger.warning("apkid scan failed: %s", exc)

        # Strategy 3: native-library identification (E-PY-14, the npm
        # android_native_libraries folded in) — per-ABI ELF inventory plus
        # packer/RASP .so fingerprints. Packer/RASP basename hits join the
        # same `detected` list (their product label as the vendor key);
        # the full inventory always rides along in the output.
        try:
            from android_re_mcp.handlers.native import apk_native_inventory

            native = apk_native_inventory(apk_path)
            if "error" not in native and not native.get("no_native_code"):
                for libs in native["by_abi"].values():
                    for lib in libs:
                        known = lib.get("identified")
                        if known and known["kind"] in ("packer", "rasp"):
                            existing = next(
                                (d for d in detected if d["vendor"] == known["label"]), None
                            )
                            if existing:
                                if lib["basename"] not in existing["signals"]:
                                    existing["signals"].append(lib["basename"])
                            else:
                                detected.append({
                                    "vendor": known["label"],
                                    "kind": known["kind"],
                                    "confidence": "high",
                                    "signals": [lib["basename"]],
                                })
        except Exception as exc:  # noqa: BLE001
            native = {"error": str(exc)}

        # The tier is a function of what was detected, not a flat claim:
        # a real RASP product or several layers is enterprise; one
        # high-confidence signal (typically a packer) is protected; only
        # medium apkid echoes are merely detected.
        if not detected:
            protection_tier = "none"
        else:
            kinds = {d["kind"] for d in detected}
            if len(detected) >= 2 or "rasp" in kinds:
                protection_tier = "enterprise"
            elif any(d["confidence"] == "high" for d in detected):
                protection_tier = "protected"
            else:
                protection_tier = "detected"
        tier_detail = (f"{len(detected)} detection(s), kinds={sorted({d['kind'] for d in detected})}"
                       if detected else None)
        output = {
            "detected": detected,
            "protection_tier": protection_tier,
            "protection_tier_detail": tier_detail,
            "primary_rasp": detected[0]["vendor"] if detected else None,
            "native_libraries": native,
        }
        if apkid_unread:
            output["apkid_scan_errors"] = apkid_unread[:20]
            output["note"] = (f"APKiD could not read {len(apkid_unread)} entries, so its signals cover only the rest "
                              f"(first: {apkid_unread[0]['entry']}: {apkid_unread[0]['reason'][:120]}); "
                              "if they carry the zip encryption flag, zip_test says whether it is fake")
        return {"status": "ok", "tool": "rasp_identify", "output": output}

    # ── rasp_bypass ────────────────────────────────────────────────────────

    def rasp_bypass(self, args: dict) -> dict:
        """Return a Frida bypass script for the identified RASP + protection."""
        rasp_type = args.get("rasp_type", "custom").lower()
        protection = args.get("protection", "root_detection").lower()

        vendor_scripts = _BYPASS_SCRIPTS.get(rasp_type)
        fallback = False
        if vendor_scripts is None:
            # No vendor-specific scripts: the generic script is labelled as
            # what it is instead of wearing the requested vendor's name.
            vendor_scripts = _BYPASS_SCRIPTS["custom"]
            fallback = True
        script = vendor_scripts.get(protection)

        if script is None:
            # Fall back to generic custom bypass for this protection type
            script = _BYPASS_SCRIPTS["custom"].get(protection)
            fallback = True

        if script is None:
            return {
                "status": "error",
                "tool": "rasp_bypass",
                "error": (
                    f"No bypass script for rasp_type='{rasp_type}' "
                    f"protection='{protection}'"
                ),
                "available_protections": list(vendor_scripts.keys()),
            }

        note = ("no vendor-specific script exists — this is the generic fallback, "
                "a starting point to adapt, not a verified bypass for this vendor"
                if fallback else None)
        return {
            "status": "ok",
            "tool": "rasp_bypass",
            "output": {
                "rasp_type": rasp_type,
                "protection": protection,
                "fallback": fallback,
                **({"note": note} if note else {}),
                "script": script,
                "usage": (
                    "Save to bypass.js then: frida -U -f <package> -l bypass.js"
                ),
            },
        }
