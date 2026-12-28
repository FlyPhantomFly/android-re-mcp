"""
frida_scripts/index.py — Script library index and loader.

Provides the script catalogue used by frida_list_scripts() and
frida_get_script() MCP tools. All scripts live as .js files in this
same package directory.
"""

from __future__ import annotations

from pathlib import Path

_SCRIPTS_DIR = Path(__file__).parent


def _script_dirs() -> list[Path]:
    """Folders searched for the catalogue's .js files: the user's own first, then the package."""
    from android_re_mcp.paths import data_dir

    return [data_dir() / "frida_scripts", _SCRIPTS_DIR]


def _find(file_name: str) -> Path | None:
    for d in _script_dirs():
        p = d / file_name
        if p.is_file():
            return p
    return None

# ---------------------------------------------------------------------------
# Script catalogue
# ---------------------------------------------------------------------------

SCRIPT_CATALOGUE: list[dict] = [
    {
        "name": "ssl_pinning_universal",
        "file": "ssl_pinning_universal.js",
        "category": "ssl_pinning",
        "description": "Universal SSL pinning bypass — OkHttp3/4, TrustKit, Conscrypt, native BoringSSL",
        "tags": ["ssl", "pinning", "okhttp", "trustkit", "conscrypt", "boring"],
        "usage": "frida -U -f <package> -l ssl_pinning_universal.js; config: {type:'config', MODE:'log'}",
    },
    {
        "name": "root_detection_bypass",
        "file": "root_detection_bypass.js",
        "category": "root_detection",
        "description": "Comprehensive root detection bypass — File.exists, Runtime.exec, PackageManager, Build props, RootBeer, native libc stat/access",
        "tags": ["root", "magisk", "supersu", "rootbeer", "libc"],
        "usage": "frida -U -f <package> -l root_detection_bypass.js; config: {type:'config', VERBOSE:'true'}",
    },
    {
        "name": "frida_detection_bypass",
        "file": "frida_detection_bypass.js",
        "category": "frida_detection",
        "description": "Multi-layer Frida self-detection bypass — /proc/maps, port 27042, dlopen, strstr, debug flag",
        "tags": ["frida", "anti-detection", "port", "proc", "dlopen"],
        "usage": "Inject early via frida_spawn; combine with hluda server for RASP-hardened apps; config: {type:'config', QUIET:'true'}",
    },
    {
        "name": "crypto_monitor",
        "file": "crypto_monitor.js",
        "category": "crypto",
        "description": "Monitor all javax.crypto operations — log key material, IV, plaintext, ciphertext, HMAC, hash",
        "tags": ["crypto", "aes", "hmac", "sha", "key", "iv", "cipher"],
        "usage": "frida -U -f <package> -l crypto_monitor.js; config: {type:'config', INCLUDE_HEX:'false'}",
    },
    {
        "name": "memory_scan",
        "file": "memory_scan.js",
        "category": "memory",
        "description": "Scan all rw- process memory regions for a UTF-8 string or hex byte pattern",
        "tags": ["memory", "scan", "bytes", "search", "heap"],
        "usage": "Inject then send config: {type:'config', SEARCH_STRING:'my_secret'} or SEARCH_HEX:'deadbeef', MAX_RESULTS:50",
    },
    {
        "name": "method_tracer",
        "file": "method_tracer.js",
        "category": "hooks",
        "description": "Trace all methods (or a specific one) on a Java class — log args and return values",
        "tags": ["trace", "hook", "java", "class", "method", "args"],
        "usage": "Inject then send config: {type:'config', CLASS_NAME:'com.example.Foo', METHOD_NAME:''}",
    },
    {
        "name": "storage_monitor",
        "file": "storage_monitor.js",
        "category": "storage",
        "description": "Monitor SharedPreferences writes, SQLite queries, FileInputStream/OutputStream, KeyStore",
        "tags": ["storage", "sharedprefs", "sqlite", "file", "keystore"],
        "usage": "frida -U -f <package> -l storage_monitor.js; config: {type:'config', CAPTURE_VALUES:'true'}",
    },
    {
        "name": "network_monitor",
        "file": "network_monitor.js",
        "category": "network",
        "description": "Monitor OkHttp requests/responses, HttpURLConnection, WebView.loadUrl, DNS lookups",
        "tags": ["network", "http", "okhttp", "webview", "dns", "request"],
        "usage": "frida -U -f <package> -l network_monitor.js; config: {type:'config', CAPTURE_BODY:'true'}",
    },
    {
        "name": "ssl_multiple_unpinning",
        "file": "ssl_multiple_unpinning.js",
        "category": "ssl_pinning",
        "description": "Maurizio Siddu multi-method SSL unpinning — TrustManager, OkHttp3, TrustKit, Conscrypt, WebView",
        "tags": ["ssl", "pinning", "trustmanager", "okhttp", "trustkit", "conscrypt"],
        "usage": "frida -U -f <package> -l ssl_multiple_unpinning.js; no config options",
    },
    {
        "name": "trace_class",
        "file": "trace_class.js",
        "category": "hooks",
        "description": "Trace every declared method of a Java class (default java.net.Socket): args, return values and exceptions, sent as trace_class events",
        "tags": ["trace", "hook", "java", "class", "socket"],
        "usage": "inject then post {type:'config', CLASS_NAME:'com.example.Foo'} to trace a class",
    },
    {
        "name": "dex_dump",
        "file": "dex_dump.js",
        "category": "dump",
        "description": "Dump dex files loaded through ART DexFileLoader OpenCommon (Android 5–16; writes under the app data dir)",
        "tags": ["dex", "dump", "unpack", "art", "dexfileloader"],
        "usage": "inject early via frida_spawn; no config options; check logcat/output for dumped .dex paths",
    },
    {
        "name": "intent_monitor",
        "file": "intent_monitor.js",
        "category": "ipc",
        "description": "Intents the app sends (activity starts, broadcasts, service starts and binds, PendingIntents with mutable/implicit flags) and receives (getIntent, onNewIntent), with extras",
        "tags": ["intent", "ipc", "broadcast", "service", "pendingintent", "extras"],
        "usage": "frida -U -f <package> -l intent_monitor.js; config: {type:'config', CAPTURE_EXTRAS:'false', MAX_VALUE:'256'}",
    },
    {
        "name": "webview_debug",
        "file": "webview_debug.js",
        "category": "webview",
        "description": "Turn WebView remote debugging on and keep it on (chrome://inspect), and report addJavascriptInterface bridges and loadUrl calls",
        "tags": ["webview", "devtools", "javascriptinterface", "debugging"],
        "usage": "inject (spawn or attach), then run the adb forward the 'debugging' event gives and open chrome://inspect; config: {type:'config', LOG_LOADS:'false'}",
    },
    {
        "name": "module_watch",
        "file": "module_watch.js",
        "category": "hooks",
        "description": "Report every native library loaded from now on (dlopen, android_dlopen_ext) with handle, base and size: catches a runtime-decrypted .so at its first mapping",
        "tags": ["dlopen", "loadlibrary", "module", "so", "packer", "native"],
        "usage": "inject early via frida_spawn or frida_run_script; config: {type:'config', SKIP_SYSTEM:'true', FILTER:'libfoo'}",
    },
    {
        "name": "detect_probe",
        "file": "detect_probe.js",
        "category": "detection",
        "description": "Observe-only probe of the Java calls behind debugger, root, signature and device-fingerprint checks (Debug, Runtime.exec, getPackageInfo, Settings, TelephonyManager, MAC, installed apps, sensors); results are never changed",
        "tags": ["detection", "root", "debugger", "signature", "fingerprint", "android_id", "observe"],
        "usage": "inject via frida_spawn; config: {type:'config', FAMILIES:'debug,root,signature,fingerprint,file,adid', STACK:'false', MAX_HITS:'20', SUMMARY:1}",
    },
    {
        "name": "ptr_walk",
        "file": "ptr_walk.js",
        "category": "memory",
        "description": "Follow a pointer chain from module+offset (ASLR-safe) or an address, stripping TBI/MTE tags, and decode the final bytes (hex, ASCII, u32, u64, C string)",
        "tags": ["pointer", "chain", "memory", "aslr", "mte", "tbi"],
        "usage": "inject, then send one config per walk: {type:'config', MODULE:'libfoo.so', OFFSET:'0x1234', OFFSETS:['0x10','0x8'], SIZE:64}",
    },
    {
        "name": "jni_watch",
        "file": "jni_watch.js",
        "category": "hooks",
        "description": "Native code's JNI field traffic and registrations: GetFieldID/GetStaticFieldID lookups, Get/Set[Static]<Type>Field digests per field and caller with values, and RegisterNatives with each method's module and offset; callers in app libraries or anonymous (decrypted) code only by default",
        "tags": ["jni", "field", "registernatives", "native", "packer", "getfieldid"],
        "usage": "inject early via frida_spawn or frida_run_script; config: {type:'config', CALLERS:'app', MODULE:'', CLASS:'', REGISTER:'true', VALUES:'true', FLUSH_MS:'1000'}; lower FLUSH_MS for an app that kills itself",
    },
]

_CATALOGUE_BY_NAME: dict[str, dict] = {s["name"]: s for s in SCRIPT_CATALOGUE}
_CATALOGUE_BY_CATEGORY: dict[str, list[dict]] = {}
for _s in SCRIPT_CATALOGUE:
    _CATALOGUE_BY_CATEGORY.setdefault(_s["category"], []).append(_s)


def list_scripts(category: str | None = None) -> list[dict]:
    """Script metadata for scripts that exist on disk, optionally filtered by category."""
    pool = _CATALOGUE_BY_CATEGORY.get(category.lower(), []) if category else SCRIPT_CATALOGUE
    return [m for m in pool if _find(m["file"]) is not None]


def get_categories() -> list[str]:
    """Return all categories that have at least one available script."""
    return sorted({m["category"] for m in list_scripts()})


def get_script_content(name: str) -> str | None:
    """Load and return the JS source for a named script, or None if not found."""
    path = get_script_path(name)
    return path.read_text(encoding="utf-8") if path else None


def get_script_path(name: str) -> Path | None:
    """Return the absolute path to a named script file."""
    meta = _CATALOGUE_BY_NAME.get(name)
    return _find(meta["file"]) if meta else None
