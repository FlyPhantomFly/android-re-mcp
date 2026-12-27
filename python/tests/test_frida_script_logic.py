"""The shipped Frida script sources (frida_scripts/src) run under node with stub Java/send/recv.

The bundles are these sources plus frida-java-bridge 7.1.0 (build_bundles.sh rebuilds them byte for byte);
the on-device runs are in reports/open-items-2026-12-21.md. Skips without node.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from android_re_mcp.clitools import find_cli

SRC = Path(__file__).resolve().parents[1] / "src" / "android_re_mcp" / "frida_scripts" / "src"
NODE = find_cli("node")
@pytest.fixture(autouse=True)
def _require_node():
    if not NODE:
        pytest.skip("needs node")


# A stub of the frida-java-bridge surface the scripts touch. Every Java.use() call hands out a new
# wrapper, as the bridge does, and a method call through a wrapper runs the hooked implementation.
_HARNESS = r"""
const vm = require("vm");
const fs = require("fs");
const sent = [];
const fatal = [];
let onConfig = null;
const classes = {};
function methodOf(name, prop) {
    const cls = classes[name] || (classes[name] = {methods: {}});
    return cls.methods[prop] || (cls.methods[prop] = {impl: null, orig: null, active: false, overloads: []});
}
function wrapperFor(name, id) {
    const cls = classes[name] || (classes[name] = {methods: {}});
    return new Proxy({}, {get(_, prop) {
        if (prop === "$id") return id;
        if (prop === "$className") return name;
        // both of these killed the target on f982678d (Android 16, bridge 7.1.0)
        if (prop === "class") return {getDeclaredMethods: () => { fatal.push(name + ".class.getDeclaredMethods"); return []; }};
        if (typeof prop === "string" && prop.charAt(0) === "<") { fatal.push(name + "[" + prop + "]"); return undefined; }
        if (prop === "$ownMembers") return (cls.members || []).slice();
        if (prop === "$dispose") return () => {};
        if (cls.fields && cls.fields.includes(prop)) return {value: 0};
        const m = methodOf(name, prop);
        // as in frida: a call from inside the implementation reaches the original
        const callable = function (...args) {
            if (m.impl && !m.active) {
                m.active = true;
                try { return m.impl.apply(this, args); } finally { m.active = false; }
            }
            return m.orig ? m.orig.apply(this, args) : undefined;
        };
        const overload = {set implementation(f) { m.impl = f; }, get implementation() { return m.impl; },
                          apply(self, args) { return m.orig ? m.orig.apply(self, args) : undefined; }};
        m.overloads = [overload];
        callable.overload = () => overload;
        callable.overloads = m.overloads;
        Object.defineProperty(callable, "implementation", {set(f) { m.impl = f; }, get() { return m.impl; }});
        return callable;
    }});
}
const Java = {
    perform: (f) => f(),
    use: (name) => wrapperFor(name, 0),
    _instance: (name, id) => wrapperFor(name, id),
    _method: methodOf,
    _classes: classes,
    _declare: (name, members, fields) => {
        const cls = classes[name] || (classes[name] = {methods: {}});
        cls.members = members; cls.fields = fields || [];
    },
};
const ctx = {Java, send: (m) => sent.push(m), recv: (n, cb) => { onConfig = cb; }, console, Date, String, JSON};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
module.exports = {ctx, sent, fatal, classes, config: (c) => onConfig({payload: c})};
"""


def _run(script: str, body: str, *, standalone: bool = False) -> object:
    """Load SRC/<script> in the harness, run *body* (JS, may use h.ctx/h.sent/h.config), print its JSON result.

    *standalone*: *body* is a whole program that loads the script itself (argv's last entry) and prints JSON.
    """
    if standalone:
        code = body
    else:
        harness = _HARNESS.replace("module.exports = ", "const h = ")
        code = harness + "\nconst result = (function () {" + body + "})();\nprocess.stdout.write(JSON.stringify(result));\n"
    out = subprocess.run([NODE, "-e", code, "--", str(SRC / script)], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_crypto_monitor_reports_the_mode_init_set():
    # identityHashCode is the same for two wrappers of one object; a JS property on the init
    # wrapper was gone by doFinal (seen on f982678d: an AES encrypt reported as unknown_opmode)
    result = _run("crypto_monitor.js", r"""
        Java._method("java.lang.System", "identityHashCode").orig = (o) => o.$id;
        Java._method("javax.crypto.Cipher", "init").orig = () => undefined;
        Java._method("javax.crypto.Cipher", "doFinal").orig = (input) => input;
        Java._method("javax.crypto.Cipher", "getAlgorithm").orig = () => "AES/ECB/PKCS5Padding";
        const first = Java._instance("javax.crypto.Cipher", 7), later = Java._instance("javax.crypto.Cipher", 7);
        first.init(1, null);
        later.doFinal([65, 66, 67]);
        Java._instance("javax.crypto.Cipher", 8).init(2, null);
        Java._instance("javax.crypto.Cipher", 8).doFinal([1]);
        return sent.filter((m) => m.data.input_bytes !== undefined).map((m) => m.data.kind);
    """)
    assert result == ["encrypt", "decrypt"]


def test_network_and_storage_monitors_take_a_numeric_string_limit():
    for script, var in (("network_monitor.js", "MAX_BODY"), ("storage_monitor.js", "MAX_VALUE")):
        got = _run(script, f"""h.config({{{var}: "12"}}); const a = h.ctx.{var};
                               h.config({{{var.lower()}: 40}}); const b = h.ctx.{var};
                               h.config({{{var}: "x"}}); const c = h.ctx.{var};
                               h.config({{{var}: "-5"}}); return [a, b, c, h.ctx.{var}];""")
        assert got == [12, 40, 40, 40], script  # a negative limit sliced the end off instead


def test_trace_class_only_traces():
    # it also made java.net.Socket.isConnected return true in the app it was observing
    result = _run("trace_class.js", r"""
        const socket = Java._classes["java.net.Socket"];
        return socket && socket.methods.isConnected ? socket.methods.isConnected.impl !== null : false;
    """)
    assert result is False


def test_trace_class_lists_methods_without_the_calls_that_killed_the_target():
    # getDeclaredMethods() through the bridge, and the raw <init>/<clinit> names, each ended in a SIGSEGV
    result = _run("trace_class.js", r"""
        Java._declare("android.app.Activity", ["<clinit>", "<init>", "onCreate", "RESULT_OK"], ["RESULT_OK"]);
        h.config({CLASS_NAME: "android.app.Activity"});
        return {fatal: h.fatal, tracing: sent.filter((m) => m.data.event === "tracing").map((m) => m.data.method)};
    """)
    assert result == {"fatal": [], "tracing": ["android.app.Activity.onCreate"]}


def test_trace_class_hands_the_original_exception_back_to_the_app():
    # it logged the exception and returned undefined, so a failed connect looked like a success
    result = _run("trace_class.js", r"""
        Java._declare("com.example.Net", ["connect"]);
        Java._method("com.example.Net", "connect").orig = () => { throw new Error("Connection refused"); };
        h.config({CLASS_NAME: "com.example.Net"});
        let caught = null;
        try { Java.use("com.example.Net").connect("10.0.0.1:443"); } catch (e) { caught = e.message; }
        return {caught, calls: sent.filter((m) => m.data.event === "call").map((m) => [m.data.args, m.data.threw])};
    """)
    assert result == {"caught": "Connection refused", "calls": [[["10.0.0.1:443"], "Error: Connection refused"]]}


def test_network_monitor_decodes_a_webview_post_body():
    # it tested String.$new on the JS String, which never has it, and sent the byte values instead
    body = _run("network_monitor.js", r"""
        h.config({CAPTURE_BODY: "true"});
        Java._method("java.lang.String", "$new").orig = (bytes) => ({toString: () => String.fromCharCode(...bytes)});
        Java._method("android.webkit.WebView", "postUrl").orig = () => undefined;
        Java._instance("android.webkit.WebView", 3).postUrl("https://example.test/form", [97, 61, 49]);
        return sent.filter((m) => m.data && m.data.operation === "post_url").map((m) => m.data.body);
    """)
    assert body == ["a=1"]


# The two OpenCommon exports of /apex/com.android.art/lib64/libdexfile.so on f982678d (Android 16,
# nm -D); its libart.so exports no OpenCommon at all.
_OPEN_COMMON = [
    "_ZN3art13DexFileLoader10OpenCommonENSt3__110shared_ptrINS_16DexFileContainerEEEPKhmRKNS1_12basic_stringIcNS1_"
    "11char_traitsIcEENS1_9allocatorIcEEEENS1_8optionalIjEEPKNS_10OatDexFileEbbPSC_PNS_22DexFileLoaderErrorCodeE",
    "_ZN3art13DexFileLoader10OpenCommonEPKhmS2_mRKNSt3__112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEEj"
    "PKNS_10OatDexFileEbbPS9_NS3_10unique_ptrINS_16DexFileContainerENS3_14default_deleteISH_EEEEPNS0_12VerifyResultE",
]


def test_dex_dump_hooks_libdexfile_on_android_16_and_finds_the_base_in_any_of_the_first_arguments():
    # it hooked the export name in libart.so, which has none on Android 10+, and read only args[0]/args[1]
    exports = json.dumps(_OPEN_COMMON)
    result = _run("dex_dump.js", r"""
        const fs2 = require("fs");
        const vm2 = require("vm");
        const memory = new Map();  // address -> Uint8Array
        const dex = new Uint8Array(0x70); dex.set([0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x39, 0x00]);
        new DataView(dex.buffer).setUint32(0x20, 0x70, true);
        memory.set(0x7000, dex);
        function region(addr) { for (const [base, bytes] of memory) if (addr >= base && addr < base + bytes.length) return [base, bytes]; return null; }
        function ptr(a) {
            a = typeof a === "object" ? a.addr : Number(a);
            return {addr: a, add: (n) => ptr(a + n), isNull: () => a === 0, toString: () => "0x" + a.toString(16),
                readByteArray(n) { const r = region(a); if (!r) throw new Error("access violation"); return r[1].slice(a - r[0], a - r[0] + n).buffer; },
                readInt() { const r = region(a); if (!r) throw new Error("access violation"); return new DataView(r[1].buffer).getInt32(a - r[0], true); },
                readU8() { throw new Error("access violation"); }, readPointer() { throw new Error("access violation"); },
                readCString: () => "com.x"};
        }
        const attached = [], written = [];
        const mods = {
            "libdexfile.so": {enumerateExports: () => EXPORTS.map((n, i) => ({name: n, type: "function", address: ptr(0x100 + i)}))},
            "libart.so": {enumerateExports: () => [], getExportByName: (n) => { throw new Error("unable to find export " + n); }},
            "libc.so": {getExportByName: (n) => n},
        };
        const ctx2 = {
            Java: {available: true, androidVersion: "16"}, console: {log() {}}, Date, String, JSON, Array, Uint8Array,
            send() {}, recv() {}, ptr,
            Process: {pointerSize: 8, getModuleByName: (n) => mods[n]},
            Memory: {allocUtf8String: () => ptr(1), alloc: () => ptr(2)},
            NativeFunction: function (name) { return name === "fopen" ? () => ptr(3) : () => 1; },
            Interceptor: {attach: (addr, cb) => attached.push([addr.addr, cb])},
            File: function (path) { return {write: (buf) => written.push([path, new Uint8Array(buf).length]), flush() {}, close() {}}; },
        };
        vm2.createContext(ctx2);
        vm2.runInContext(fs2.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx2);
        // the Android 14+ overload: (this, shared_ptr*, base, size, ...)
        for (const [, cb] of attached) cb.onEnter([ptr(0x9000), ptr(0x9100), ptr(0x7000), ptr(0x70)]);
        process.stdout.write(JSON.stringify({attached: attached.map((a) => a[0]), written}));
    """.replace("EXPORTS", exports), standalone=True)
    assert result == {"attached": [0x100, 0x101],
                      "written": [["/data/data/com.x/112_0x7000.dex", 112], ["/data/data/com.x/112_0x7000.dex", 112]]}


_SCAN = r"""
const vm = require("vm"), fs = require("fs");
const sent = [];
let onConfig = null;
const RANGES = %s;
const ctx = {
    send: (m) => sent.push(m), recv: (n, cb) => { onConfig = cb; }, String, JSON, unescape, encodeURIComponent,
    Process: {enumerateRanges: () => RANGES.map((r) => ({base: r, size: 16, protection: "rw-"}))},
    // as frida 17.32.1's Memory.scan does (checked on a local process): an unreadable range calls
    // onError when one is given, then onComplete either way
    Memory: {scan: (base, size, pattern, cb) => {
        if (base === "gone" && cb.onError) cb.onError("access violation accessing " + base);
        cb.onComplete();
    }},
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
onConfig({payload: {SEARCH_STRING: "needle"}});
process.stdout.write(JSON.stringify(sent.filter((m) => m.type === "scan_complete")));
"""


def _memory_scan(ranges: list[str]) -> list:
    script = SRC.parent / "memory_scan.js"  # pure-native: ships as-is, no src/ copy
    out = subprocess.run([NODE, "-e", _SCAN % json.dumps(ranges), "--", str(script)],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_memory_scan_completes_when_a_range_fails_mid_scan():
    # not a bug: frida still calls onComplete after an unreadable range, so the count stays right
    assert [m["scanned_ranges"] for m in _memory_scan(["a", "gone", "b"])] == [3]


def test_memory_scan_completes_with_no_ranges():
    # no range never reached scan_complete: frida_find_bytes waited 60 s and said the scan was cut short
    assert [m["scanned_ranges"] for m in _memory_scan([])] == [0]


# A stub Intent: Set.toArray() through the bridge hung the app's main thread on f982678d (Android 16,
# bridge 7.1.0), so the stub records any call to it; iterator() is what worked there.
_INTENT_STUB = r"""
function set(items) {
    return {toArray: () => { h.fatal.push("Set.toArray"); return items; },
            iterator: () => { let i = 0; return {hasNext: () => i < items.length, next: () => items[i++]}; }};
}
function intent(fields) {
    const extras = fields.extras;
    return {getAction: () => fields.action || null, getDataString: () => null, getType: () => null,
            getComponent: () => fields.component ? {flattenToShortString: () => fields.component} : null,
            getPackage: () => fields.package || null, getCategories: () => set(fields.categories || []),
            getFlags: () => fields.flags || 0,
            getExtras: () => extras ? {keySet: () => set(Object.keys(extras)), get: (k) => extras[k]} : null};
}
"""


def test_intent_monitor_describes_an_intent_without_set_to_array():
    result = _run("intent_monitor.js", _INTENT_STUB + r"""
        const shown = h.ctx.describeIntent(intent({action: "android.intent.action.MAIN", component: "com.x/.Main",
            categories: ["android.intent.category.LAUNCHER"], flags: 0x10000000, extras: {token: "abc"}}));
        h.config({CAPTURE_EXTRAS: "false"});
        const hidden = h.ctx.describeIntent(intent({extras: {token: "abc"}})).extras;
        return {shown, hidden, fatal: h.fatal};
    """)
    assert result == {"shown": {"action": "android.intent.action.MAIN", "data": None, "type": None,
                                "component": "com.x/.Main", "package": None,
                                "categories": ["android.intent.category.LAUNCHER"], "flags": "0x10000000",
                                "extras": {"token": "abc"}},
                      "hidden": {"token": "<hidden>"}, "fatal": []}


def test_intent_monitor_flags_a_mutable_pending_intent_with_no_target():
    result = _run("intent_monitor.js", _INTENT_STUB + r"""
        return [h.ctx.pendingInfo(0x02000000, intent({action: "x"})),   // FLAG_MUTABLE, implicit
                h.ctx.pendingInfo(0, intent({action: "x"})),            // neither flag: mutable before Android 12
                h.ctx.pendingInfo(0x04000000, intent({action: "x"})),   // FLAG_IMMUTABLE
                h.ctx.pendingInfo(0x02000000, intent({package: "com.x"}))];
    """)
    assert [(r["mutable"], r["implicit"]) for r in result] == [(True, True), (True, True), (False, False), (True, False)]


def test_intent_monitor_reports_an_intent_once_and_keeps_its_memory_bounded():
    result = _run("intent_monitor.js", r"""
        const first = h.ctx.firstSighting("a:1"), again = h.ctx.firstSighting("a:1");
        for (let i = 0; i < 4096; i++) h.ctx.firstSighting("x:" + i);
        return {first, again, afterReset: h.ctx.firstSighting("a:1")};
    """)
    # the 4097th distinct pair resets the map, so "a:1" counts as new again
    assert result == {"first": True, "again": False, "afterReset": True}


def test_webview_debug_keeps_debugging_on_when_the_app_turns_it_off():
    result = _run("webview_debug.js", r"""
        const calls = [];
        Java._method("android.webkit.WebView", "setWebContentsDebuggingEnabled").orig = (on) => calls.push(on);
        Java.use("android.webkit.WebView").setWebContentsDebuggingEnabled(false);
        return {calls, events: sent.map((m) => m.data.event)};
    """)
    # the script's own enable at load ran before the stub had an original to record
    assert result == {"calls": [True], "events": ["debugging", "kept_on"]}


# ── the three RASP bypass scripts (reviewed 2026-12-23; device runs in reports/) ──


def test_root_bypass_exec_hook_blocks_su_probes():
    # ExecHook did Array.prototype.join.call(command, " ") on the already-extracted scalar, so
    # exec("su") became "s u" and matched nothing; the harness keeps one impl per method (the
    # 3-arg overload wins), but all three overloads route through the same ExecHook.
    result = _run("root_detection_bypass.js", r"""
        Java._method("java.lang.Runtime", "exec").orig = function () { return {ran: true}; };
        Java._method("java.io.IOException", "$new").orig = function (msg) { return {__ioexception: msg}; };
        const Runtime = Java.use("java.lang.Runtime");
        function run(arg) {
            try { Runtime.exec(arg); return "ran"; }
            catch (e) { return (e && e.__ioexception) ? "blocked" : ("other:" + e); }
        }
        return {su: run("su"), which_su: run(["which", "su"]), busybox: run("/system/bin/busybox"),
                benign: run("ls"), benign_arr: run(["id", "-u"])};
    """)
    assert result == {"su": "blocked", "which_su": "blocked", "busybox": "blocked",
                      "benign": "ran", "benign_arr": "ran"}


def test_root_bypass_fopen_returns_null_not_minus_one():
    # fopen returns a FILE*; replacing it with -1 is a non-NULL bogus pointer (inverted bypass +
    # a dereference crash). access/open/stat return int, where -1 is the correct failure value.
    # The native hooks need Process/Interceptor/ptr, which the shared harness does not stub.
    result = _run("root_detection_bypass.js", r"""
        const fs = require("fs"), vm = require("vm");
        const attached = [];
        function ptr(v) { v = v | 0; return {__ptr: v, toInt32: () => v}; }
        const ctx = {
            Java: {perform: (f) => f(), use: () => { throw new Error("no java in this probe"); }},
            Process: {getModuleByName: () => ({getExportByName: (fn) => ({__fn: fn})})},
            Interceptor: {attach: (addr, cb) => attached.push([addr.__fn, cb])},
            ptr: ptr, send: () => {}, recv: () => {},
        };
        vm.createContext(ctx);
        vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
        function drive(fn, path) {
            const hook = attached.find((a) => a[0] === fn)[1];
            const self = {};
            hook.onEnter.call(self, [{readCString: () => path}]);
            let replaced = "unchanged";
            hook.onLeave.call(self, {replace: (v) => { replaced = (v && v.__ptr !== undefined) ? v.__ptr : v; }});
            return replaced;
        }
        process.stdout.write(JSON.stringify({
            fopen_su: drive("fopen", "/system/bin/su"),
            access_su: drive("access", "/system/bin/su"),
            open_magisk: drive("open", "/sbin/.magisk/x"),
            fopen_benign: drive("fopen", "/data/data/com.x/f"),
        }));
    """, standalone=True)
    assert result == {"fopen_su": 0, "access_su": -1, "open_magisk": -1, "fopen_benign": "unchanged"}


def test_frida_bypass_clears_debuggable_flag():
    # the old hook set .implementation on ApplicationInfo.flags, a field not a method: a no-op that
    # never cleared FLAG_DEBUGGABLE (0x2). The fix masks the bit on the getApplicationInfo result.
    result = _run("frida_detection_bypass.js", r"""
        Java._method("android.app.ApplicationPackageManager", "getApplicationInfo").orig =
            function (pkg, flags) { return {flags: {value: 0x2 | 0x80}}; };
        const info = Java.use("android.app.ApplicationPackageManager").getApplicationInfo("com.x", 0);
        return info.flags.value;
    """)
    assert result == 0x80


def test_ssl_multiple_unpinning_installs_the_engine_socket_hook():
    # the OpenSSLEngineSocketImpl block declared OpenSSLEngineSocketImpl_Activity but used
    # OpenSSLSocketImpl_Activity (undefined) -> ReferenceError, caught, hook never installed.
    result = _run("ssl_multiple_unpinning.js", r"""
        const fs = require("fs"), vm = require("vm");
        const installed = [];
        function cls(name) {
            return new Proxy(function () {}, {
                get(_, prop) {
                    if (prop === "getInstance") return () => cls(name);
                    const fn = function () {};
                    const rec = () => installed.push(name + "." + String(prop));
                    fn.overload = () => { const o = {}; Object.defineProperty(o, "implementation", {set() { rec(); }}); return o; };
                    Object.defineProperty(fn, "implementation", {set() { rec(); }});
                    return fn;
                },
                apply() { return cls(name); },
            });
        }
        const Java = {perform: (f) => f(), use: (n) => cls(n), registerClass: (s) => cls((s && s.name) || "dyn")};
        const ctx = {Java, console: {log() {}}, setTimeout: (f) => f(), recv: () => {}, send: () => {}, String, JSON};
        vm.createContext(ctx);
        vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
        const has = (n) => installed.includes("com.android.org.conscrypt." + n + ".verifyCertificateChain");
        process.stdout.write(JSON.stringify({engine: has("OpenSSLEngineSocketImpl"), plain: has("OpenSSLSocketImpl")}));
    """, standalone=True)
    assert result == {"engine": True, "plain": True}
