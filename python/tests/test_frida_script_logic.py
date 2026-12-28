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
    # Runtime.exec ends in ProcessBuilder.start, which tokenizes "which su" into ["which", "su"]. A hook on
    # Runtime.exec itself made the app SIGSEGV at its first exec on f982678d (Android 16, bridge 7.1.0),
    # so the block lives on ProcessBuilder.start and Runtime.exec must stay unhooked.
    result = _run("root_detection_bypass.js", r"""
        let cmd = [];
        Java._method("java.lang.ProcessBuilder", "start").orig = function () { return {ran: true}; };
        Java._method("java.lang.ProcessBuilder", "command").orig = function () { return {size: () => cmd.length, get: (i) => cmd[i]}; };
        Java._method("java.io.IOException", "$new").orig = function (msg) { return {__ioexception: msg}; };
        const Builder = Java.use("java.lang.ProcessBuilder");
        function run(parts) {
            cmd = parts;
            try { Builder.start(); return "ran"; }
            catch (e) { return (e && e.__ioexception) ? "blocked" : ("other:" + e); }
        }
        return {su: run(["su"]), which_su: run(["which", "su"]), busybox: run(["/system/bin/busybox", "id"]),
                benign: run(["ls"]), benign_arr: run(["id", "-u"]),
                runtime_hooked: !!(h.classes["java.lang.Runtime"] && h.classes["java.lang.Runtime"].methods.exec
                                   && h.classes["java.lang.Runtime"].methods.exec.impl)};
    """)
    assert result == {"su": "blocked", "which_su": "blocked", "busybox": "blocked",
                      "benign": "ran", "benign_arr": "ran", "runtime_hooked": False}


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


# ── ptr_walk, module_watch (pure-native, ship as-is) and detect_probe ─────────

_NATIVE = r"""
const vm = require("vm"), fs = require("fs");
const sent = [];
let onConfig = null;
const ctx = {send: (m) => sent.push(m), recv: (n, cb) => { onConfig = cb; }, String, JSON, BigInt, Number, Array, Error};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
const result = (function () { BODY })();
process.stdout.write(JSON.stringify(result));
"""


def _native(script: str, body: str) -> object:
    out = subprocess.run([NODE, "-e", _NATIVE.replace("BODY", body), "--", str(SRC.parent / script)],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


# A flat fake address space: libfoo.so at 0x7000_0000 holding a tagged pointer to a heap struct, whose
# +0x8 field points at a C string; 0x5000 is NULL; reads past 0x7100_0000 fail like an unmapped page.
_MEM = r"""
const mem = new Map();
function put(addr, bytes) { bytes.forEach((b, i) => mem.set(addr + BigInt(i), b)); }
function putPtr(addr, value) { const b = []; for (let i = 0n; i < 8n; i++) b.push(Number((value >> (8n * i)) & 0xffn)); put(addr, b); }
putPtr(0x70001230n, 0xb400007ff0001000n);          // tagged (top byte 0xb4) heap pointer
putPtr(0x7ff0001008n, 0x7ff0002000n);              // struct +0x8 -> string
put(0x7ff0002000n, [...Buffer.from("token=abc\0")]);
putPtr(0x70001238n, 0n);                           // NULL
const m = {
    module: (name) => name === "libfoo.so" || name === "/data/app/x/lib/arm64/libfoo.so"
        ? {name: "libfoo.so", path: "/data/app/x/lib/arm64/libfoo.so", base: 0x70000000n} : null,
    read: (addr, size) => {
        if (addr >= 0x71000000n && addr < 0x7f00000000n) throw new Error("access violation accessing 0x" + addr.toString(16));
        const out = [];
        for (let i = 0n; i < BigInt(size); i++) out.push(mem.get(addr + i) || 0);
        return Uint8Array.from(out);
    },
};
"""


def test_ptr_walk_follows_a_tagged_chain_from_module_offset():
    out = _native("ptr_walk.js", _MEM + r"""
        return ctx.walk({MODULE: "libfoo.so", OFFSET: "0x1230", OFFSETS: ["0", "0x8"], SIZE: 16}, m);
    """)
    assert out["ok"] is True
    assert out["start"] == {"module": "libfoo.so", "path": "/data/app/x/lib/arm64/libfoo.so", "base": "0x70000000",
                            "offset": "0x1230", "address": "0x70001230"}
    assert out["hops"] == [
        {"hop": 0, "offset": "0x0", "read_address": "0x70001230", "raw": "0xb400007ff0001000",
         "pointer": "0x7ff0001000", "tag_stripped": True},
        {"hop": 1, "offset": "0x8", "read_address": "0x7ff0001008", "raw": "0x7ff0002000",
         "pointer": "0x7ff0002000", "tag_stripped": False},
    ]
    assert out["final_address"] == "0x7ff0002000" and out["cstring"] == "token=abc"
    assert out["bytes_read"] == 16 and out["short_read"] is False
    assert out["hex"].startswith("74 6f 6b 65 6e 3d 61 62 63 00")
    assert out["u32"] == 0x656B6F74


def test_ptr_walk_keeps_the_tag_when_asked_and_accepts_module_plus_offset():
    out = _native("ptr_walk.js", _MEM + r"""
        return ctx.walk({ADDR: "libfoo.so+0x1230", OFFSETS: "0", STRIP_TAGS: "false", SIZE: 8}, m);
    """)
    # without stripping, the tagged value is followed as is and lands in the "unmapped" window
    assert out["hops"][0]["pointer"] == "0xb400007ff0001000" and out["hops"][0]["tag_stripped"] is False
    assert out["ok"] is True and out["final_address"] == "0xb400007ff0001000"


def test_ptr_walk_stops_loudly():
    out = _native("ptr_walk.js", _MEM + r"""
        return {
            nul: ctx.walk({MODULE: "libfoo.so", OFFSET: "0x1238", OFFSETS: ["0", "0"]}, m),
            unread: ctx.walk({ADDR: "0x71000010", OFFSETS: ["0"]}, m),
            gone: ctx.walk({MODULE: "libbar.so", OFFSET: 0}, m),
            hops: ctx.walk({ADDR: "0x1000", OFFSETS: ["0", "0", "0", "0", "0", "0", "0", "0", "0"]}, m),
            bad: ctx.walk({ADDR: "0x1000", OFFSETS: ["zz"]}, m),
            size: ctx.walk({ADDR: "0x1000", SIZE: 4097}, m),
            none: ctx.walk({}, m),
            neg: ctx.walk({MODULE: "libfoo.so", OFFSET: "-0x80000000"}, m),
        };
    """)
    assert out["nul"]["code"] == "NULL_POINTER" and out["nul"]["stopped_at_hop"] == 0 and len(out["nul"]["hops"]) == 1
    assert out["unread"]["code"] == "READ_FAILED" and "0x71000010" in out["unread"]["error"]
    assert out["gone"]["code"] == "MODULE_NOT_FOUND"
    assert out["hops"]["code"] == "BAD_CONFIG" and "at most 8" in out["hops"]["error"]
    assert out["bad"]["code"] == "BAD_CONFIG" and "OFFSETS[0]" in out["bad"]["error"]
    assert out["size"]["code"] == "BAD_CONFIG"
    assert out["none"]["code"] == "BAD_CONFIG"
    assert out["neg"]["code"] == "BAD_CONFIG" and "out of range" in out["neg"]["error"]


def test_ptr_walk_reports_a_short_final_read():
    out = _native("ptr_walk.js", r"""
        const m = {module: () => null, read: (addr, size) => Uint8Array.from([0x41, 0x42])};
        return ctx.walk({ADDR: "0x4000", SIZE: 64}, m);
    """)
    assert out["ok"] is True and out["short_read"] is True and out["bytes_read"] == 2
    assert out["cstring"] == "AB" and "u32" not in out


def test_ptr_walk_answers_each_config_message():
    out = _native("ptr_walk.js", r"""
        onConfig({payload: {}});
        onConfig({payload: {ADDR: "nope"}});
        return sent.map((s) => [s.type, s.ok, s.code]);
    """)
    assert out == [["ptr_walk", False, "BAD_CONFIG"], ["ptr_walk", False, "BAD_CONFIG"]]


def test_module_watch_describes_loads_and_filters():
    out = _native("module_watch.js", r"""
        const mods = [{name: "libc.so", path: "/apex/com.android.runtime/lib64/bionic/libc.so", base: "0x7000", size: 4096},
                      {name: "libpayload.so", path: "/data/app/x/lib/arm64/libpayload.so", base: "0x9000", size: 8192}];
        const r = [];
        r.push(ctx.describeLoad("android_dlopen_ext", "/data/app/x/lib/arm64/libpayload.so", 2, "0xabc", mods));
        r.push(ctx.describeLoad("dlopen", "libpayload.so", 2, "0xabc", mods));        // soname, loaded before
        r.push(ctx.describeLoad("dlopen", "/data/local/tmp/libmissing.so", 2, null, mods));
        onConfig({payload: {SKIP_SYSTEM: "true"}});
        r.push(ctx.describeLoad("dlopen", "/apex/com.android.runtime/lib64/bionic/libc.so", 2, "0x1", mods));
        onConfig({payload: {FILTER: "pay"}});
        r.push(ctx.describeLoad("dlopen", "/data/app/x/lib/arm64/libother.so", 2, "0x2", mods));
        return r;
    """)
    assert out[0] == {"type": "module_watch", "event": "load", "api": "android_dlopen_ext",
                      "path": "/data/app/x/lib/arm64/libpayload.so", "flags": 2, "handle": "0xabc", "ok": True,
                      "first": True, "module": {"name": "libpayload.so", "path": "/data/app/x/lib/arm64/libpayload.so",
                                                "base": "0x9000", "size": 8192}}
    assert out[1]["first"] is True and out[1]["module"]["name"] == "libpayload.so"
    assert out[2]["ok"] is False and "module" not in out[2]
    assert out[3] is None and out[4] is None


_MODULE_WATCH_INSTALL = r"""
const vm = require("vm"), fs = require("fs");
const sent = [], attached = {};
function ptr(v) { return {v, isNull: () => v === 0, toInt32: () => v, readCString: () => v === 0 ? null : "/data/app/x/lib/arm64/libnew.so", toString: () => "0x" + v.toString(16)}; }
const EXPORTS = EXPORTS_JSON;
const ctx = {
    send: (m) => sent.push(m), recv: () => {}, String, JSON,
    Process: {pointerSize: 8,
              findModuleByName: (n) => EXPORTS[n] ? {findExportByName: (e) => EXPORTS[n][e] || null} : null,
              enumerateModules: () => [{name: "libnew.so", path: "/data/app/x/lib/arm64/libnew.so", base: "0x5000", size: 64}]},
    Module: {findGlobalExportByName: (e) => (EXPORTS.global || {})[e] || null},
    Interceptor: {attach: (addr, cb) => { attached[addr] = cb; }},
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
const self = {};
const ext = attached.LOADER_EXT || attached.EXT;
ext.onEnter.call(self, [ptr(1), ptr(2), ptr(0), ptr(0x1234)]);
ext.onLeave.call(self, ptr(0xabc));
process.stdout.write(JSON.stringify({sent, attached: Object.keys(attached).sort()}));
"""


def _module_watch_install(exports: dict) -> dict:
    out = subprocess.run([NODE, "-e", _MODULE_WATCH_INSTALL.replace("EXPORTS_JSON", json.dumps(exports)), "--",
                          str(SRC.parent / "module_watch.js")], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_module_watch_hooks_the_linker_entry_points_not_libdl():
    # A hook on libdl's dlopen replaces its return address, which the linker uses to pick the caller's
    # namespace: on the Android 16 emulator the EGL driver then failed to load and RenderThread aborted.
    out = _module_watch_install({
        "linker64": {"__loader_dlopen": "LOADER", "__loader_android_dlopen_ext": "LOADER_EXT"},
        "libdl.so": {"dlopen": "DL", "android_dlopen_ext": "EXT"},
    })
    assert out["attached"] == ["LOADER", "LOADER_EXT"]
    sent = out["sent"]
    assert sent[0] == {"type": "module_watch", "event": "installed",
                       "hooked": ["__loader_dlopen", "__loader_android_dlopen_ext"], "failed": []}
    assert sent[1]["api"] == "android_dlopen_ext" and sent[1]["handle"] == "0xabc" and sent[1]["flags"] == 2
    assert sent[1]["module"] == {"name": "libnew.so", "path": "/data/app/x/lib/arm64/libnew.so", "base": "0x5000", "size": 64}


def test_module_watch_falls_back_to_libdl_without_the_linker_pair():
    # before Android 8 the linker exports no __loader_ functions; one of the pair alone is not enough
    out = _module_watch_install({
        "linker64": {"__loader_dlopen": "LOADER"},
        "libdl.so": {"dlopen": "DL"},
        "global": {"android_dlopen_ext": "EXT"},
    })
    assert out["attached"] == ["DL", "EXT"]
    assert out["sent"][0]["hooked"] == ["dlopen", "android_dlopen_ext"]
    assert out["sent"][1]["api"] == "android_dlopen_ext" and out["sent"][1]["ok"] is True


def test_detect_probe_observes_without_changing_results():
    result = _run("detect_probe.js", r"""
        h.classes["android.os.Debug"].methods.isDebuggerConnected.orig = () => true;
        h.classes["android.provider.Settings$Secure"].methods.getString.orig = (cr, key) => "a1b2c3";
        h.classes["java.lang.ProcessBuilder"].methods.start.orig = () => "proc";
        const cmd = ["su", "-c", "id"];
        h.ctx.Java._method("java.lang.ProcessBuilder", "command").orig = () => ({size: () => cmd.length, get: (i) => cmd[i]});
        const Debug = h.ctx.Java.use("android.os.Debug");
        const Secure = h.ctx.Java.use("android.provider.Settings$Secure");
        const Builder = h.ctx.Java.use("java.lang.ProcessBuilder");
        const r1 = Debug.isDebuggerConnected();
        const r2 = Secure.getString({resolver: 1}, "android_id");
        const r3 = Builder.start();
        return {returned: [r1, r2, r3], sent: h.sent, fatal: h.fatal};
    """)
    assert result["returned"] == [True, "a1b2c3", "proc"]
    installed = result["sent"][0]
    assert installed["event"] == "installed" and installed["families"] == ["debug", "root", "signature", "fingerprint"]
    assert "java.io.File.exists" not in installed["hooked"] and installed["failed"] == []
    # a hook on Runtime.exec made the target SIGSEGV at its first exec on f982678d
    assert "java.lang.ProcessBuilder.start" in installed["hooked"]
    assert not any("Runtime" in api for api in installed["hooked"])
    hits = [s for s in result["sent"] if s["event"] == "hit"]
    assert [(s["api"], s.get("ret"), s["args"]) for s in hits] == [
        ("android.os.Debug.isDebuggerConnected", True, []),
        ("android.provider.Settings$Secure.getString", "a1b2c3", ["android_id"]),
        ("java.lang.ProcessBuilder.start", None, ["su -c id"]),
    ]
    assert result["fatal"] == []


def test_detect_probe_caps_hits_and_switches_families():
    result = _run("detect_probe.js", r"""
        h.config({MAX_HITS: "2", STACK: "false"});
        h.classes["android.os.Debug"].methods.waitingForDebugger.orig = () => false;
        const Debug = h.ctx.Java.use("android.os.Debug");
        for (let i = 0; i < 5; i++) Debug.waitingForDebugger();
        h.config({SUMMARY: 1});
        h.config({FAMILIES: "file, bogus"});
        const fileImpl = h.classes["java.io.File"].methods.exists.impl !== null;
        const debugImpl = h.classes["android.os.Debug"].methods.waitingForDebugger.impl;
        return {sent: h.sent, fileImpl, debugImpl};
    """)
    hits = [s for s in result["sent"] if s["event"] == "hit"]
    assert len(hits) == 2 and all("stack" not in s for s in hits)
    summary = next(s for s in result["sent"] if s["event"] == "summary")
    assert summary["counts"]["android.os.Debug.waitingForDebugger"] == 5
    assert summary["suppressed"]["android.os.Debug.waitingForDebugger"] == 3
    last = [s for s in result["sent"] if s["event"] == "installed"][-1]
    assert last["families"] == ["file"] and last["hooked"] == ["java.io.File.exists"]
    assert result["fileImpl"] is True and result["debugImpl"] is None


def test_detect_probe_flags_signature_reads_and_lists_missing_classes():
    result = _run("detect_probe.js", r"""
        const use = h.ctx.Java.use;
        h.ctx.Java.use = (name) => { if (name.indexOf("gms") >= 0) throw new Error("ClassNotFoundException: " + name); return use(name); };
        h.config({FAMILIES: ["signature", "adid"], STACK: "false"});
        h.classes["android.app.ApplicationPackageManager"].methods.getPackageInfo.orig = () => "info";
        const pm = use("android.app.ApplicationPackageManager");
        pm.getPackageInfo("com.x", 0x40);
        pm.getPackageInfo("com.x", {getValue: () => 0});
        return h.sent;
    """)
    installed = [s for s in result if s["event"] == "installed"][-1]
    assert installed["failed"][0]["api"].endswith("AdvertisingIdClient.getAdvertisingIdInfo")
    assert "ClassNotFoundException" in installed["failed"][0]["error"]
    hits = [s for s in result if s["event"] == "hit"]
    assert [s["signature_flags"] for s in hits] == [True, False]


def test_detect_probe_reads_stacks_as_one_string_not_an_element_array():
    """Throwable.getStackTrace() through the bridge killed the target at its first hooked call on f982678d."""
    result = _run("detect_probe.js", r"""
        h.ctx.Java._method("java.lang.Throwable", "$new").orig = () => ({getStackTrace: () => { h.fatal.push("getStackTrace"); return []; }});
        h.ctx.Java._method("java.lang.Exception", "$new").orig = () => ({getStackTrace: () => { h.fatal.push("getStackTrace"); return []; }});
        h.ctx.Java._method("android.util.Log", "getStackTraceString").orig = () =>
            "java.lang.Throwable\n\tat android.os.Debug.isDebuggerConnected(Native Method)\n\tat com.x.Guard.check(Guard.java:12)\n";
        h.classes["android.os.Debug"].methods.isDebuggerConnected.orig = () => false;
        h.ctx.Java.use("android.os.Debug").isDebuggerConnected();
        return {hit: h.sent.find((s) => s.event === "hit"), fatal: h.fatal};
    """)
    assert result["fatal"] == []
    assert result["hit"]["stack"] == ["android.os.Debug.isDebuggerConnected(Native Method)", "com.x.Guard.check(Guard.java:12)"]


# ── jni_watch (pure-native, ships as-is) ──────────────────────────────────────

# Read on f982678d (Android 16) on 2026-12-27: each JNIEnv function-table slot the script uses, matched
# to the libart symbol at its address (reports/adh4b-jni-watch-2026-12-27/slot_names.json).
_PHONE_SLOTS = {
    6: "FindClass", 12: "ToReflectedField", 17: "ExceptionClear", 21: "NewGlobalRef", 22: "DeleteGlobalRef",
    23: "DeleteLocalRef", 24: "IsSameObject", 31: "GetObjectClass", 32: "IsInstanceOf", 33: "GetMethodID",
    36: "CallObjectMethodA", 94: "GetFieldID", 95: "GetObjectField", 96: "GetBooleanField", 97: "GetByteField",
    98: "GetCharField", 99: "GetShortField", 100: "GetIntField", 101: "GetLongField", 102: "GetFloatField",
    103: "GetDoubleField", 104: "SetObjectField", 105: "SetBooleanField", 106: "SetByteField", 107: "SetCharField",
    108: "SetShortField", 109: "SetIntField", 110: "SetLongField", 111: "SetFloatField", 112: "SetDoubleField",
    144: "GetStaticFieldID", 145: "GetStaticObjectField", 146: "GetStaticBooleanField", 147: "GetStaticByteField",
    148: "GetStaticCharField", 149: "GetStaticShortField", 150: "GetStaticIntField", 151: "GetStaticLongField",
    152: "GetStaticFloatField", 153: "GetStaticDoubleField", 154: "SetStaticObjectField", 155: "SetStaticBooleanField",
    156: "SetStaticByteField", 157: "SetStaticCharField", 158: "SetStaticShortField", 159: "SetStaticIntField",
    160: "SetStaticLongField", 161: "SetStaticFloatField", 162: "SetStaticDoubleField", 169: "GetStringUTFChars",
    170: "ReleaseStringUTFChars", 215: "RegisterNatives", 228: "ExceptionCheck",
}


def test_jni_watch_slots_are_the_ones_on_the_phone():
    out = _native("jni_watch.js", r"""
        const slots = {};
        ctx.accessorSlots().forEach((s) => { slots[s.slot] = s.name; });
        Object.keys(ctx.SLOT).forEach((name) => { slots[ctx.SLOT[name]] = name; });
        return slots;
    """)
    assert {int(k): v for k, v in out.items()} == _PHONE_SLOTS


def test_jni_watch_keeps_app_callers_only():
    out = _native("jni_watch.js", r"""
        const lib = (name, path) => ({name, path});
        const r = {
            app: ctx.wantedCaller(lib("libapp.so", "/data/app/~~x==/com.x-y/lib/arm64/libapp.so")),
            adopted: ctx.wantedCaller(lib("libapp.so", "/mnt/expand/u/app/com.x/lib/arm64/libapp.so")),
            anon: ctx.wantedCaller(null),
            hwui: ctx.wantedCaller(lib("libhwui.so", "/system/lib64/libhwui.so")),
            boot: ctx.wantedCaller(lib("boot.oat", "/data/misc/apexdata/com.android.art/dalvik-cache/arm64/boot.oat")),
        };
        onConfig({payload: {CALLERS: "all"}});
        r.all = ctx.wantedCaller(lib("libhwui.so", "/system/lib64/libhwui.so"));
        onConfig({payload: {MODULE: "anon"}});
        r.onlyAnon = [ctx.wantedCaller(null), ctx.wantedCaller(lib("libapp.so", "/data/app/x/libapp.so"))];
        onConfig({payload: {MODULE: "libapp"}});
        r.onlyApp = [ctx.wantedCaller(null), ctx.wantedCaller(lib("libapp.so", "/data/app/x/libapp.so"))];
        return r;
    """)
    # boot.oat lives under /data on Android 16 and called SetStaticObjectField in every app
    assert out == {"app": True, "adopted": True, "anon": True, "hwui": False, "boot": False, "all": True,
                   "onlyAnon": [True, False], "onlyApp": [False, True]}


def test_jni_watch_parses_field_strings_and_values():
    out = _native("jni_watch.js", r"""
        return {
            fields: ["private final java.lang.String java.io.File.path",
                     "public static final int android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE",
                     "public android.content.pm.Signature[] android.content.pm.PackageInfo.signatures",
                     "public long android.view.DisplayEventReceiver$VsyncEventData$FrameTimeline.deadline",
                     "nonsense", null].map(ctx.parseField),
            values: [ctx.primitive("Int", "0xffffffff80000001"), ctx.primitive("Byte", "0x1ff"),
                     ctx.primitive("Short", "0x18000"), ctx.primitive("Char", "0x12340041"),
                     ctx.primitive("Boolean", "0x100"), ctx.primitive("Boolean", "0x101"),
                     ctx.primitive("Long", "0xb400007ff0001000"), ctx.primitive("Int", null), ctx.primitive("Float", "0x1")],
        };
    """)
    assert out["fields"] == [
        {"class": "java.io.File", "name": "path", "type": "java.lang.String"},
        {"class": "android.content.pm.ApplicationInfo", "name": "FLAG_DEBUGGABLE", "type": "int"},
        {"class": "android.content.pm.PackageInfo", "name": "signatures", "type": "android.content.pm.Signature[]"},
        {"class": "android.view.DisplayEventReceiver$VsyncEventData$FrameTimeline", "name": "deadline", "type": "long"},
        {"class": None, "name": None, "type": None},
        {"class": None, "name": None, "type": None},
    ]
    # expected values from ctypes: c_int32(0xffffffff80000001), c_int8(0x1ff), c_int16(0x18000), c_int64(0xb400007ff0001000)
    assert out["values"] == [-2147483647, -1, -32768, 0x41, False, True, "-5476376597395140608", None, None]


def test_jni_watch_digest_counts_and_holds_unnamed_fields():
    out = _native("jni_watch.js", r"""
        const d = ctx.newDigest();
        const named = ctx.nameField({id: "1"}, "private int a.B.n", null);
        const waiting = {id: "2", named: false, skip: false};
        const info = (meta, fid) => ({accessor: "GetIntField", op: "get", static: false, fid, caller: {module: "libapp.so", offset: "0x10"}, meta});
        ctx.record(d, "k1", info(named, "0x62"), 1);
        ctx.record(d, "k1", info(named, "0x62"), 1);
        ctx.record(d, "k1", info(named, "0x62"), 2);
        ctx.record(d, "k2", info(waiting, "0x82"), 5);
        const first = ctx.flushDigest(d);
        const empty = ctx.flushDigest(d);
        ctx.nameField(waiting, null, "ToReflectedField gave no field");
        const second = ctx.flushDigest(d);
        onConfig({payload: {CLASS: "Other"}});
        ctx.nameField(named, "private int a.B.n", null);       // named again under the new filter
        ctx.record(d, "k1", info(named, "0x62"), 3);
        const filtered = ctx.flushDigest(d);
        ctx.MAX_ENTRIES = 2;
        ctx.record(d, "k3", info(named, "0x99"), 0);
        return {first, empty, second, filtered, dropped: d.dropped};
    """)
    assert out["first"] == {"type": "jni_watch", "event": "fields", "dropped": 0, "entries": [
        {"accessor": "GetIntField", "op": "get", "static": False, "fid": "0x62", "caller": {"module": "libapp.so", "offset": "0x10"},
         "field": "private int a.B.n", "class": "a.B", "name": "n", "type": "int", "count": 3, "first": 1, "last": 2, "changes": 1}]}
    assert out["empty"] is None
    assert out["second"]["entries"][0]["fid"] == "0x82" and out["second"]["entries"][0]["field"] is None
    assert out["second"]["entries"][0]["error"] == "ToReflectedField gave no field" and out["second"]["entries"][0]["count"] == 1
    assert out["filtered"] is None and out["dropped"] == 1


def test_jni_watch_folds_slots_that_share_an_address():
    out = _native("jni_watch.js", r"""
        const addr = {96: "0xa", 97: "0xa"};
        return ctx.groupByAddress(ctx.accessorSlots(), (slot) => addr[slot] || "0x" + slot.toString(16))
            .filter((g) => g.slots.length > 1).map((g) => [g.address, g.slots.map((s) => s.name)]);
    """)
    assert out == [["0xa", ["GetBooleanField", "GetByteField"]]]


def test_jni_watch_finds_a_library_loaded_since_the_last_module_refresh():
    # firefly 2.9.0 on f982678d: liblgchamber.so loaded under 500 ms after a refresh, and its calls came out
    # as code in no module (reports/adh4b-jni-watch-2026-12-27/ff_app_*.json)
    out = _native("jni_watch.js", r"""
        const known = [], loaded = [];
        const inside = (a, m) => a >= m.base && a < m.base + m.size;
        ctx.modules = {find: (a) => known.find((m) => inside(a, m)) || null,
                       update: () => { refreshes++; known.splice(0, known.length, ...loaded); }};
        let refreshes = 0;
        const ranges = [{base: 0x50000000, size: 0x1000, file: {path: "/data/app/x/lib/arm64/liblgchamber.so"}},
                        {base: 0x60000000, size: 0x1000}];
        ctx.Process = {findRangeByAddress: (a) => ranges.find((r) => inside(a, r)) || null};
        ctx.lastUpdate = Date.now();
        loaded.push({name: "liblgchamber.so", base: 0x50000000, size: 0x1000});
        const lib = ctx.moduleAt(0x50000100);
        const anon = [ctx.moduleAt(0x60000100), ctx.moduleAt(0x60000200)];
        ctx.lastUpdate = Date.now();
        known.length = 0;                          // the library again, gone from the map: no second forced refresh
        const again = ctx.moduleAt(0x50000200);
        return {lib: lib && lib.name, anon, again, refreshes};
    """)
    assert out == {"lib": "liblgchamber.so", "anon": [None, None], "again": None, "refreshes": 1}


# A fake process for install(): a JNIEnv whose table points at JS functions, two classes whose fields
# share the ID 0x62 (as instance field IDs do on Android 16), an app library, the framework's libhwui,
# the boot image under /data/misc, and code in no module.
_JNI_WATCH_INSTALL = r"""
const vm = require("vm"), fs = require("fs");
const sent = [], attached = {}, timers = [], nfOptions = [];
const mem = new Map();
class P {
    constructor(v) { this.v = BigInt(v); }
    add(n) { return new P(this.v + BigInt(n)); }
    sub(o) { return new P(this.v - (o instanceof P ? o.v : BigInt(o))); }
    isNull() { return this.v === 0n; }
    readPointer() { const x = mem.get(this.v); return x instanceof P ? x : new P(x || 0); }
    writePointer(p) { mem.set(this.v, p); return this; }
    readS32() { return Number(mem.get(this.v) || 0); }
    readCString() { return mem.get(this.v); }
    readUtf8String() { return mem.get(this.v); }
    toInt32() { return Number(BigInt.asIntN(32, this.v)); }
    toString(r) { return r === 16 ? this.v.toString(16) : "0x" + this.v.toString(16); }
}
let next = 0x900000n;
const alloc = (n) => { const p = new P(next); next += BigInt(n || 8) + 16n; return p; };
const cstring = (s) => { const p = alloc(s.length + 1); mem.set(p.v, s); return p; };
const fns = new Map();
const handles = new Map();
const handle = (target) => { const p = alloc(8); handles.set(p.v, target); return p; };
const target = (p) => handles.get(p.v);
const FIELDS = {"a.b.Holder|0x62": "private int a.b.Holder.count", "a.b.Other|0x62": "public java.lang.String a.b.Other.label"};
const classOf = (t) => t.type === "obj" ? t.cls : t.type === "string" ? "java.lang.String" : t.type === "field" ? "java.lang.reflect.Field" : "java.lang.Class";
const JNI = {
    6: (env, name) => handle({type: "class", name: name.readCString().replace(/\//g, ".")}),
    12: (env, cls, fid) => { const text = FIELDS[target(cls).name + "|" + fid.toString()]; return text ? handle({type: "field", text}) : new P(0); },
    17: () => {}, 21: (env, o) => handle(target(o)), 22: () => {}, 23: () => {},
    24: (env, a, b) => target(a).name === target(b).name ? 1 : 0,
    31: (env, o) => handle({type: "class", name: classOf(target(o))}),
    32: (env, o, cls) => classOf(target(o)) === target(cls).name ? 1 : 0,
    33: (env, cls, name) => new P(name.readCString() === "toString" ? 0x77 : 0x78),
    36: (env, o, mid) => { if (!(mid instanceof P) || (mid.v !== 0x77n && mid.v !== 0x78n)) throw new Error("bad method ID " + mid); const t = target(o); return handle({type: "string", text: t.type === "field" ? t.text : t.name}); },
    169: (env, s) => cstring(target(s).text), 170: () => {}, 228: () => 0,
};
const table = alloc(229 * 8);
for (let slot = 0; slot < 229; slot++) { table.add(slot * 8).writePointer(new P(0x10000 + slot)); if (JNI[slot]) fns.set(BigInt(0x10000 + slot), JNI[slot]); }
const env = alloc(8); env.writePointer(table);
const javaVm = alloc(8), invoke = alloc(8 * 8); javaVm.writePointer(invoke);
invoke.add(6 * 8).writePointer(new P(0x20006));
fns.set(0x20006n, (vmp, envp) => { envp.writePointer(env); return 0; });
fns.set(0x30000n, (vms, n, count) => { vms.writePointer(javaVm); mem.set(count.v, 1); return 0; });
let pid = 4100;
fns.set(0x40000n, (nr) => nr === 172 ? pid : -1);
const MODULES = [
    {name: "libapp.so", path: "/data/app/~~x==/com.x-y/lib/arm64/libapp.so", base: new P(0x50000000), size: 0x100000},
    {name: "libhwui.so", path: "/system/lib64/libhwui.so", base: new P(0x60000000), size: 0x100000},
    {name: "boot.oat", path: "/data/misc/apexdata/com.android.art/dalvik-cache/arm64/boot.oat", base: new P(0x71000000), size: 0x100000},
];
const findModule = (a) => MODULES.find((m) => a.v >= m.base.v && a.v < m.base.v + BigInt(m.size)) || null;
const ctx = {
    send: (m) => sent.push(JSON.parse(JSON.stringify(m))), recv: () => {}, String, JSON, BigInt, Number, Array, Error, Object, Math, Date,
    NULL: new P(0), ptr: (s) => new P(BigInt(s)),
    NativeFunction: function (addr, ret, args, options) {
        nfOptions.push(options || null);
        const f = fns.get(addr.v);
        if (!f) throw new Error("no function at " + addr);
        return (...a) => f(...a);
    },
    Memory: {alloc, allocUtf8String: cstring},
    Process: {pointerSize: 8, arch: "arm64",
              getModuleByName: (n) => ({findExportByName: (e) => e === "JNI_GetCreatedJavaVMs" ? new P(0x30000) : null}),
              findRangeByAddress: (a) => ({base: new P(0x0abc0000)}), findModuleByAddress: findModule},
    Module: {getGlobalExportByName: (n) => n === "syscall" ? new P(0x40000) : null},
    ModuleMap: class { find(a) { return findModule(a); } update() {} },
    Interceptor: {attach: (a, cb) => { attached[a.toString()] = cb; }},
    setInterval: (f) => { timers.push(f); return timers.length; }, clearInterval: () => {},
};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
const obj = (cls) => handle({type: "obj", cls});
const klass = (name) => handle({type: "class", name});
function call(slot, ra, args, ret) {
    const self = {returnAddress: new P(ra), context: {s0: 1.5, d0: 2.25}};
    const cb = attached["0x" + (0x10000 + slot).toString(16)];
    if (cb.onEnter) cb.onEnter.call(self, args);
    if (cb.onLeave) cb.onLeave.call(self, ret === undefined ? new P(0) : ret);
}
const holder = obj("a.b.Holder"), other = obj("a.b.Other");
const fid = new P(0x62);
call(100, 0x50001000, [env, holder, fid], new P(0xffffffff00000007n));         // GetIntField, app
call(100, 0x50001000, [env, holder, fid], new P(8));
call(95, 0x50001100, [env, other, fid], handle({type: "string", text: "hello"})); // same fid, other class
call(100, 0x60001000, [env, holder, fid], new P(9));                             // libhwui: dropped
call(100, 0x71000100, [env, holder, fid], new P(9));                             // boot.oat: dropped
call(109, 0x0abc0040, [env, holder, fid, new P(0xffffffffffffffffn)]);           // SetIntField, no module
pid = 4242;                                                                      // a forked child
call(100, 0x50001000, [env, holder, fid], new P(99));
pid = 4100;
call(94, 0x50002000, [env, klass("a.b.Holder"), cstring("count"), cstring("I")], fid);
const methods = alloc(24);
methods.writePointer(cstring("nativeInit")); methods.add(8).writePointer(cstring("()V")); methods.add(16).writePointer(new P(0x50004000));
call(215, 0x50003000, [env, klass("a.b.Holder"), methods, new P(1)]);
const beforeFlush = sent.length;
timers[0]();
process.stdout.write(JSON.stringify({sent, beforeFlush, hooks: Object.keys(attached).length,
                                     propagate: nfOptions.every((o) => o && o.exceptions === "propagate")}));
"""


def test_jni_watch_names_fields_by_class_and_keeps_java_off_the_hooks():
    out = subprocess.run([NODE, "-e", _JNI_WATCH_INSTALL, "--", str(SRC.parent / "jni_watch.js")],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout)
    sent = result["sent"]
    assert result["hooks"] == 39 and result["propagate"] is True
    assert sent[0]["event"] == "installed" and len(sent[0]["hooked"]) == 39 and sent[0]["failed"] == []
    # nothing but the installed message before the flush: names are worked out there, not in the hooks
    assert result["beforeFlush"] == 1
    assert [s["event"] for s in sent[1:]] == ["field_id", "register", "fields"]
    assert sent[1] == {"type": "jni_watch", "event": "field_id", "static": False, "class": "a.b.Holder", "name": "count",
                       "sig": "I", "caller": {"module": "libapp.so", "offset": "0x2000"}, "ok": True, "fid": "0x62"}
    assert sent[2]["class"] == "a.b.Holder" and sent[2]["methods"] == [
        {"name": "nativeInit", "sig": "()V", "fn": "0x50004000", "module": "libapp.so", "offset": "0x4000"}]
    rows = sent[3]["entries"]
    assert [(r["accessor"], r["field"], r["count"], r["first"], r["last"]) for r in rows] == [
        ("GetIntField", "private int a.b.Holder.count", 2, 7, 8),
        ("GetObjectField", "public java.lang.String a.b.Other.label", 1, "hello", "hello"),
        ("SetIntField", "private int a.b.Holder.count", 1, -1, -1),
    ]
    assert rows[0]["caller"] == {"module": "libapp.so", "offset": "0x1000"} and rows[0]["changes"] == 1
    assert rows[2]["caller"] == {"module": None, "address": "0xabc0040", "range": "0xabc0000"}
