// module_watch.js
// Report every native library the app loads from now on: dlopen and
// android_dlopen_ext (System.loadLibrary ends in the latter), with the handle the
// loader returned and the module's base and size. Inject it before the step that
// loads or decrypts a library, to catch the mapping at its first appearance.
// After AndroidDecryptHub's module_watch (MIT, Copyright (c) 2026 taisuii).
//
// The hooks sit on the linker's __loader_dlopen and __loader_android_dlopen_ext, which libdl's
// dlopen and android_dlopen_ext call with their caller's address as an argument. A hook on the
// libdl functions themselves would replace their return address with Frida's trampoline, and the
// linker picks the namespace a library loads in from that address: on the Android 16 emulator
// the graphics driver then failed to load (EGL_NOT_INITIALIZED) and RenderThread aborted the app.
// The libdl functions are hooked only when the linker does not export the __loader_ pair (before
// Android 8); hooked names the functions in use.
//
// Pure-native: ships as-is, no frida-java-bridge.
//
// Config: {type:'config', SKIP_SYSTEM:'false', FILTER:''}
//   SKIP_SYSTEM  'true' drops loads from /system, /apex, /vendor and /product
//   FILTER       only report paths containing this text
//
// Message contract:
//   {type:'module_watch', event:'installed', hooked:[...], failed:[{api, error}]}
//   {type:'module_watch', event:'load', api, path, flags, handle, ok, first, module?:{name, path, base, size}}
// first is false when the same path was reported before (dlopen of a loaded
// library returns the old handle and maps nothing new); ok is false when the
// loader returned NULL.

var SKIP_SYSTEM = "false";
var FILTER = "";
var SYSTEM_PREFIXES = ["/system/", "/apex/", "/vendor/", "/product/", "/system_ext/"];
var seen = {};

function wanted(path) {
    if (path === null) return FILTER === "";
    if (FILTER !== "" && path.indexOf(FILTER) < 0) return false;
    if (SKIP_SYSTEM === "true") {
        for (var i = 0; i < SYSTEM_PREFIXES.length; i++) if (path.indexOf(SYSTEM_PREFIXES[i]) === 0) return false;
    }
    return true;
}

// The loaded module for a path dlopen was given: a full path, or a bare soname.
function moduleFor(path, modules) {
    if (path === null) return null;
    var base = path.slice(path.lastIndexOf("/") + 1);
    var byName = null;
    for (var i = 0; i < modules.length; i++) {
        var m = modules[i];
        if (m.path === path) return m;
        if (byName === null && m.name === base) byName = m;
    }
    return byName;
}

// One load as a message, or null when it is filtered out.
function describeLoad(api, path, flags, handle, modules) {
    if (!wanted(path)) return null;
    var ok = handle !== null && handle !== "0x0";
    var event = { type: "module_watch", event: "load", api: api, path: path, flags: flags, handle: handle, ok: ok,
                  first: !(path in seen) };
    if (path !== null) seen[path] = true;
    if (ok) {
        var m = moduleFor(path, modules);
        if (m) event.module = { name: m.name, path: m.path, base: String(m.base), size: m.size };
    }
    return event;
}

function exportIn(moduleName, name) {
    var m = null;
    try { m = Process.findModuleByName(moduleName); } catch (e) {}
    var addr = m ? m.findExportByName(name) : null;
    if (!addr && moduleName === "libdl.so" && typeof Module.findGlobalExportByName === "function") addr = Module.findGlobalExportByName(name);
    return addr;
}

// [{api, symbol, addr}] for dlopen and android_dlopen_ext: the linker's entry points when it has
// them, else libdl's exports.
function hookTargets(find) {
    var linker = Process.pointerSize === 8 ? "linker64" : "linker";
    var pairs = [["dlopen", "__loader_dlopen"], ["android_dlopen_ext", "__loader_android_dlopen_ext"]];
    var inner = pairs.map(function (p) { return { api: p[0], symbol: p[1], addr: find(linker, p[1]) }; });
    if (inner.every(function (t) { return t.addr; })) return inner;
    return pairs.map(function (p) { return { api: p[0], symbol: p[0], addr: find("libdl.so", p[0]) }; });
}

function install() {
    var hooked = [];
    var failed = [];
    hookTargets(exportIn).forEach(function (t) {
        var api = t.api;
        try {
            if (!t.addr) throw new Error("export not found");
            Interceptor.attach(t.addr, {
                onEnter: function (args) {
                    this.path = args[0].isNull() ? null : args[0].readCString();
                    this.flags = args[1].toInt32();
                },
                onLeave: function (retval) {
                    try {
                        var handle = retval.isNull() ? null : String(retval);
                        var event = describeLoad(api, this.path, this.flags, handle,
                                                 handle === null ? [] : Process.enumerateModules());
                        if (event) send(event);
                    } catch (e) {}
                },
            });
            hooked.push(t.symbol);
        } catch (e) {
            failed.push({ api: t.symbol, error: String(e) });
        }
    });
    send({ type: "module_watch", event: "installed", hooked: hooked, failed: failed });
}

function _onConfig(message) {
    var c = (message && (message.payload || message.args)) || message || {};
    var skip = c.SKIP_SYSTEM !== undefined ? c.SKIP_SYSTEM : c.skip_system;
    if (skip !== undefined) SKIP_SYSTEM = String(skip);
    var filter = c.FILTER !== undefined ? c.FILTER : c.filter;
    if (filter !== undefined && filter !== null) FILTER = String(filter);
    recv("config", _onConfig);
}
recv("config", _onConfig);
if (typeof Interceptor !== "undefined") install();
