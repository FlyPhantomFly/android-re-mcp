// module_watch.js
// Report every native library the app loads from now on: dlopen and
// android_dlopen_ext (System.loadLibrary ends in the latter), with the handle the
// loader returned and the module's base and size. Inject it before the step that
// loads or decrypts a library, to catch the mapping at its first appearance.
// After AndroidDecryptHub's module_watch (MIT, Copyright (c) 2026 taisuii).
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

function exportOf(name) {
    var libdl = null;
    try { libdl = Process.findModuleByName("libdl.so"); } catch (e) {}
    var addr = libdl ? libdl.findExportByName(name) : null;
    if (!addr && typeof Module.findGlobalExportByName === "function") addr = Module.findGlobalExportByName(name);
    return addr;
}

function install() {
    var hooked = [];
    var failed = [];
    ["dlopen", "android_dlopen_ext"].forEach(function (api) {
        try {
            var addr = exportOf(api);
            if (!addr) throw new Error("export not found");
            Interceptor.attach(addr, {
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
            hooked.push(api);
        } catch (e) {
            failed.push({ api: api, error: String(e) });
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
