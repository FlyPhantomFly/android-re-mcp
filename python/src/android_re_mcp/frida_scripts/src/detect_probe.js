// detect_probe.js
// Observe, without changing anything, the Java calls an app makes to detect a
// debugger, root, a re-signed APK, or to fingerprint the device. Every hooked
// method runs unchanged and returns its real value; the bypass scripts are the
// ones that change answers.
// Families after AndroidDecryptHub's detect_java (MIT, Copyright (c) 2026 taisuii).
//
// Usage: frida -U -f <package> -l detect_probe.js
// Config: {type:'config', FAMILIES:'debug,root,signature,fingerprint', STACK:'true', MAX_HITS:'20', MAX_VALUE:'256'}
//   FAMILIES   debug, root, signature, file, fingerprint, adid; default all but file
//              (File.exists is a hot path) and adid; a config changes the hooked set
//   STACK      'false' leaves out the caller frames
//   MAX_HITS   events sent per API before it is only counted (default 20)
//   MAX_VALUE  truncate long values to this many characters (default 256)
//   SUMMARY    any value: send the per-API counts now
//
// Message contract:
//   {type:'detect_probe', event:'installed', families:[...], hooked:[api...], failed:[{api, error}]}
//   {type:'detect_probe', event:'hit', family, api, args:[...], ret, count, stack?:[frame...]}
//   {type:'detect_probe', event:'summary', counts:{api: n}, suppressed:{api: n}}
// The root family watches ProcessBuilder.start, which every Runtime.exec goes through:
// a hook on Runtime.exec itself made the target SIGSEGV at its first exec on f982678d
// (Android 16, bridge 7.1.0), however it was written.
// AdvertisingIdClient lives in the app's own classes (Google Play services); when it
// is absent it is listed in failed and nothing else changes.

var FAMILIES = ["debug", "root", "signature", "fingerprint"];
var STACK = "true";
var MAX_HITS = 20;
var MAX_VALUE = 256;
var MAX_FRAMES = 8;
var SIGNATURE_FLAGS = 0x40 | 0x08000000; // GET_SIGNATURES | GET_SIGNING_CERTIFICATES

// [family, class, method, what to report]. kind: "value" reports the return value,
// "count" the size of a returned list, "bool" a boolean, "process" the command line.
var PLAN = [
    ["debug", "android.os.Debug", "isDebuggerConnected", "bool"],
    ["debug", "android.os.Debug", "waitingForDebugger", "bool"],
    ["root", "java.lang.ProcessBuilder", "start", "process"],
    ["signature", "android.app.ApplicationPackageManager", "getPackageInfo", "none"],
    ["file", "java.io.File", "exists", "bool"],
    ["fingerprint", "android.provider.Settings$Secure", "getString", "value"],
    ["fingerprint", "android.provider.Settings$System", "getString", "value"],
    ["fingerprint", "android.provider.Settings$Global", "getString", "value"],
    ["fingerprint", "android.telephony.TelephonyManager", "getDeviceId", "value"],
    ["fingerprint", "android.telephony.TelephonyManager", "getImei", "value"],
    ["fingerprint", "android.telephony.TelephonyManager", "getMeid", "value"],
    ["fingerprint", "android.telephony.TelephonyManager", "getSubscriberId", "value"],
    ["fingerprint", "android.telephony.TelephonyManager", "getSimSerialNumber", "value"],
    ["fingerprint", "android.telephony.TelephonyManager", "getLine1Number", "value"],
    ["fingerprint", "android.net.wifi.WifiInfo", "getMacAddress", "value"],
    ["fingerprint", "java.net.NetworkInterface", "getHardwareAddress", "bytes"],
    ["fingerprint", "android.app.ApplicationPackageManager", "getInstalledPackages", "count"],
    ["fingerprint", "android.app.ApplicationPackageManager", "getInstalledApplications", "count"],
    ["fingerprint", "android.hardware.SensorManager", "getSensorList", "count"],
    ["adid", "com.google.android.gms.ads.identifier.AdvertisingIdClient", "getAdvertisingIdInfo", "none"],
];

var counts = {};
var suppressed = {};
var installed = {}; // api -> [overload, ...]

function _cap(v) {
    if (v === null || v === undefined) return null;
    try {
        var s = String(v);
        return s.length > MAX_VALUE ? s.slice(0, MAX_VALUE) + "…(" + s.length + " chars)" : s;
    } catch (e) {
        return "<unprintable>";
    }
}

function _hexBytes(arr) {
    if (arr === null || arr === undefined) return null;
    var out = [];
    for (var i = 0; i < arr.length; i++) out.push(("0" + (arr[i] & 0xff).toString(16)).slice(-2));
    return out.join(":");
}

function _flagsOf(v) {
    if (v === null || v === undefined) return null;
    if (typeof v === "number") return v;
    try { return Number(v.getValue()); } catch (e) {} // PackageManager.PackageInfoFlags (Android 13+)
    try { return Number(v); } catch (e) {}
    return null;
}

// The caller's frames as text. Throwable.getStackTrace() and Thread.getStackTrace() hand a
// StackTraceElement[] through the bridge, and that killed the target on f982678d (Android 16,
// bridge 7.1.0) at the first hooked call; Log.getStackTraceString returns one string and is safe.
function framesOf(text) {
    var frames = [];
    var lines = String(text).split("\n");
    for (var i = 1; i < lines.length && frames.length < MAX_FRAMES; i++) {
        var line = lines[i].trim();
        if (line.indexOf("at ") === 0) frames.push(line.slice(3));
    }
    return frames;
}

function _stack() {
    if (STACK !== "true") return undefined;
    try {
        var Log = Java.use("android.util.Log");
        return framesOf(Log.getStackTraceString(Java.use("java.lang.Throwable").$new()));
    } catch (e) {
        return undefined;
    }
}

// What the call was about, from its arguments.
function describeArgs(api, args) {
    var out = [];
    for (var i = 0; i < args.length; i++) {
        var a = args[i];
        if (api.indexOf("Settings$") >= 0 && i === 0) continue; // the ContentResolver
        out.push(typeof a === "number" || typeof a === "boolean" ? a : _cap(a));
    }
    return out;
}

// A ProcessBuilder's command line, read through List.size/get.
function commandOf(builder) {
    var parts = [];
    var cmd = builder.command();
    for (var i = 0; i < cmd.size(); i++) parts.push(String(cmd.get(i)));
    return _cap(parts.join(" "));
}

function describeRet(kind, ret) {
    if (kind === "none" || kind === "process") return undefined;
    if (ret === null || ret === undefined) return null;
    if (kind === "bool") return !!ret;
    if (kind === "count") {
        try { return { count: ret.size() }; } catch (e) { return null; }
    }
    if (kind === "bytes") return _hexBytes(ret);
    return _cap(ret);
}

// The message for one call, or null once MAX_HITS events went out for this API.
function hit(family, api, kind, args, ret) {
    counts[api] = (counts[api] || 0) + 1;
    if (counts[api] > MAX_HITS) {
        suppressed[api] = (suppressed[api] || 0) + 1;
        return null;
    }
    var event = { type: "detect_probe", event: "hit", family: family, api: api, args: describeArgs(api, args), count: counts[api] };
    var r = describeRet(kind, ret);
    if (r !== undefined) event.ret = r;
    if (api === "android.app.ApplicationPackageManager.getPackageInfo") {
        var flags = _flagsOf(args[1]);
        event.signature_flags = flags !== null && (flags & SIGNATURE_FLAGS) !== 0;
    }
    var stack = _stack();
    if (stack) event.stack = stack;
    return event;
}

function hookOne(family, cls, method, kind) {
    var api = cls + "." + method;
    var target = Java.use(cls)[method];
    if (!target || !target.overloads || target.overloads.length === 0) throw new Error("no such method");
    var done = [];
    target.overloads.forEach(function (overload) {
        overload.implementation = function () {
            var ret = overload.apply(this, arguments);
            try {
                var args = kind === "process" ? [commandOf(this)] : Array.prototype.slice.call(arguments);
                var event = hit(family, api, kind, args, ret);
                if (event) send(event);
            } catch (e) {}
            return ret;
        };
        done.push(overload);
    });
    installed[api] = done;
}

function unhookOne(api) {
    (installed[api] || []).forEach(function (overload) {
        try { overload.implementation = null; } catch (e) {}
    });
    delete installed[api];
}

// Hook the families asked for and release the rest.
function apply(families) {
    var hooked = [];
    var failed = [];
    PLAN.forEach(function (row) {
        var api = row[1] + "." + row[2];
        var on = families.indexOf(row[0]) >= 0;
        if (!on) {
            if (installed[api]) unhookOne(api);
            return;
        }
        if (installed[api]) {
            hooked.push(api);
            return;
        }
        try {
            hookOne(row[0], row[1], row[2], row[3]);
            hooked.push(api);
        } catch (e) {
            failed.push({ api: api, error: String(e) });
        }
    });
    send({ type: "detect_probe", event: "installed", families: families.slice(), hooked: hooked, failed: failed });
}

function parseFamilies(v) {
    var list = Array.isArray(v) ? v : String(v).split(",");
    var known = ["debug", "root", "signature", "file", "fingerprint", "adid"];
    return list.map(function (s) { return String(s).trim().toLowerCase(); })
        .filter(function (s, i, all) { return known.indexOf(s) >= 0 && all.indexOf(s) === i; });
}

Java.perform(function () {
    apply(FAMILIES);
});

function _onConfig(message) {
    var c = (message && (message.payload || message.args)) || message || {};
    if (c.STACK !== undefined) STACK = String(c.STACK);
    if (c.MAX_HITS !== undefined && parseInt(c.MAX_HITS, 10) >= 0) MAX_HITS = parseInt(c.MAX_HITS, 10);
    if (c.MAX_VALUE !== undefined && parseInt(c.MAX_VALUE, 10) >= 0) MAX_VALUE = parseInt(c.MAX_VALUE, 10);
    var fam = c.FAMILIES !== undefined ? c.FAMILIES : c.families;
    if (fam !== undefined && fam !== null) {
        FAMILIES = parseFamilies(fam);
        Java.perform(function () { apply(FAMILIES); });
    }
    if (c.SUMMARY !== undefined) send({ type: "detect_probe", event: "summary", counts: counts, suppressed: suppressed });
    recv("config", _onConfig);
}
recv("config", _onConfig);
