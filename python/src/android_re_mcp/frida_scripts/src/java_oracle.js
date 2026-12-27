// java_oracle.js
// Internal agent of the oracle and java_inspect tools (not in the script catalogue): calls one Java
// method with JSON arguments, or inspects a class or a static object, and answers JSON.
// The call protocol follows AndroidDecryptHub's detached java_call (MIT, Copyright (c) 2026 taisuii).
//
// RPC exports (the host calls them through script.exports_sync):
//   ping()            -> {ok, android}
//   call(spec)        -> {ok, callId, detached}
//   result(callId)    -> {state:'running'|'done'|'failed'|'unknown', result?, error?, elapsedMs}
//   inspect(spec)     -> {ok, ...} | {ok:false, error}
// call spec: {className, method, params:'int,byte[]' (the overload; needed when there are several),
//   field:'' (static field of className holding the receiver; empty = static method), args:[...], detach}
// inspect spec: {action:'enum'|'get'|'set', className, field, target_field, value}
//   (java_inspect's invoke goes through call with params '' so it runs detached too)
//
// Argument JSON: numbers, strings, booleans, null; byte[] as {"$bytesHex":"0a0b"}, {"$bytes":[1,2]} or a
// number array; other arrays as JSON arrays; java.lang.Object and Object[] elements become String,
// Boolean, Integer (int32), Long (other safe integers) or Double, or name the type with {"$int":n},
// {"$long":n}, {"$short":n}, {"$byte":n}, {"$char":"c"}, {"$float":x}, {"$double":x}, {"$bool":b},
// {"$string":"s"}. Any other class parameter takes null only.
//
// Everything goes through java.lang.reflect: arrays are made with reflect.Array, calls with
// Method.invoke (declared to return Object) and results are walked with reflect.Array. An object array
// converted by frida-java-bridge 7.1.0 itself (an Object[] argument, a String[] return, registerClass's
// Class[]) killed the target on f982678d (Android 16, KernelSU, Vector/NeoZygisk), while a stock
// Android 16 emulator was fine; the reflection path works on both.
//
// A detached call runs on its own android.os.HandlerThread named android-re-mcp-oracle-<id>: a hook on
// HandlerThread.onLooperPrepared (an empty method) runs the call there and quits the looper, and leaves
// every other HandlerThread alone. A method that blocks parks that thread; the host can time out and
// keep calling. If the thread cannot start, the call runs inline (detached:false).
//
// Results are bounded: strings to MAX_STRING characters, arrays to MAX_ITEMS elements, byte arrays to
// MAX_BYTES bytes, nesting to MAX_DEPTH; each cut is flagged (truncated: true, length).

var MAX_STRING = 4096;
var MAX_ITEMS = 256;
var MAX_BYTES = 65536;
var MAX_DEPTH = 4;
var MAX_CALLS_KEPT = 64;
var MAX_MEMBERS = 512;

var PRIMS = { "int": "java.lang.Integer", "long": "java.lang.Long", "short": "java.lang.Short",
              "byte": "java.lang.Byte", "char": "java.lang.Character", "boolean": "java.lang.Boolean",
              "float": "java.lang.Float", "double": "java.lang.Double" };
var BOXES = {};
Object.keys(PRIMS).forEach(function (p) { BOXES[PRIMS[p]] = p; });
var WRAPPERS = {
    "$int": "int", "$long": "long", "$short": "short", "$byte": "byte", "$char": "char",
    "$float": "float", "$double": "double", "$bool": "boolean", "$string": "string",
};

// ── type names (pure) ─────────────────────────────────────────────────────

// "byte[]", "[B", "java.lang.String[]", "[Ljava.lang.String;" -> {base, dims}
function parseType(t) {
    t = String(t).trim();
    var dims = 0;
    while (t.slice(-2) === "[]") { dims++; t = t.slice(0, -2).trim(); }
    if (t.charAt(0) === "[") {
        while (t.charAt(0) === "[") { dims++; t = t.slice(1); }
        var codes = { I: "int", J: "long", S: "short", B: "byte", C: "char", Z: "boolean", F: "float", D: "double" };
        if (codes[t]) t = codes[t];
        else if (t.charAt(0) === "L" && t.slice(-1) === ";") t = t.slice(1, -1);
    }
    return { base: t, dims: dims };
}

function typeName(t) {
    var p = typeof t === "string" ? parseType(t) : t;
    var s = p.base;
    for (var i = 0; i < p.dims; i++) s += "[]";
    return s;
}

function sameType(a, b) {
    return typeName(a) === typeName(b);
}

function splitParams(params) {
    if (params === undefined || params === null) return null;
    var p = String(params).trim();
    if (p === "") return [];
    return p.split(",").map(function (s) { return typeName(s.trim()); });
}

// ── argument plans (pure) ─────────────────────────────────────────────────
// plan(type, json) describes the Java value to build; the Frida glue builds it.
//   {k:'null'} {k:'string', v} {k:'box', p:<primitive>, v} {k:'bytes', hex}
//   {k:'parray', p:<primitive>, items:[v]} {k:'oarray', elem:<type name>, items:[plan]}

function checkInt(v, lo, hi, what) {
    if (typeof v === "string" && /^-?[0-9]+$/.test(v.trim())) v = Number(v);
    if (typeof v !== "number" || !Number.isInteger(v) || v < lo || v > hi) throw new Error("expected " + what + ", got " + JSON.stringify(v));
    return v;
}

function primValue(p, v) {
    switch (p) {
        case "int": return checkInt(v, -2147483648, 2147483647, "int");
        case "short": return checkInt(v, -32768, 32767, "short");
        case "byte": return checkInt(v, -128, 255, "byte") << 24 >> 24;
        case "long": return checkInt(v, -Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER, "long (a safe integer)");
        case "char":
            if (typeof v === "string" && v.length === 1) return v;
            return String.fromCharCode(checkInt(v, 0, 65535, "char"));
        case "boolean":
            if (typeof v !== "boolean") throw new Error("expected boolean, got " + JSON.stringify(v));
            return v;
        case "float": case "double":
            if (typeof v !== "number") throw new Error("expected " + p + ", got " + JSON.stringify(v));
            return v;
    }
    throw new Error("not a primitive: " + p);
}

function hexOfByteList(list) {
    var out = "";
    for (var i = 0; i < list.length; i++) out += ("0" + (list[i] & 0xff).toString(16)).slice(-2);
    return out;
}

function cleanHex(hex) {
    var h = String(hex).replace(/[\s:]/g, "").toLowerCase();
    if (h.length % 2 !== 0 || /[^0-9a-f]/.test(h)) throw new Error("bad $bytesHex: " + JSON.stringify(hex));
    return h;
}

function wrapperKey(v) {
    if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
    var keys = Object.keys(v);
    if (keys.length !== 1) return null;
    return WRAPPERS[keys[0]] || keys[0] === "$bytesHex" || keys[0] === "$bytes" ? keys[0] : null;
}

function plan(type, v) {
    var t = parseType(type);
    if (t.dims === 0 && PRIMS[t.base]) {
        var w0 = wrapperKey(v);
        return { k: "box", p: t.base, v: primValue(t.base, w0 && w0 !== "$bytesHex" && w0 !== "$bytes" ? v[w0] : v) };
    }
    if (v === null || v === undefined) return { k: "null" };
    if (t.dims === 1 && t.base === "byte") {
        var w = wrapperKey(v);
        if (w === "$bytesHex") return { k: "bytes", hex: cleanHex(v.$bytesHex) };
        var list = w === "$bytes" ? v.$bytes : v;
        if (!Array.isArray(list)) throw new Error("byte[] takes {\"$bytesHex\":...}, {\"$bytes\":[...]} or a number array");
        return { k: "bytes", hex: hexOfByteList(list.map(function (b) { return primValue("byte", b); })) };
    }
    if (t.dims > 0) {
        if (!Array.isArray(v)) throw new Error("expected an array for " + typeName(t));
        var elem = typeName({ base: t.base, dims: t.dims - 1 });
        if (t.dims === 1 && PRIMS[t.base]) return { k: "parray", p: t.base, items: v.map(function (x) { return primValue(t.base, x); }) };
        return { k: "oarray", elem: elem, items: v.map(function (x) { return plan(elem, x); }) };
    }
    if (t.base === "java.lang.String" || t.base === "java.lang.CharSequence") {
        if (typeof v === "string") return { k: "string", v: v };
        if (wrapperKey(v) === "$string") return { k: "string", v: String(v.$string) };
        throw new Error("expected a string for " + t.base + ", got " + JSON.stringify(v));
    }
    if (BOXES[t.base]) {
        var wk = wrapperKey(v);
        return { k: "box", p: BOXES[t.base], v: primValue(BOXES[t.base], wk ? v[wk] : v) };
    }
    if (t.base === "java.lang.Object" || t.base === "java.io.Serializable") return planObject(v);
    throw new Error("parameter type " + t.base + " takes null only");
}

// A JSON value as a java.lang.Object.
function planObject(v) {
    if (v === null || v === undefined) return { k: "null" };
    var w = wrapperKey(v);
    if (w === "$bytesHex" || w === "$bytes") return plan("byte[]", v);
    if (w === "$string") return { k: "string", v: String(v.$string) };
    if (w) return { k: "box", p: WRAPPERS[w], v: primValue(WRAPPERS[w], v[w]) };
    if (typeof v === "string") return { k: "string", v: v };
    if (typeof v === "boolean") return { k: "box", p: "boolean", v: v };
    if (typeof v === "number") {
        if (Number.isInteger(v) && v >= -2147483648 && v <= 2147483647) return { k: "box", p: "int", v: v };
        if (Number.isSafeInteger(v)) return { k: "box", p: "long", v: v };
        return { k: "box", p: "double", v: v };
    }
    if (Array.isArray(v)) return { k: "oarray", elem: "java.lang.Object", items: v.map(planObject) };
    throw new Error("cannot pass " + JSON.stringify(v) + " as an Object");
}

// ── result rendering (pure, given accessors) ──────────────────────────────
// R: {className(o), length(arr), item(arr, i) -> object, bytesHex(arr, n), str(o)}

function capString(s) {
    s = String(s);
    return s.length > MAX_STRING ? { value: s.slice(0, MAX_STRING), truncated: true, length: s.length } : s;
}

function unboxText(cls, s) {
    switch (BOXES[cls]) {
        case "int": case "short": case "byte": return Number(s);
        case "long": { var n = Number(s); return Number.isSafeInteger(n) ? n : s; }
        case "boolean": return s === "true";
        case "float": case "double": { var f = Number(s); return isFinite(f) ? f : s; }
        case "char": return s;
    }
    return undefined;
}

function render(o, R, depth) {
    if (o === null || o === undefined) return null;
    var cls = R.className(o);
    if (cls.charAt(0) === "[") {
        var n = R.length(o);
        if (cls === "[B") {
            var take = Math.min(n, MAX_BYTES);
            var out = { $bytesHex: take > 0 ? R.bytesHex(o, take) : "", length: n };
            if (take < n) out.truncated = true;
            return out;
        }
        if (depth >= MAX_DEPTH) return { $class: typeName(cls), length: n, truncated: true };
        var keep = Math.min(n, MAX_ITEMS);
        var items = [];
        for (var i = 0; i < keep; i++) items.push(render(R.item(o, i), R, depth + 1));
        return keep < n ? { items: items, length: n, truncated: true } : items;
    }
    if (cls === "java.lang.String") return capString(R.str(o));
    if (BOXES[cls]) return unboxText(cls, R.str(o));
    var shown = { $class: cls };
    try { shown.toString = capString(R.str(o)); } catch (e) { shown.toString = null; }
    return shown;
}

function errorText(e) {
    var s = String(e && e.message !== undefined ? e.message : e);
    return s.replace(/^Error: /, "");
}

// ── Frida glue: reflection ────────────────────────────────────────────────

var classCache = {};
var loaderCache = {};
var methodCache = {};

function use(name) { return Java.use(name); }
function RA() { return use("java.lang.reflect.Array"); }

// A JS array the bridge passes through untouched: toJni returns $w.$h for it.
function asArg(wrapper) {
    var fake = [];
    fake.$w = wrapper;
    return fake;
}

function objectArray(componentClass, objects) {
    var a = RA().newInstance(componentClass, objects.length);
    for (var i = 0; i < objects.length; i++) RA().set(a, i, objects[i]);
    return a;
}

// A class wrapper from the default loader, or from the first other live loader that has the class.
function useClass(name) {
    try {
        return { cls: use(name), loader: "default" };
    } catch (e) {
        var loader = loaderCache[name];
        if (!loader) {
            Java.enumerateClassLoadersSync().some(function (l) {
                try { l.loadClass(name); loader = l; return true; } catch (e2) { return false; }
            });
            if (!loader) throw new Error("class not found in any loader: " + name);
            loaderCache[name] = loader;
        }
        return { cls: Java.ClassFactory.get(loader).use(name), loader: String(loader.$className || "loader") };
    }
}

// The bridge's wrapper for a java.lang.Class, through the loader that defined it.
function wrapperFor(k) {
    var name = String(k.getName());
    var loader = k.getClassLoader();
    return loader === null ? use(name) : Java.ClassFactory.get(loader).use(name);
}

// java.lang.Class for a type name.
function classOf(type) {
    var t = parseType(type);
    var key = typeName(t);
    if (classCache[key]) return classCache[key];
    var k;
    if (t.dims === 0 && PRIMS[t.base]) k = use(PRIMS[t.base]).TYPE.value;
    else if (t.dims > 0) k = RA().newInstance(classOf(typeName({ base: t.base, dims: t.dims - 1 })), 0).getClass();
    else k = useClass(t.base).cls.class;
    classCache[key] = k;
    return k;
}

function box(p, v) {
    if (p === "char") return use("java.lang.Character").valueOf.overload("char").call(use("java.lang.Character"), v);
    return use(PRIMS[p]).valueOf.overload(p).call(use(PRIMS[p]), v);
}

// android.util.Base64.decode/encodeToString as reflective Methods: they move a byte[] as one object.
function base64Method(name) {
    if (methodCache[name]) return methodCache[name];
    var types = name === "decode" ? [use("java.lang.String").class, classOf("int")] : [classOf("byte[]"), classOf("int")];
    var m = use("android.util.Base64").class.getDeclaredMethod(name, asArg(objectArray(use("java.lang.Class").class, types)));
    methodCache[name] = m;
    return m;
}

function hexToB64(hex) {
    var abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var out = "";
    for (var i = 0; i < hex.length; i += 6) {
        var chunk = hex.substr(i, 6);
        var n = parseInt(chunk, 16) << (8 * (3 - chunk.length / 2));
        var chars = chunk.length / 2 + 1;
        for (var j = 0; j < 4; j++) out += j < chars ? abc.charAt((n >> (18 - 6 * j)) & 63) : "=";
    }
    return out;
}

function b64ToHex(b64) {
    var abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var s = String(b64).replace(/[^A-Za-z0-9+/]/g, "");
    var out = "";
    var bits = 0, acc = 0;
    for (var i = 0; i < s.length; i++) {
        acc = (acc << 6) | abc.indexOf(s.charAt(i));
        bits += 6;
        if (bits >= 8) { bits -= 8; out += ("0" + ((acc >> bits) & 0xff).toString(16)).slice(-2); }
    }
    return out;
}

function build(p) {
    switch (p.k) {
        case "null": return null;
        case "string": return use("java.lang.String").$new(p.v);
        case "box": return box(p.p, p.v);
        case "bytes": {
            var args = objectArray(use("java.lang.Object").class, [use("java.lang.String").$new(hexToB64(p.hex)), box("int", 2)]);
            return base64Method("decode").invoke(null, asArg(args));
        }
        case "parray": {
            var a = RA().newInstance(classOf(p.p), p.items.length);
            var setter = "set" + p.p.charAt(0).toUpperCase() + p.p.slice(1);
            for (var i = 0; i < p.items.length; i++) RA()[setter](a, i, p.items[i]);
            return a;
        }
        case "oarray": {
            var arr = RA().newInstance(classOf(p.elem), p.items.length);
            for (var j = 0; j < p.items.length; j++) RA().set(arr, j, build(p.items[j]));
            return arr;
        }
    }
    throw new Error("unknown plan " + p.k);
}

function reflectReader() {
    return {
        className: function (o) { return String(o.getClass().getName()); },
        length: function (a) { return RA().getLength(a); },
        item: function (a, i) { return RA().get(a, i); },
        bytesHex: function (a, n) {
            var whole = RA().getLength(a);
            var src = a;
            if (n < whole) {
                var copy = RA().newInstance(classOf("byte"), n);
                use("java.lang.System").arraycopy(src, 0, copy, 0, n);
                src = copy;
            }
            var args = objectArray(use("java.lang.Object").class, [src, box("int", 2)]);
            return b64ToHex(String(base64Method("encodeToString").invoke(null, asArg(args)).toString()));
        },
        str: function (o) { return String(o.toString()); },
    };
}

// The target's own exception, not the InvocationTargetException around it.
function javaError(e) {
    try {
        if (e && e.$h && String(e.message).indexOf("java.lang.reflect.InvocationTargetException") === 0) {
            var ite = Java.cast(e.$h, use("java.lang.reflect.InvocationTargetException"));
            var cause = ite.getCause();
            if (cause !== null) return String(cause.toString());
        }
    } catch (e2) {}
    return errorText(e);
}

// Signatures of a method's overloads, read from the bridge's own method table (no arrays cross).
function overloadsOf(cls, name) {
    var m = cls[name];
    if (!m || !m.overloads || m.overloads.length === 0) throw new Error("no method " + name);
    return m.overloads.map(function (o) {
        return {
            params: o.argumentTypes.map(function (a) { return typeName(a.className); }),
            static: o.type === 2,
        };
    });
}

function chooseOverload(cls, name, params) {
    var all = overloadsOf(cls, name);
    var sigs = all.map(function (o) { return o.params.join(","); });
    var wanted = splitParams(params);
    if (wanted === null) {
        if (all.length > 1) throw new Error("method " + name + " has " + all.length + " overloads; pick one with params: " + sigs.join(" | "));
        return all[0];
    }
    for (var i = 0; i < all.length; i++) {
        if (all[i].params.length === wanted.length && all[i].params.every(function (t, k) { return sameType(t, wanted[k]); })) return all[i];
    }
    throw new Error("no overload " + name + "(" + wanted.join(",") + "); there are: " + sigs.join(" | "));
}

// java.lang.reflect.Method, looked up from the class up through its superclasses.
function reflectMethod(klass, name, params) {
    var types = asArg(objectArray(use("java.lang.Class").class, params.map(classOf)));
    var c = klass;
    while (c !== null) {
        try {
            var m = c.getDeclaredMethod(name, types);
            m.setAccessible(true);
            return m;
        } catch (e) { c = c.getSuperclass(); }
    }
    throw new Error("no method " + name + "(" + params.join(",") + ")");
}

// One named field, from the class up through its superclasses.
function reflectField(klass, name) {
    var c = klass;
    while (c !== null) {
        try {
            var f = c.getDeclaredField(name);
            f.setAccessible(true);
            return f;
        } catch (e) { c = c.getSuperclass(); }
    }
    throw new Error("no field " + name);
}

function staticHolder(klass, field) {
    var f = reflectField(klass, String(field));
    if ((f.getModifiers() & 0x8) === 0) throw new Error(field + " is not a static field");
    var obj = f.get(null);
    if (obj === null) throw new Error("static field " + field + " is null");
    return obj;
}

function invokeNow(spec) {
    var started = Date.now();
    var u = useClass(String(spec.className || ""));
    var method = String(spec.method || "");
    var klass = u.cls.class;
    // with field, the method belongs to the class of the object that field holds
    var receiver = spec.field ? staticHolder(klass, spec.field) : null;
    var owner = receiver === null ? u.cls : wrapperFor(receiver.getClass());
    var chosen = chooseOverload(owner, method, spec.params);
    var args = Array.isArray(spec.args) ? spec.args : [];
    if (args.length !== chosen.params.length) throw new Error("method takes " + chosen.params.length + " arguments, got " + args.length);
    var plans = args.map(function (a, i) {
        try { return plan(chosen.params[i], a); } catch (e) { throw new Error("args[" + i + "] (" + chosen.params[i] + "): " + errorText(e)); }
    });
    if (receiver === null && !chosen.static) throw new Error(method + " is an instance method; name the static field holding the receiver with field");
    var m = reflectMethod(receiver === null ? klass : receiver.getClass(), method, chosen.params);
    var jargs = objectArray(use("java.lang.Object").class, plans.map(build));
    var ret = m.invoke(receiver, asArg(jargs));
    return {
        className: String(spec.className), method: method, params: chosen.params.join(","),
        returnType: typeName(String(m.getReturnType().getName())), loader: u.loader,
        result: render(ret, reflectReader(), 0), elapsedMs: Date.now() - started,
    };
}

// ── detached calls ────────────────────────────────────────────────────────

var calls = {};
var callOrder = [];
var nextCall = 1;
var taskQueue = {};
var threadHooked = false;
var THREAD_PREFIX = "android-re-mcp-oracle-";

function remember(id, entry) {
    calls[id] = entry;
    callOrder.push(id);
    var guard = callOrder.length;
    while (callOrder.length > MAX_CALLS_KEPT && guard-- > 0) {
        var old = callOrder.shift();
        if (calls[old] && calls[old].state === "running") { callOrder.push(old); continue; }
        delete calls[old];
    }
}

function runTask(id) {
    var spec = taskQueue[id];
    delete taskQueue[id];
    var entry = calls[id];
    try {
        entry.result = invokeNow(spec);
        entry.state = "done";
    } catch (e) {
        entry.error = javaError(e);
        entry.state = "failed";
    }
    entry.elapsedMs = Date.now() - entry.started;
}

function ensureThreadHook() {
    if (threadHooked) return;
    var HandlerThread = use("android.os.HandlerThread");
    HandlerThread.onLooperPrepared.implementation = function () {
        var name = String(this.getName());
        if (name.indexOf(THREAD_PREFIX) !== 0) return this.onLooperPrepared();
        var id = Number(name.slice(THREAD_PREFIX.length));
        try {
            if (taskQueue[id] !== undefined) runTask(id);
        } finally {
            this.quitSafely();
        }
    };
    threadHooked = true;
}

// ── inspection (java_inspect) ─────────────────────────────────────────────

var MODIFIERS = [[0x1, "public"], [0x2, "private"], [0x4, "protected"], [0x8, "static"], [0x10, "final"],
                 [0x20, "synchronized"], [0x40, "volatile"], [0x80, "transient"], [0x100, "native"],
                 [0x200, "interface"], [0x400, "abstract"]];

function modifierNames(m) {
    return MODIFIERS.filter(function (p) { return (m & p[0]) !== 0; }).map(function (p) { return p[1]; });
}

// Class.getDeclaredMethods() and friends through Method.invoke, so the array comes back as one
// object and is walked with reflect.Array.
// The array's items come back typed java.lang.Object; each is cast to as (Method, Field, ...).
function reflectList(klass, getter, as) {
    var noTypes = asArg(objectArray(use("java.lang.Class").class, []));
    var m = use("java.lang.Class").class.getDeclaredMethod(getter, noTypes);
    var arr = m.invoke(klass, asArg(objectArray(use("java.lang.Object").class, [])));
    var n = RA().getLength(arr);
    var out = [];
    var asClass = use(as);
    for (var i = 0; i < n && i < MAX_MEMBERS; i++) out.push(Java.cast(RA().get(arr, i), asClass));
    return { items: out, total: n };
}

function enumClass(u) {
    var k = u.cls.class;
    var out = { ok: true, action: "enum", className: String(k.getName()), loader: u.loader, modifiers: modifierNames(k.getModifiers()) };
    var sup = k.getSuperclass();
    out.superclass = sup === null ? null : String(sup.getName());
    out.interfaces = reflectList(k, "getInterfaces", "java.lang.Class").items.map(function (c) { return String(c.getName()); });
    var truncated = false;
    [["constructors", "getDeclaredConstructors", "java.lang.reflect.Constructor"],
     ["methods", "getDeclaredMethods", "java.lang.reflect.Method"],
     ["fields", "getDeclaredFields", "java.lang.reflect.Field"]].forEach(function (pair) {
        var got = reflectList(k, pair[1], pair[2]);
        out[pair[0]] = got.items.map(function (member) {
            var row = { signature: String(member.toString()), modifiers: modifierNames(member.getModifiers()) };
            if (pair[0] !== "constructors") row.name = String(member.getName());
            return row;
        });
        if (got.total > got.items.length) { out[pair[0] + "_total"] = got.total; truncated = true; }
    });
    if (truncated) out.truncated = true;
    return out;
}

function readField(f, recv) {
    return f.get(recv);
}

function inspectNow(spec) {
    var action = String(spec.action || "");
    var u = useClass(String(spec.className || ""));
    if (action === "enum") return enumClass(u);
    if (action !== "get" && action !== "set") throw new Error("unknown action " + action);
    var R = reflectReader();
    var klass = u.cls.class;
    var holder = spec.field ? staticHolder(klass, spec.field) : null;
    var targetClass = holder === null ? klass : holder.getClass();
    var target = String(targetClass.getName());
    var fname = String(spec.target_field || "");
    if (!fname) throw new Error(action + " needs target_field");
    var f = reflectField(targetClass, fname);
    var mods = f.getModifiers();
    var ftype = typeName(String(f.getType().getName()));
    var isStatic = (mods & 0x8) !== 0;
    if (holder === null && !isStatic) throw new Error(fname + " is an instance field; name the static holder with field");
    var recv = isStatic ? null : holder;
    var before = render(readField(f, recv), R, 0);
    if (action === "get") return { ok: true, action: action, target: target, field: fname, type: ftype, modifiers: modifierNames(mods), value: before };
    if ((mods & 0x10) !== 0) throw new Error(fname + " is final; refusing to write it");
    f.set(recv, build(plan(ftype, spec.value)));
    var after = render(readField(f, recv), R, 0);
    return { ok: true, action: action, target: target, field: fname, type: ftype, before: before, after: after };
}

// ── RPC ───────────────────────────────────────────────────────────────────

if (typeof rpc !== "undefined") rpc.exports = {
    ping: function () {
        var out = { ok: true };
        Java.performNow(function () {
            try { out.android = String(use("android.os.Build$VERSION").RELEASE.value); } catch (e) { out.android = null; }
        });
        return out;
    },
    call: function (spec) {
        var id = nextCall++;
        var entry = { state: "running", started: Date.now() };
        remember(id, entry);
        taskQueue[id] = spec || {};
        var reply = { ok: true, callId: id, detached: false };
        Java.performNow(function () {
            if (!spec || spec.detach !== false) {
                try {
                    ensureThreadHook();
                    use("android.os.HandlerThread").$new(THREAD_PREFIX + id).start();
                    reply.detached = true;
                    return;
                } catch (e) {
                    reply.detach_error = errorText(e);
                }
            }
            runTask(id);
        });
        return reply;
    },
    result: function (callId) {
        var entry = calls[Number(callId)];
        if (!entry) return { state: "unknown", error: "no call " + callId + " (only the last " + MAX_CALLS_KEPT + " are kept)" };
        var out = { state: entry.state, elapsedMs: entry.state === "running" ? Date.now() - entry.started : entry.elapsedMs };
        if (entry.state === "done") out.result = entry.result;
        if (entry.state === "failed") out.error = entry.error;
        return out;
    },
    inspect: function (spec) {
        var out;
        Java.performNow(function () {
            try { out = inspectNow(spec || {}); } catch (e) { out = { ok: false, error: javaError(e) }; }
        });
        return out;
    },
};
