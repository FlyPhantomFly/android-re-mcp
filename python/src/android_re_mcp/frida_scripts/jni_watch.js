// jni_watch.js
// What an app's native code does with Java fields through JNI, and which natives it registers:
// GetFieldID/GetStaticFieldID lookups, every Get/Set[Static]<Type>Field with the field it names,
// and RegisterNatives with each method's module and offset. Inject it before the step to watch;
// field IDs looked up before that are named too.
// After AndroidDecryptHub's JNIEnv hooks and jni_field_digest (MIT, Copyright (c) 2026 taisuii).
//
// The hooks sit on the functions the JNIEnv function table points to, read from a live JNIEnv: the
// slot numbers are fixed by jni.h, so no libart symbol is needed, and with CheckJNI on the CheckJNI
// entry points are hooked. Accessors are hot (the framework's own native code reads fields all the
// time), so a call is dropped first thing unless its caller is wanted, and field traffic is sent as
// a digest per field, accessor and caller every FLUSH_MS, not per call. Slots that share one address
// (identical code folded by the linker) are hooked once and named together; their values stay raw.
//
// Inside a hook the script makes only JNI calls that run no Java (GetObjectClass, IsSameObject,
// IsInstanceOf, NewGlobalRef, GetStringUTFChars). Names (Class.getName, Field.toString through
// ToReflectedField) are worked out on this script's own thread, attached to the VM, before each
// flush, so no Java runs on the app's threads in the middle of its native code. On NIO 3.9.0
// (SecNeo) naming on the app's threads slowed it enough to see a fraction of the lookups before it
// killed itself, and its watchdog child crashed more often (see the 2026-12-27 report). So field_id
// and register events arrive with the digest, at most FLUSH_MS late, and what was not flushed when
// the process dies is lost: lower FLUSH_MS for an app that kills itself.
// A field ID alone names no field: on Android 16 an instance field's ID is small and shared by fields
// of other classes (0x62 was File.path in a File and Rect.left in a Rect), so fields are told apart
// by ID and class.
//
// Pure-native: ships as-is, no frida-java-bridge. 64-bit processes only (arm64, x86_64).
//
// Config: {type:'config', CALLERS:'app', MODULE:'', CLASS:'', REGISTER:'true', VALUES:'true', FLUSH_MS:'1000'}
//   CALLERS   'app': callers in a library under /data or in code that no module holds (decrypted
//             into anonymous memory); 'all': every caller, the framework's too (slow)
//   MODULE    only callers whose module name contains this ('anon' for code in no module)
//   CLASS     only fields and registrations of classes whose name contains this
//   REGISTER  'false' stops the RegisterNatives reports
//   VALUES    'false' stops value reads (a String value is read with GetStringUTFChars, cut to 120 chars)
//   FLUSH_MS  how often names are worked out and events sent (100 to 60000); FLUSH:'true' does it now
//
// Message contract:
//   {type:'jni_watch', event:'installed', arch, table, hooked:[slot names], failed:[{name, error}], fp_values}
//   {type:'jni_watch', event:'field_id', static, class, name, sig, ok, fid, caller}
//   {type:'jni_watch', event:'register', class, count, caller, methods:[{name, sig, fn, module, offset}]}
//   {type:'jni_watch', event:'fields', entries:[{accessor, op, static, fid, field, class, name, type, caller,
//                                                count, first, last, changes, error?}], dropped}
//   {type:'jni_watch', event:'error', error}
// caller is {module, offset} for a module and {module:null, address, range} for code in no module.
// field is Field.toString() ("private int a.b.C.x") and null when the field could not be named
// (error says why); class, name and type come from it. first and last are the first and latest value
// read or written; changes counts the calls whose value differed from the one before. Float and
// double values are read only where Frida exposes the FP registers (arm64), else they are null. An
// object value is its text for a String and "object" or null otherwise. fids are only valid in this
// process.

var CALLERS = "app";
var MODULE = "";
var CLASS = "";
var REGISTER = "true";
var VALUES = "true";
var FLUSH_MS = 1000;
var MAX_ENTRIES = 2000;
var MAX_STRING = 120;
var MAX_REGISTER = 4096;
var MAX_CLASSES = 64;
var MAX_PENDING = 20000;

var TYPES = ["Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double"];
var SLOT = {
    FindClass: 6, ToReflectedField: 12, ExceptionClear: 17, NewGlobalRef: 21, DeleteGlobalRef: 22,
    DeleteLocalRef: 23, IsSameObject: 24, GetObjectClass: 31, IsInstanceOf: 32, GetMethodID: 33,
    CallObjectMethodA: 36, GetFieldID: 94, GetStaticFieldID: 144, GetStringUTFChars: 169,
    ReleaseStringUTFChars: 170, RegisterNatives: 215, ExceptionCheck: 228,
};

// The 36 accessors: Get<T>Field from 95, Set<T>Field from 104, GetStatic<T>Field from 145, SetStatic<T>Field from 154.
function accessorSlots() {
    var out = [];
    [[95, "get", false], [104, "set", false], [145, "get", true], [154, "set", true]].forEach(function (g) {
        TYPES.forEach(function (t, i) {
            out.push({ name: (g[1] === "get" ? "Get" : "Set") + (g[2] ? "Static" : "") + t + "Field",
                       slot: g[0] + i, op: g[1], isStatic: g[2], type: t });
        });
    });
    return out;
}

// Slots grouped by the address they point to: [{address, slots:[...]}], in slot order.
function groupByAddress(slots, addressOf) {
    var groups = [];
    var byAddr = Object.create(null);
    slots.forEach(function (s) {
        var a = String(addressOf(s.slot));
        if (!(a in byAddr)) { byAddr[a] = { address: a, slots: [] }; groups.push(byAddr[a]); }
        byAddr[a].slots.push(s);
    });
    return groups;
}

// An app's own files: under /data or adopted storage, but not the ART boot image or other system
// files kept under /data/misc (/data/misc/apexdata/com.android.art/dalvik-cache/.../boot.oat).
function appPath(path) {
    if (path.indexOf("/data/") !== 0 && path.indexOf("/mnt/expand/") !== 0) return false;
    return path.indexOf("/data/misc/") !== 0 && path.indexOf("/data/dalvik-cache/") !== 0;
}

// module is {name, path} or null for code in no module.
function wantedCaller(module) {
    if (MODULE !== "") {
        if (module === null) return MODULE === "anon";
        if (module.name.indexOf(MODULE) < 0) return false;
    }
    if (CALLERS === "all" || module === null) return true;
    return appPath(module.path);
}

function wantedClass(name) {
    return CLASS === "" || (name !== null && name !== undefined && name.indexOf(CLASS) >= 0);
}

// "private static final int a.b.C.x" -> {class:'a.b.C', name:'x', type:'int'}; nulls when it does not parse.
function parseField(text) {
    if (text === null || text === undefined) return { class: null, name: null, type: null };
    var parts = String(text).trim().split(/\s+/);
    if (parts.length < 2) return { class: null, name: null, type: null };
    var full = parts[parts.length - 1];
    var dot = full.lastIndexOf(".");
    if (dot <= 0) return { class: null, name: null, type: null };
    return { class: full.slice(0, dot), name: full.slice(dot + 1), type: parts[parts.length - 2] };
}

// A field named once: what parseField makes of Field.toString(), and whether CLASS keeps it.
function nameField(meta, text, error) {
    var parsed = parseField(text);
    meta.field = text;
    meta.class = parsed.class;
    meta.name = parsed.name;
    meta.type = parsed.type;
    if (text === null) meta.error = error || "ToReflectedField gave no field";
    meta.named = true;
    meta.skip = !wantedClass(meta.class);
    return meta;
}

// A primitive JNI value from the register it came in (a string or number Frida gives), as Java sees it.
function primitive(type, raw) {
    if (raw === null || raw === undefined) return null;
    var v;
    try { v = BigInt(String(raw)); } catch (e) { return null; }
    switch (type) {
        case "Boolean": return (v & 0xffn) !== 0n;
        case "Byte": return Number(BigInt.asIntN(8, v));
        case "Char": return Number(v & 0xffffn);
        case "Short": return Number(BigInt.asIntN(16, v));
        case "Int": return Number(BigInt.asIntN(32, v));
        case "Long": return BigInt.asIntN(64, v).toString();
        default: return null;
    }
}

// The info of the first entry whose class ref same() accepts, or null.
function findClass(list, same) {
    for (var i = 0; i < list.length; i++) if (same(list[i].ref)) return list[i].info;
    return null;
}

function newDigest() {
    return { entries: Object.create(null), order: [], dropped: 0 };
}

// One accessor call into the digest. info is fixed per key (accessor, field, caller); its meta, the
// field's name, may be filled in later.
function record(digest, key, info, value) {
    var e = digest.entries[key];
    if (!e) {
        if (digest.order.length >= MAX_ENTRIES) { digest.dropped++; return; }
        e = { info: info, count: 0, first: value, last: value, changes: 0, fresh: false };
        digest.entries[key] = e;
        digest.order.push(key);
    } else if (!same(e.last, value)) {
        e.changes++;
    }
    e.count++;
    e.last = value;
    e.fresh = true;
}

function same(a, b) {
    return a === b || (typeof a === "number" && typeof b === "number" && isNaN(a) && isNaN(b));
}

// The entries with calls since the last flush, as one message, or null when there are none. An entry
// whose field CLASS does not keep is left out; one whose field is not named yet waits for the next
// flush (the hooks keep running while this script's thread names fields).
function flushDigest(digest) {
    var out = [];
    digest.order.forEach(function (key) {
        var e = digest.entries[key];
        if (!e.fresh) return;
        var meta = e.info.meta || null;
        if (meta && !meta.named) return;
        e.fresh = false;
        if (meta && meta.skip) return;
        var row = {};
        for (var k in e.info) if (k !== "meta") row[k] = e.info[k];
        row.field = meta ? meta.field : null;
        row.class = meta ? meta.class : null;
        row.name = meta ? meta.name : null;
        row.type = meta ? meta.type : null;
        if (meta && meta.error) row.error = meta.error;
        row.count = e.count;
        row.first = e.first;
        row.last = e.last;
        row.changes = e.changes;
        out.push(row);
    });
    if (out.length === 0) return null;
    return { type: "jni_watch", event: "fields", entries: out, dropped: digest.dropped };
}

// ── device side ───────────────────────────────────────────────────────────────

var digest = newDigest();
var byFid = Object.create(null);   // fid -> [{ref: global ref of a class, info: meta}]
var metas = [];                    // every meta made, to apply a new CLASS filter to
var metaCount = 0;
var toName = [];                   // [{meta, ref, fid, isStatic}] fields to name on this thread
var events = [];                   // [{event, ref}] field_id and register events waiting for a class name
var modules = null;
var lastUpdate = 0;
var forcedRanges = Object.create(null);
var fnCache = Object.create(null);
var mids = Object.create(null);    // keyed by method name: "toString" must not find Object.prototype's
var flushTimer = null;
var hasFp = false;
var cstr = Object.create(null);
var stringClass = null;            // global ref to java.lang.String
var javaVm = null;
var getpid = null;
var installPid = -1;

// Calls into ART leave its signals to it: compiled Java polls for suspension with a load that faults
// at address 0 (and checks for null by faulting), and ART's handler resumes from those. With Frida's
// default ('steal') a Java call that met a suspend request ended as "access violation accessing 0x0"
// in the middle of the method, every time on this script's thread; frida-java-bridge propagates too.
var PROPAGATE = { exceptions: "propagate" };

// A child the app forks inherits these hooks: there they must do nothing (no JNI calls, no send).
// The pid comes from the system call, not libc's getpid(): bionic caches the pid and refreshes it
// only in its own fork(), so a child made by a raw clone system call would still see the parent's.
function forked() {
    return getpid() !== installPid;
}

// getpid as the kernel answers it, for the architectures this script runs on.
function kernelGetpid() {
    var nr = { arm64: 172, x64: 39 }[Process.arch];
    if (nr === undefined) throw new Error("no getpid system call number for " + Process.arch);
    var syscall = new NativeFunction(Module.getGlobalExportByName("syscall"), "long", ["long"], PROPAGATE);
    return function () { return Number(syscall(nr)); };
}

// The module map is refreshed on a miss at most every 500 ms, except for a miss in a file-backed range:
// a library loaded since the last refresh (during startup that is most of them) would otherwise count as
// code in no module until the next one. Each such range forces one refresh at most.
function moduleAt(address) {
    var m = modules.find(address);
    if (m !== null) return m;
    var now = Date.now();
    var refresh = now - lastUpdate > 500;
    if (!refresh) {
        var range = null;
        try { range = Process.findRangeByAddress(address); } catch (e) {}
        if (range !== null && range.file && !(String(range.base) in forcedRanges)) {
            forcedRanges[String(range.base)] = true;
            refresh = true;
        }
    }
    if (refresh) { lastUpdate = now; modules.update(); m = modules.find(address); }
    return m;
}

function callerOf(address, module) {
    if (module !== null) return { module: module.name, offset: "0x" + address.sub(module.base).toString(16) };
    var range = null;
    try { range = Process.findRangeByAddress(address); } catch (e) {}
    return { module: null, address: String(address), range: range ? String(range.base) : null };
}

function jni(env) {
    var table = env.readPointer();
    var key = String(table);
    var f = fnCache[key];
    if (f) return f;
    var P = Process.pointerSize;
    function nf(slot, ret, args) { return new NativeFunction(table.add(slot * P).readPointer(), ret, args, PROPAGATE); }
    f = {
        FindClass: nf(SLOT.FindClass, "pointer", ["pointer", "pointer"]),
        ExceptionCheck: nf(SLOT.ExceptionCheck, "uint8", ["pointer"]),
        ExceptionClear: nf(SLOT.ExceptionClear, "void", ["pointer"]),
        NewGlobalRef: nf(SLOT.NewGlobalRef, "pointer", ["pointer", "pointer"]),
        DeleteGlobalRef: nf(SLOT.DeleteGlobalRef, "void", ["pointer", "pointer"]),
        DeleteLocalRef: nf(SLOT.DeleteLocalRef, "void", ["pointer", "pointer"]),
        IsSameObject: nf(SLOT.IsSameObject, "uint8", ["pointer", "pointer", "pointer"]),
        GetObjectClass: nf(SLOT.GetObjectClass, "pointer", ["pointer", "pointer"]),
        IsInstanceOf: nf(SLOT.IsInstanceOf, "uint8", ["pointer", "pointer", "pointer"]),
        GetMethodID: nf(SLOT.GetMethodID, "pointer", ["pointer", "pointer", "pointer", "pointer"]),
        CallObjectMethodA: nf(SLOT.CallObjectMethodA, "pointer", ["pointer", "pointer", "pointer", "pointer"]),
        ToReflectedField: nf(SLOT.ToReflectedField, "pointer", ["pointer", "pointer", "pointer", "uint8"]),
        GetStringUTFChars: nf(SLOT.GetStringUTFChars, "pointer", ["pointer", "pointer", "pointer"]),
        ReleaseStringUTFChars: nf(SLOT.ReleaseStringUTFChars, "void", ["pointer", "pointer", "pointer"]),
    };
    fnCache[key] = f;
    return f;
}

function jstring(f, env, s) {
    if (s.isNull()) return null;
    var chars = f.GetStringUTFChars(env, s, NULL);
    if (chars.isNull()) return null;
    try {
        var text;
        try { text = chars.readUtf8String(); } catch (e) { text = chars.readCString(); }
        return text !== null && text.length > MAX_STRING ? text.slice(0, MAX_STRING) : text;
    } finally {
        f.ReleaseStringUTFChars(env, s, chars);
    }
}

// Runs body(f) with JNI calls of our own, never with an exception pending before them, and clears
// any exception they raise so the app does not see it. The result, or {error} when body threw.
function own(env, body) {
    var f = jni(env);
    if (f.ExceptionCheck(env)) return { error: "an exception was pending" };
    try {
        return { value: body(f) };
    } catch (e) {
        return { error: String(e) };
    } finally {
        if (f.ExceptionCheck(env)) f.ExceptionClear(env);
    }
}

// Inside a hook: the meta of the field fid names in holder's class (holder is the jclass of a static
// access, else the object), made and queued for naming the first time. No Java runs here.
function fieldMeta(env, holder, fid, isStatic) {
    if (holder.isNull()) return null;
    var r = own(env, function (f) {
        var cls = isStatic ? holder : f.GetObjectClass(env, holder);
        try {
            var key = String(fid);
            var list = byFid[key] || (byFid[key] = []);
            var hit = findClass(list, function (ref) { return f.IsSameObject(env, cls, ref) !== 0; });
            if (hit !== null) return hit;
            if (list.length >= MAX_CLASSES) {
                return nameField({ id: "over" }, null, "more than " + MAX_CLASSES + " classes use this field ID");
            }
            var meta = { id: String(++metaCount), named: false, skip: false };
            var ref = f.NewGlobalRef(env, cls);
            list.push({ ref: ref, info: meta });
            metas.push(meta);
            if (toName.length < MAX_PENDING) toName.push({ meta: meta, ref: ref, fid: fid, isStatic: isStatic });
            else nameField(meta, null, "too many fields waiting for a name");
            return meta;
        } finally {
            if (!isStatic) f.DeleteLocalRef(env, cls);
        }
    });
    return r.error !== undefined ? nameField({ id: "error" }, null, r.error) : r.value;
}

// Inside a hook: a global ref to cls for naming it later, or null.
function holdClass(env, cls) {
    if (cls.isNull()) return null;
    var r = own(env, function (f) { return f.NewGlobalRef(env, cls); });
    return r.error !== undefined ? null : r.value;
}

function queueEvent(event, ref) {
    if (events.length < MAX_PENDING) events.push({ event: event, ref: ref });
}

function fpValue(context, type) {
    if (!hasFp) return null;
    var v = type === "Float" ? context.s0 : context.d0;
    return typeof v === "number" ? v : null;
}

function readValue(env, s, raw, context) {
    if (VALUES !== "true") return null;
    if (s.type === "Float" || s.type === "Double") return fpValue(context, s.type);
    if (s.type !== "Object") return primitive(s.type, raw);
    if (raw.isNull()) return null;
    var r = own(env, function (f) {
        return stringClass !== null && f.IsInstanceOf(env, raw, stringClass) ? jstring(f, env, raw) : "object";
    });
    return r.error !== undefined || r.value === null ? "object" : r.value;
}

function hookAccessors(group, hooked) {
    var s = group.slots[0];
    var folded = group.slots.length > 1;
    var accessor = group.slots.map(function (x) { return x.name; }).join("|");
    Interceptor.attach(ptr(group.address), {
        onEnter: function (args) {
            this.on = false;
            try {
                var ra = this.returnAddress;
                var m = moduleAt(ra);
                if (!wantedCaller(m) || forked()) return;
                var env = args[0], fid = args[2];
                var meta = fieldMeta(env, args[1], fid, s.isStatic);
                if (meta && meta.skip) return;
                var caller = callerOf(ra, m);
                this.on = true;
                this.env = env;
                this.key = String(fid) + "|" + (meta ? meta.id : "none") + "|" + accessor + "|" + (caller.module || caller.range);
                this.row = { accessor: accessor, op: s.op, static: s.isStatic, fid: String(fid), caller: caller, meta: meta };
                if (s.op === "set") record(digest, this.key, this.row, folded ? String(args[3]) : readValue(env, s, args[3], this.context));
            } catch (e) {
                this.on = false;
            }
        },
        onLeave: function (retval) {
            if (!this.on || s.op !== "get") return;
            try {
                record(digest, this.key, this.row, folded ? String(retval) : readValue(this.env, s, retval, this.context));
            } catch (e) {}
        },
    });
    group.slots.forEach(function (x) { hooked.push(x.name); });
}

function hookFieldId(address, isStatic) {
    Interceptor.attach(address, {
        onEnter: function (args) {
            this.on = false;
            try {
                var ra = this.returnAddress;
                var m = moduleAt(ra);
                if (!wantedCaller(m) || forked()) return;
                this.on = true;
                this.ref = holdClass(args[0], args[1]);
                this.event = { type: "jni_watch", event: "field_id", static: isStatic, class: null,
                               name: args[2].isNull() ? null : args[2].readCString(),
                               sig: args[3].isNull() ? null : args[3].readCString(), caller: callerOf(ra, m) };
            } catch (e) {}
        },
        onLeave: function (retval) {
            if (!this.on) return;
            try {
                this.event.ok = !retval.isNull();
                this.event.fid = this.event.ok ? String(retval) : null;
                queueEvent(this.event, this.ref);
            } catch (e) {}
        },
    });
}

function hookRegister(address) {
    Interceptor.attach(address, {
        onEnter: function (args) {
            if (REGISTER !== "true") return;
            try {
                var ra = this.returnAddress;
                var m = moduleAt(ra);
                if (!wantedCaller(m) || forked()) return;
                var n = args[3].toInt32();
                var P = Process.pointerSize;
                var rows = [];
                for (var i = 0; i < Math.min(Math.max(n, 0), MAX_REGISTER); i++) {
                    var base = args[2].add(i * 3 * P);
                    var fn = base.add(2 * P).readPointer();
                    var fm = Process.findModuleByAddress(fn);
                    rows.push({ name: base.readPointer().readCString(), sig: base.add(P).readPointer().readCString(),
                                fn: String(fn), module: fm ? fm.name : null,
                                offset: fm ? "0x" + fn.sub(fm.base).toString(16) : null });
                }
                queueEvent({ type: "jni_watch", event: "register", class: null, count: n, caller: callerOf(ra, m),
                             methods: rows }, holdClass(args[0], args[1]));
            } catch (e) {
                send({ type: "jni_watch", event: "error", error: "RegisterNatives: " + e });
            }
        },
    });
}

function invokeFn(index, ret, args) {
    return new NativeFunction(javaVm.readPointer().add(index * Process.pointerSize).readPointer(), ret, args, PROPAGATE);
}

// This script's thread's JNIEnv, the thread attached to the VM the first time (and kept attached).
function myEnv() {
    var envp = Memory.alloc(Process.pointerSize);
    if (invokeFn(6, "int", ["pointer", "pointer", "int"])(javaVm, envp, 0x00010006) === 0) return envp.readPointer();
    if (invokeFn(4, "int", ["pointer", "pointer", "pointer"])(javaVm, envp, NULL) !== 0) throw new Error("AttachCurrentThread failed");
    return envp.readPointer();
}

function findVm() {
    var art = Process.getModuleByName("libart.so");
    var getVms = art.findExportByName("JNI_GetCreatedJavaVMs");
    if (getVms === null) throw new Error("libart.so exports no JNI_GetCreatedJavaVMs");
    var vms = Memory.alloc(Process.pointerSize), count = Memory.alloc(4);
    var rc = new NativeFunction(getVms, "int", ["pointer", "int", "pointer"], PROPAGATE)(vms, 1, count);
    if (rc !== 0 || count.readS32() < 1) throw new Error("no Java VM in this process");
    return vms.readPointer();
}

// obj.method() for a no-argument method returning String; the method ID is cached by name.
function callString(f, env, obj, method) {
    var mid = mids[method];
    if (!mid) {
        var k = f.GetObjectClass(env, obj);
        mid = f.GetMethodID(env, k, cstr[method], cstr.sigString);
        f.DeleteLocalRef(env, k);
        if (mid.isNull()) return null;
        mids[method] = mid;
    }
    var s = f.CallObjectMethodA(env, obj, mid, NULL);
    if (s.isNull()) return null;
    try { return jstring(f, env, s); } finally { f.DeleteLocalRef(env, s); }
}

// On this script's thread: name the fields and classes the hooks queued, then send in order.
function flush() {
    var env = null;
    if (toName.length > 0 || events.length > 0) {
        try { env = myEnv(); } catch (e) { send({ type: "jni_watch", event: "error", error: String(e) }); }
    }
    var fields = toName.splice(0, toName.length);
    fields.forEach(function (p) {
        if (env === null) { nameField(p.meta, null, "no JNIEnv to name it with"); return; }
        var r = own(env, function (f) {
            var field = f.ToReflectedField(env, p.ref, p.fid, p.isStatic ? 1 : 0);
            if (field.isNull()) return null;
            try { return callString(f, env, field, "toString"); } finally { f.DeleteLocalRef(env, field); }
        });
        nameField(p.meta, r.error !== undefined ? null : r.value, r.error);
    });
    var queued = events.splice(0, events.length);
    queued.forEach(function (q) {
        var ev = q.event;
        if (env !== null && q.ref !== null) {
            var r = own(env, function (f) { return callString(f, env, q.ref, "getName"); });
            if (r.error === undefined) ev.class = r.value;
            own(env, function (f) { f.DeleteGlobalRef(env, q.ref); });
        }
        if (wantedClass(ev.class)) send(ev);
    });
    var msg = flushDigest(digest);
    if (msg) send(msg);
}

function schedule() {
    if (flushTimer !== null) clearInterval(flushTimer);
    flushTimer = setInterval(flush, FLUSH_MS);
}

function install() {
    var hooked = [], failed = [];
    var table;
    try {
        if (Process.pointerSize !== 8) throw new Error("64-bit processes only");
        javaVm = findVm();
        var env = myEnv();
        table = env.readPointer();
        ["getName", "toString"].forEach(function (n) { cstr[n] = Memory.allocUtf8String(n); });
        cstr.sigString = Memory.allocUtf8String("()Ljava/lang/String;");
        var r = own(env, function (f) {
            var k = f.FindClass(env, Memory.allocUtf8String("java/lang/String"));
            if (k.isNull()) return null;
            try { return f.NewGlobalRef(env, k); } finally { f.DeleteLocalRef(env, k); }
        });
        stringClass = r.error === undefined ? r.value : null;
    } catch (e) {
        send({ type: "jni_watch", event: "installed", arch: Process.arch, table: null, hooked: [],
               failed: [{ name: "JNIEnv", error: String(e) }], fp_values: false });
        return;
    }
    modules = new ModuleMap();
    getpid = kernelGetpid();
    installPid = getpid();
    hasFp = Process.arch === "arm64";
    var at = function (slot) { return table.add(slot * Process.pointerSize).readPointer(); };
    groupByAddress(accessorSlots(), at).forEach(function (g) {
        try { hookAccessors(g, hooked); } catch (e) {
            g.slots.forEach(function (x) { failed.push({ name: x.name, error: String(e) }); });
        }
    });
    [["GetFieldID", false], ["GetStaticFieldID", true]].forEach(function (p) {
        try { hookFieldId(at(SLOT[p[0]]), p[1]); hooked.push(p[0]); } catch (e) { failed.push({ name: p[0], error: String(e) }); }
    });
    try { hookRegister(at(SLOT.RegisterNatives)); hooked.push("RegisterNatives"); } catch (e) {
        failed.push({ name: "RegisterNatives", error: String(e) });
    }
    schedule();
    send({ type: "jni_watch", event: "installed", arch: Process.arch, table: String(table), hooked: hooked,
           failed: failed, fp_values: hasFp });
}

function _onConfig(message) {
    var c = (message && (message.payload || message.args)) || message || {};
    function pick(name) { return c[name] !== undefined ? c[name] : c[name.toLowerCase()]; }
    ["CALLERS", "MODULE", "CLASS", "REGISTER", "VALUES"].forEach(function (name) {
        var v = pick(name);
        if (v === undefined || v === null) return;
        if (name === "CALLERS") CALLERS = String(v);
        else if (name === "MODULE") MODULE = String(v);
        else if (name === "CLASS") CLASS = String(v);
        else if (name === "REGISTER") REGISTER = String(v);
        else VALUES = String(v);
        if (name === "CLASS") metas.forEach(function (m) { if (m.named) m.skip = !wantedClass(m.class); });
    });
    var ms = pick("FLUSH_MS");
    if (ms !== undefined && ms !== null && !isNaN(Number(ms))) {
        FLUSH_MS = Math.min(Math.max(Number(ms), 100), 60000);
        if (flushTimer !== null) schedule();
    }
    if (String(pick("FLUSH")) === "true" && typeof Interceptor !== "undefined" && javaVm !== null) flush();
    recv("config", _onConfig);
}
recv("config", _onConfig);
if (typeof Interceptor !== "undefined") install();
