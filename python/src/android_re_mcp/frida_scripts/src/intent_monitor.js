// intent_monitor.js
// Observe the intents an app sends and receives: activity starts
// (Instrumentation.execStartActivity/ies), broadcasts, service starts and
// binds (ContextImpl), PendingIntents it creates, and the intents its
// activities read (Activity.getIntent, onNewIntent).
//
// Usage: frida -U -f <package> -l intent_monitor.js
// Config: {type:'config', CAPTURE_EXTRAS:'true', MAX_VALUE:'256'}
//   CAPTURE_EXTRAS  'false' lists extra keys without their values
//   MAX_VALUE       truncate long values to this many characters (default 256)
//
// Message contract: {type:'intent', data:{direction:'out'|'in', via, intent:{action, data,
//   type, component, package, categories, flags, extras}, pending?:{flags, mutable, implicit}}}
// A PendingIntent that is mutable and names no component or package is the
// pattern another app can redirect; such events carry pending.implicit = true.

var CAPTURE_EXTRAS = "true";
var MAX_VALUE = 256;
var FLAG_MUTABLE = 0x02000000;
var FLAG_IMMUTABLE = 0x04000000;

function _cap(v) {
    if (v === null || v === undefined) return null;
    try {
        var s = String(v);
        return s.length > MAX_VALUE ? s.slice(0, MAX_VALUE) + "…(" + s.length + " chars)" : s;
    } catch (e) {
        return "<unprintable>";
    }
}

function _str(v) {
    return v === null || v === undefined ? null : _cap(v.toString());
}

// A java.util.Set as a JS array. Set.toArray() through the bridge never
// returned on f982678d (Android 16, frida-java-bridge 7.1.0) and hung the
// app's main thread, so walk the iterator.
function _items(set) {
    var out = [];
    var it = set.iterator();
    while (it.hasNext()) out.push(it.next());
    return out;
}

// Plain fields of an android.content.Intent; extras only when they unparcel.
function describeIntent(intent) {
    if (intent === null || intent === undefined) return null;
    var out = {};
    try { out.action = _str(intent.getAction()); } catch (e) {}
    try { out.data = _str(intent.getDataString()); } catch (e) {}
    try { out.type = _str(intent.getType()); } catch (e) {}
    try {
        var component = intent.getComponent();
        out.component = component ? _str(component.flattenToShortString()) : null;
    } catch (e) {}
    try { out.package = _str(intent.getPackage()); } catch (e) {}
    try {
        var categories = intent.getCategories();
        out.categories = categories ? _items(categories).map(function (c) { return _str(c); }) : [];
    } catch (e) {}
    try { out.flags = "0x" + (intent.getFlags() >>> 0).toString(16); } catch (e) {}
    try {
        var extras = intent.getExtras();
        if (extras) {
            var map = {};
            _items(extras.keySet()).forEach(function (key) {
                var k = String(key);
                if (CAPTURE_EXTRAS !== "true") { map[k] = "<hidden>"; return; }
                try { map[k] = _str(extras.get(k)); } catch (e) { map[k] = "<unreadable>"; }
            });
            out.extras = map;
        }
    } catch (e) {
        out.extras_error = String(e);
    }
    return out;
}

function pendingInfo(flags, intent) {
    var f = flags >>> 0;
    var described = describeIntent(intent) || {};
    // before Android 12 a PendingIntent without FLAG_IMMUTABLE is mutable
    var mutable = (f & FLAG_MUTABLE) !== 0 || (f & FLAG_IMMUTABLE) === 0;
    return {
        flags: "0x" + f.toString(16),
        mutable: mutable,
        implicit: mutable && !described.component && !described.package,
    };
}

// getIntent is called again and again for one intent; report each (activity,
// intent) pair once. Bounded: a long session sees many activities.
var MAX_SEEN = 4096;
var _seen = {};
var _seenCount = 0;
function firstSighting(id) {
    if (_seen[id]) return false;
    if (_seenCount >= MAX_SEEN) { _seen = {}; _seenCount = 0; }
    _seen[id] = true;
    _seenCount++;
    return true;
}

function report(direction, via, intent, extra) {
    var data = { direction: direction, via: via, intent: describeIntent(intent) };
    if (extra) for (var k in extra) data[k] = extra[k];
    send({ type: "intent", data: data });
}

// Hook every overload of cls.method that takes an Intent (or Intent[]).
function hookIntentArgs(cls, method, direction, via) {
    var target = cls[method];
    if (!target || !target.overloads) return;
    target.overloads.forEach(function (overload) {
        var types = (overload.argumentTypes || []).map(function (t) { return t.className; });
        var single = types.indexOf("android.content.Intent");
        var many = types.indexOf("[Landroid.content.Intent;");
        if (single < 0 && many < 0) return;
        overload.implementation = function () {
            try {
                if (single >= 0) report(direction, via, arguments[single]);
                else if (arguments[many]) {
                    for (var i = 0; i < arguments[many].length; i++) report(direction, via, arguments[many][i]);
                }
            } catch (e) {}
            return overload.apply(this, arguments);
        };
    });
}

Java.perform(function () {
    try {
        var Instrumentation = Java.use("android.app.Instrumentation");
        hookIntentArgs(Instrumentation, "execStartActivity", "out", "startActivity");
        hookIntentArgs(Instrumentation, "execStartActivities", "out", "startActivities");
    } catch (e) {}

    try {
        var ContextImpl = Java.use("android.app.ContextImpl");
        ["sendBroadcast", "sendBroadcastAsUser", "sendOrderedBroadcast", "sendOrderedBroadcastAsUser",
         "sendStickyBroadcast", "startService", "startForegroundService", "stopService",
         "bindService", "bindServiceAsUser", "bindIsolatedService"].forEach(function (name) {
            try { hookIntentArgs(ContextImpl, name, "out", name); } catch (e) {}
        });
    } catch (e) {}

    try {
        var PendingIntent = Java.use("android.app.PendingIntent");
        ["getActivity", "getBroadcast", "getService", "getForegroundService"].forEach(function (name) {
            var target = PendingIntent[name];
            if (!target || !target.overloads) return;
            target.overloads.forEach(function (overload) {
                var types = (overload.argumentTypes || []).map(function (t) { return t.className; });
                var at = types.indexOf("android.content.Intent");
                if (at < 0 || types[at + 1] !== "int") return;
                overload.implementation = function () {
                    try {
                        report("out", "PendingIntent." + name, arguments[at],
                               { pending: pendingInfo(arguments[at + 1], arguments[at]) });
                    } catch (e) {}
                    return overload.apply(this, arguments);
                };
            });
        });
    } catch (e) {}

    try {
        var Activity = Java.use("android.app.Activity");
        var System = Java.use("java.lang.System");
        Activity.getIntent.implementation = function () {
            var intent = this.getIntent();
            try {
                var id = System.identityHashCode(this) + ":" + System.identityHashCode(intent);
                if (firstSighting(id)) {
                    report("in", "getIntent", intent, { activity: String(this.getClass().getName()) });
                }
            } catch (e) {}
            return intent;
        };
        Activity.onNewIntent.overload("android.content.Intent").implementation = function (intent) {
            try { report("in", "onNewIntent", intent, { activity: String(this.getClass().getName()) }); } catch (e) {}
            return this.onNewIntent(intent);
        };
    } catch (e) {}
});

function _onConfig(message) {
    var c = (message && (message.payload || message.args)) || message || {};
    var capture = c.CAPTURE_EXTRAS !== undefined ? c.CAPTURE_EXTRAS : c.capture_extras;
    if (capture !== undefined) CAPTURE_EXTRAS = String(capture);
    var max = c.MAX_VALUE !== undefined ? c.MAX_VALUE : c.max_value;
    if (max !== undefined && parseInt(max, 10) >= 0) MAX_VALUE = parseInt(max, 10);
    recv("config", _onConfig);
}
recv("config", _onConfig);
