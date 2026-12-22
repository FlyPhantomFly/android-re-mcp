// trace_class.js
// Trace every declared method of one Java class: arguments, return value and
// any exception, sent as {type:'trace_class', data:{...}} events.
// Usage: frida_run_script with script_name 'trace_class'.
// Config: {type:'config', CLASS_NAME:'java.net.Socket'}  (class to trace; java.net.Socket by default)

var TARGET_CLASS = "java.net.Socket";
var MAX_STR = 300;
var traced = {};

function _str(value) {
    if (value === null || value === undefined) return null;
    var text;
    try {
        text = String(value);
    } catch (e) {
        return "<unprintable>";
    }
    return text.length > MAX_STR ? text.slice(0, MAX_STR) + "..." : text;
}

function _emit(event) {
    try {
        send({ type: "trace_class", data: event });
    } catch (e) {}
}

function traceClass(targetClass) {
    if (traced[targetClass]) return;
    var hook;
    try {
        hook = Java.use(targetClass);
    } catch (e) {
        _emit({ event: "error", class: targetClass, error: _str(e) });
        return;
    }
    traced[targetClass] = true;

    // the bridge's own member list: calling Class.getDeclaredMethods() through
    // the bridge killed the target (SIGSEGV) on Android 16 with bridge 7.1.0,
    // and so does looking up the raw <init>/<clinit> names it lists
    hook.$ownMembers.forEach(function (name) {
        if (name.charAt(0) === "<") return;
        var member;
        try {
            member = hook[name];
        } catch (e) {
            return;
        }
        if (member && Array.isArray(member.overloads)) traceMethod(hook, targetClass, name);
    });
}

function traceMethod(hook, targetClass, name) {
    var label = targetClass + "." + name;
    var overloads = hook[name].overloads;
    overloads.forEach(function (overload) {
        try {
            overload.implementation = function () {
                var args = [];
                for (var j = 0; j < arguments.length; j++) args.push(_str(arguments[j]));
                var result;
                try {
                    // the original of this exact overload, never the dispatcher
                    result = overload.apply(this, arguments);
                } catch (e) {
                    _emit({ event: "call", method: label, args: args, threw: _str(e) });
                    throw e; // the app sees its own exception
                }
                _emit({ event: "call", method: label, args: args, returns: _str(result) });
                return result;
            };
        } catch (e) {
            _emit({ event: "skipped", method: label, error: _str(e) });
        }
    });
    _emit({ event: "tracing", method: label, overloads: overloads.length });
}

Java.perform(function () {
    traceClass(TARGET_CLASS);
});

// Config protocol: trace a different class after load
function _onConfig(message) {
    var c = (message && (message.payload || message.args)) || message || {};
    var next = c.CLASS_NAME || c.class_name;
    if (typeof next === "string" && next.length) {
        TARGET_CLASS = next;
        Java.perform(function () { traceClass(TARGET_CLASS); });
    }
    recv("config", _onConfig);
}
recv("config", _onConfig);
