// webview_debug.js
// Turn on WebView remote debugging in the app and keep it on, so its pages
// open in chrome://inspect, and report the JavaScript bridges it exposes.
//
// Usage: frida -U -f <package> -l webview_debug.js
//   then: adb forward tcp:9222 localabstract:webview_devtools_remote_<pid>
//   and open chrome://inspect (or http://127.0.0.1:9222/json) on the host.
// Config: {type:'config', LOG_LOADS:'false'}
//   LOG_LOADS  'false' stops the load events (default 'true')
//
// Message contract: {type:'webview', data:{event, ...}}
//   event 'debugging'  enabled: true, socket, forward (after the first enable)
//   event 'kept_on'    the app asked to turn debugging off; the call was changed to true
//   event 'js_interface' name, class: an addJavascriptInterface bridge
//   event 'load'       url: WebView.loadUrl

var announced = false;
var LOG_LOADS = "true";

function socketName() {
    var pid = typeof Process !== "undefined" ? Process.id : "<pid>";
    return "webview_devtools_remote_" + pid;
}

function announce() {
    if (announced) return;
    announced = true;
    var socket = socketName();
    send({ type: "webview", data: { event: "debugging", enabled: true, socket: socket,
                                    forward: "adb forward tcp:9222 localabstract:" + socket } });
}

function onMain(fn) {
    if (typeof Java.scheduleOnMainThread === "function") Java.scheduleOnMainThread(fn);
    else fn();
}

Java.perform(function () {
    var WebView = Java.use("android.webkit.WebView");
    var setDebugging = WebView.setWebContentsDebuggingEnabled;

    setDebugging.implementation = function (enabled) {
        if (!enabled) send({ type: "webview", data: { event: "kept_on" } });
        WebView.setWebContentsDebuggingEnabled(true);  // from inside the hook: the original
        announce();
    };

    function enable() {
        try {
            WebView.setWebContentsDebuggingEnabled(true);
        } catch (e) {
            send({ type: "webview", data: { event: "error", error: String(e) } });
        }
    }

    // The WebView provider may not load before the app does: enable on the
    // main thread now, and again as the first WebView is built.
    onMain(enable);
    WebView.$init.overloads.forEach(function (overload) {
        overload.implementation = function () {
            var result = overload.apply(this, arguments);
            if (!announced) enable();
            return result;
        };
    });

    try {
        WebView.addJavascriptInterface.implementation = function (object, name) {
            var cls = null;
            try { cls = String(object.getClass().getName()); } catch (e) {}
            send({ type: "webview", data: { event: "js_interface", name: String(name), class: cls } });
            return this.addJavascriptInterface(object, name);
        };
    } catch (e) {}

    try {
        WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
            if (LOG_LOADS === "true") send({ type: "webview", data: { event: "load", url: String(url) } });
            return this.loadUrl(url);
        };
    } catch (e) {}
});

function _onConfig(message) {
    var c = (message && (message.payload || message.args)) || message || {};
    var loads = c.LOG_LOADS !== undefined ? c.LOG_LOADS : c.log_loads;
    if (loads !== undefined) LOG_LOADS = String(loads);
    recv("config", _onConfig);
}
recv("config", _onConfig);
