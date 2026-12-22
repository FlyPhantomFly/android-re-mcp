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
pytestmark = pytest.mark.skipif(not NODE, reason="needs node")

# A stub of the frida-java-bridge surface the scripts touch. Every Java.use() call hands out a new
# wrapper, as the bridge does, and a method call through a wrapper runs the hooked implementation.
_HARNESS = r"""
const vm = require("vm");
const fs = require("fs");
const sent = [];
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
        if (prop === "class") return {getDeclaredMethods: () => []};
        if (prop === "$dispose") return () => {};
        const m = methodOf(name, prop);
        // as in frida: a call from inside the implementation reaches the original
        const callable = function (...args) {
            if (m.impl && !m.active) {
                m.active = true;
                try { return m.impl.apply(this, args); } finally { m.active = false; }
            }
            return m.orig ? m.orig.apply(this, args) : undefined;
        };
        const overload = {set implementation(f) { m.impl = f; }, get implementation() { return m.impl; }};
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
};
const ctx = {Java, send: (m) => sent.push(m), recv: (n, cb) => { onConfig = cb; }, console, Date, String, JSON};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
module.exports = {ctx, sent, classes, config: (c) => onConfig({payload: c})};
"""


def _run(script: str, body: str) -> object:
    """Load SRC/<script> in the harness, run *body* (JS, may use h.ctx/h.sent/h.config), print its JSON result."""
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
                               h.config({{{var}: "x"}}); return [a, b, h.ctx.{var}];""")
        assert got == [12, 40, 40], script


def test_trace_class_only_traces():
    # it also made java.net.Socket.isConnected return true in the app it was observing
    result = _run("trace_class.js", r"""
        const socket = Java._classes["java.net.Socket"];
        return socket && socket.methods.isConnected ? socket.methods.isConnected.impl !== null : false;
    """)
    assert result is False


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
