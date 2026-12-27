"""java_oracle.js, the oracle and java_inspect tools' agent: its pure helpers (types, argument plans,
base64, result rendering, overload choice) and the HandlerThread dispatch, run under node."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from android_re_mcp.clitools import find_cli

AGENT = Path(__file__).resolve().parents[1] / "src" / "android_re_mcp" / "frida_scripts" / "src" / "java_oracle.js"
NODE = find_cli("node")

_HARNESS = r"""
const vm = require("vm"), fs = require("fs");
const ctx = {String, JSON, Number, Math, Array, Object, Error, Date, parseInt, isFinite, Buffer, console};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[process.argv.length - 1], "utf8"), ctx);
const result = (function () { BODY })();
process.stdout.write(JSON.stringify(result));
"""


@pytest.fixture(autouse=True)
def _require_node():
    if not NODE:
        pytest.skip("needs node")


def _agent(body: str) -> object:
    out = subprocess.run([NODE, "-e", _HARNESS.replace("BODY", body), "--", str(AGENT)],
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_type_names_read_both_spellings():
    out = _agent(r"""
        return ["[B", "byte[]", "[Ljava.lang.String;", "java.lang.String[]", "[[I", "int[][]", " int "].map(ctx.typeName)
            .concat([ctx.splitParams(""), ctx.splitParams(null), ctx.splitParams("int, [B ,java.lang.String")]);
    """)
    assert out == ["byte[]", "byte[]", "java.lang.String[]", "java.lang.String[]", "int[][]", "int[][]", "int",
                   [], None, ["int", "byte[]", "java.lang.String"]]


def test_argument_plans_check_ranges_and_types():
    out = _agent(r"""
        const errs = [];
        const tryPlan = (t, v) => { try { return ctx.plan(t, v); } catch (e) { errs.push(t + ": " + e.message); return null; } };
        const ok = [
            tryPlan("int", 7), tryPlan("int", "12"), tryPlan("byte", 255), tryPlan("char", "x"), tryPlan("char", 65),
            tryPlan("long", 9007199254740991), tryPlan("java.lang.Integer", {"$int": 3}), tryPlan("java.lang.String", null),
            tryPlan("java.lang.String", {"$string": "s"}), tryPlan("int", {"$int": 4}),
        ];
        [["int", 2147483648], ["int", 1.5], ["int", "zz"], ["byte", 256], ["boolean", 1], ["long", 9007199254740992],
         ["java.lang.String", 5], ["com.x.Foo", {}], ["int[]", 5]].forEach((c) => tryPlan(c[0], c[1]));
        return {ok, errs};
    """)
    assert out["ok"] == [
        {"k": "box", "p": "int", "v": 7}, {"k": "box", "p": "int", "v": 12}, {"k": "box", "p": "byte", "v": -1},
        {"k": "box", "p": "char", "v": "x"}, {"k": "box", "p": "char", "v": "A"},
        {"k": "box", "p": "long", "v": 9007199254740991}, {"k": "box", "p": "int", "v": 3}, {"k": "null"},
        {"k": "string", "v": "s"}, {"k": "box", "p": "int", "v": 4},
    ]
    assert out["errs"] == [
        "int: expected int, got 2147483648", "int: expected int, got 1.5", 'int: expected int, got "zz"',
        "byte: expected byte, got 256", "boolean: expected boolean, got 1",
        "long: expected long (a safe integer), got 9007199254740992",
        "java.lang.String: expected a string for java.lang.String, got 5",
        "com.x.Foo: parameter type com.x.Foo takes null only", "int[]: expected an array for int[]",
    ]


def test_byte_arrays_and_objects_plan_from_json():
    out = _agent(r"""
        return [
            ctx.plan("byte[]", {"$bytesHex": "0A:0b 0c"}), ctx.plan("[B", {"$bytes": [1, 255, -1]}), ctx.plan("byte[]", [104, 105]),
            ctx.plan("java.lang.Object[]", ["a", 7, 5000000000, 1.5, true, {"$long": 5}, {"$bytesHex": "ff"}, null, [1]]),
            ctx.plan("int[]", [1, 2]), ctx.plan("java.lang.String[]", ["x", null]),
            (() => { try { ctx.plan("byte[]", {"$bytesHex": "abc"}); } catch (e) { return e.message; } })(),
            (() => { try { ctx.plan("java.lang.Object", {"k": 1}); } catch (e) { return e.message; } })(),
        ];
    """)
    assert out[0] == {"k": "bytes", "hex": "0a0b0c"}
    assert out[1] == {"k": "bytes", "hex": "01ffff"} and out[2] == {"k": "bytes", "hex": "6869"}
    assert out[3] == {"k": "oarray", "elem": "java.lang.Object", "items": [
        {"k": "string", "v": "a"}, {"k": "box", "p": "int", "v": 7}, {"k": "box", "p": "long", "v": 5000000000},
        {"k": "box", "p": "double", "v": 1.5}, {"k": "box", "p": "boolean", "v": True},
        {"k": "box", "p": "long", "v": 5}, {"k": "bytes", "hex": "ff"}, {"k": "null"},
        {"k": "oarray", "elem": "java.lang.Object", "items": [{"k": "box", "p": "int", "v": 1}]}]}
    assert out[4] == {"k": "parray", "p": "int", "items": [1, 2]}
    assert out[5] == {"k": "oarray", "elem": "java.lang.String", "items": [{"k": "string", "v": "x"}, {"k": "null"}]}
    assert out[6].startswith("bad $bytesHex") and out[7].startswith("cannot pass")


def test_base64_conversion_round_trips_every_length():
    out = _agent(r"""
        const bad = [];
        for (let n = 0; n < 70; n++) {
            const bytes = Buffer.from(Array.from({length: n}, (_, i) => (i * 37 + n) & 0xff));
            const hex = bytes.toString("hex");
            if (ctx.hexToB64(hex) !== bytes.toString("base64")) bad.push("enc " + n);
            if (ctx.b64ToHex(bytes.toString("base64")) !== hex) bad.push("dec " + n);
            if (ctx.b64ToHex(bytes.toString("base64").replace(/(.{4})/g, "$1\n")) !== hex) bad.push("wrapped " + n);
        }
        return bad;
    """)
    assert out == []


# A fake reflection reader: arrays are {cls, items}, strings plain, boxes {cls, s}.
_READER = r"""
const R = {
    className: (o) => typeof o === "string" ? "java.lang.String" : o.cls,
    length: (a) => a.items.length,
    item: (a, i) => a.items[i],
    bytesHex: (a, n) => a.items.slice(0, n).map((b) => ((b & 0xff) + 256).toString(16).slice(1)).join(""),
    str: (o) => typeof o === "string" ? o : (o.s !== undefined ? o.s : "obj@" + o.cls),
};
"""


def test_results_render_bounded():
    out = _agent(_READER + r"""
        const nested = (d) => d === 0 ? "leaf" : {cls: "[Ljava.lang.Object;", items: [nested(d - 1)]};
        return {
            str: ctx.render("x".repeat(5000), R, 0),
            bytes: ctx.render({cls: "[B", items: Array(70000).fill(255)}, R, 0),
            small: ctx.render({cls: "[B", items: [1, 2]}, R, 0),
            items: ctx.render({cls: "[Ljava.lang.String;", items: Array(300).fill("s")}, R, 0),
            deep: JSON.stringify(ctx.render(nested(6), R, 0)),
            boxes: [ctx.render({cls: "java.lang.Integer", s: "7"}, R, 0), ctx.render({cls: "java.lang.Long", s: "9007199254740993"}, R, 0),
                    ctx.render({cls: "java.lang.Boolean", s: "true"}, R, 0), ctx.render({cls: "java.lang.Double", s: "NaN"}, R, 0),
                    ctx.render({cls: "java.lang.Character", s: "c"}, R, 0)],
            obj: ctx.render({cls: "java.util.UUID", s: "u-1"}, R, 0),
            nul: ctx.render(null, R, 0),
        };
    """)
    assert out["str"]["truncated"] is True and out["str"]["length"] == 5000 and len(out["str"]["value"]) == 4096
    assert out["bytes"]["length"] == 70000 and out["bytes"]["truncated"] is True and len(out["bytes"]["$bytesHex"]) == 131072
    assert out["small"] == {"$bytesHex": "0102", "length": 2}
    assert out["items"]["length"] == 300 and len(out["items"]["items"]) == 256 and out["items"]["truncated"] is True
    assert out["deep"] == '[[[[{"$class":"java.lang.Object[]","length":1,"truncated":true}]]]]'
    assert out["boxes"] == [7, "9007199254740993", True, "NaN", "c"]  # a long past 2**53 stays exact as text
    assert out["obj"] == {"$class": "java.util.UUID", "toString": "u-1"} and out["nul"] is None


def test_overload_choice_fails_loudly():
    out = _agent(r"""
        const types = (s) => s.map((c) => ({className: c}));
        const cls = {valueOf: {overloads: [{argumentTypes: types(["int"]), type: 2}, {argumentTypes: types(["[C"]), type: 2},
                                           {argumentTypes: types(["java.lang.Object"]), type: 2}]},
                     run: {overloads: [{argumentTypes: [], type: 3}]}};
        const tryChoose = (n, p) => { try { return ctx.chooseOverload(cls, n, p); } catch (e) { return e.message; } };
        return [tryChoose("valueOf", undefined), tryChoose("valueOf", "char[]"), tryChoose("valueOf", "[C"),
                tryChoose("valueOf", "long"), tryChoose("run", null), tryChoose("nope", null)];
    """)
    assert out[0] == "method valueOf has 3 overloads; pick one with params: int | char[] | java.lang.Object"
    assert out[1] == out[2] == {"params": ["char[]"], "static": True}
    assert out[3] == "no overload valueOf(long); there are: int | char[] | java.lang.Object"
    assert out[4] == {"params": [], "static": False} and out[5] == "no method nope"


def test_the_thread_hook_runs_only_its_own_threads():
    out = _agent(r"""
        const log = [];
        let impl = null;
        ctx.Java = {
            use: (name) => {
                if (name === "android.os.HandlerThread") return {onLooperPrepared: {set implementation(f) { impl = f; }}};
                throw new Error("ClassNotFoundException: " + name);
            },
            enumerateClassLoadersSync: () => [],
        };
        ctx.ensureThreadHook();
        const thread = (name) => ({getName: () => name, onLooperPrepared: () => log.push("original " + name),
                                   quitSafely: () => log.push("quit " + name)});
        impl.call(thread("RenderThread"));
        ctx.remember(5, {state: "running", started: Date.now()});
        ctx.taskQueue[5] = {className: "no.Such", method: "m"};
        impl.call(thread("android-re-mcp-oracle-5"));
        return {log, entry: ctx.calls[5], queued: Object.keys(ctx.taskQueue)};
    """)
    assert out["log"] == ["original RenderThread", "quit android-re-mcp-oracle-5"]
    assert out["entry"]["state"] == "failed" and out["entry"]["error"] == "class not found in any loader: no.Such"
    assert out["queued"] == []


def test_old_calls_are_forgotten_but_running_ones_kept():
    out = _agent(r"""
        ctx.remember(1, {state: "running"});
        for (let i = 2; i <= 70; i++) ctx.remember(i, {state: "done"});
        return Object.keys(ctx.calls).map(Number);
    """)
    assert 1 in out and len(out) == 64 and 2 not in out
