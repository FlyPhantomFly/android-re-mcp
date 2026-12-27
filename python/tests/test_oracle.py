"""The oracle and java_inspect tools: the pure core ported from AndroidDecryptHub's oracle.ts (its
own test cases first), the JavaScript semantics the port keeps, and the handler's session rules."""

from __future__ import annotations

import json

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import dynamic as dyn
from android_re_mcp.handlers import oracle as o
from android_re_mcp.handlers.dynamic import DynamicHandler

JDGS = json.dumps([json.dumps({"b1": "app-key", "b4": "AAA=", "b5": "deadbeef", "b7": "123"},
                              separators=(",", ":"))], separators=(",", ":"))
REPLY = {"ok": True, "className": "X", "method": "entry", "returnType": "java.lang.Object[]", "result": JDGS}


# ── AndroidDecryptHub's oracle.test.ts and oracle_stability.test.ts ─────────

def test_a_path_walks_strings_arrays_and_object_keys():
    assert o.get_path(REPLY, "result[0].b5") == "deadbeef"
    assert o.get_path({"a": {"b": [10, 20]}}, "a.b[1]") == 20
    assert o.get_path({"a": "[1,2]"}, "a[0]") == 1  # a JSON string is parsed on the way
    assert o.get_path(REPLY, "result[0].nope") is o.UNDEFINED
    assert o.get_path(None, "a") is o.UNDEFINED


def test_set_path_is_immutable_and_creates_the_containers_a_path_needs():
    args = [101, [{"$bytesHex": "4142"}, "x", "eid"]]
    nxt = o.set_path(args, "[1][0].$bytesHex", "4344")
    assert nxt[1][0]["$bytesHex"] == "4344"
    assert args[1][0]["$bytesHex"] == "4142"  # the template is untouched
    assert o.set_path({}, "a.b[0].c", 7)["a"]["b"][0]["c"] == 7
    assert o.set_path([1, 2], "[0]", 9) == [9, 2]


def test_the_diff_names_the_fields_that_move_the_output_and_the_ones_that_never_did():
    res = o.summarize_diff("deadbeef", [
        {"label": "same", "patches": [{"path": "[2]", "value": "other-eid"}], "value": "deadbeef"},
        {"label": "moved", "patches": [{"path": "[1][0].$bytesHex", "value": "ff"}], "value": "0badc0de"},
        {"label": "two fields", "patches": [{"path": "[3]", "value": "1.1"}, {"path": "[4]", "value": "zzz"}],
         "value": "deadbeef"},
    ])
    assert res["sensitive"] == ["[1][0].$bytesHex"]
    assert res["insensitive"] == ["[2]"]
    assert [r["same"] for r in res["rows"]] == [True, False, True]
    assert len(res["rows"][2]["changedPaths"]) == 2  # several patches never attribute sensitivity


class FakeAgent:
    """invoke(spec, args) over a list of replies; records every call's arguments."""

    def __init__(self, values=None, fail=None):
        self.values = values or [json.dumps([{"b5": "v1"}])]
        self.fail = fail
        self.calls: list = []

    def __call__(self, spec, args):
        self.calls.append(json.loads(json.dumps(args)))
        if self.fail:
            return {"ok": False, "error": self.fail}
        v = self.values[min(len(self.calls) - 1, len(self.values) - 1)]
        return {"ok": True, "reply": {"result": v}}


SPEC = {"className": "com.x.Bridge", "method": "entry", "params": "int,java.lang.Object[]", "field": "",
        "args": [101, [{"$bytesHex": "41"}], "eid"]}


def test_record_keeps_the_exact_arguments_replay_patches_them_and_diff_compares():
    store, fake = o.Templates(), FakeAgent()
    rec = o.record(store, fake, SPEC, "result[0].b5", session="s1")
    assert rec["ok"] and rec["baseline"] == "v1" and fake.calls[0][0] == 101
    rep = o.replay(store.get(rec["id"]), fake, [{"path": "[1][0].$bytesHex", "value": "42"}])
    assert rep["ok"] and fake.calls[1][1][0]["$bytesHex"] == "42"
    assert fake.calls[0][1][0]["$bytesHex"] == "41" and store.get(rec["id"])["args"][1][0]["$bytesHex"] == "41"
    d = o.diff(store.get(rec["id"]), fake, [{"label": "same", "patches": [{"path": "[2]", "value": "eid2"}]},
                                            {"label": "bumped", "patches": [{"path": "[1][0].$bytesHex", "value": "43"}]}])
    assert d["ok"] and len(d["diff"]["rows"]) == 2
    assert len(store.listed()) == 1 and "result" not in store.listed()[0] and "session" not in store.listed()[0]
    assert store.drop(rec["id"]) is True and store.listed() == []


def test_a_failed_call_is_reported_with_the_targets_own_error():
    rec = o.record(o.Templates(), FakeAgent(fail="java.lang.IllegalStateException: nope"),
                   {**SPEC, "args": []}, "result", session="s1")
    assert rec["ok"] is False and "nope" in rec["error"]


def _stability(record_values, replay_values, repeat):
    store = o.Templates()
    rec = o.record(store, FakeAgent([json.dumps([{"b5": v}]) for v in record_values]), {**SPEC, "args": []},
                   "result[0].b5", session="s1")
    return o.stability(store.get(rec["id"]), FakeAgent([json.dumps([{"b5": v}]) for v in replay_values]), repeat, [])


def test_a_pure_facade_answers_the_same_value_on_every_replay():
    st = _stability(["v1"], ["v1"], 3)
    assert st["ok"] and st["stable"] is True and st["distinct"] == 1 and st["runs"] == 3 and st["firstDiff"] is None


def test_hidden_state_is_reported_as_unstable_with_the_first_differing_path():
    st = _stability(["v1", "v2"], ["v2", "v1", "v2"], 3)
    assert st["stable"] is False and st["distinct"] == 2 and st["firstDiff"] == "<root>"
    assert st["extract"] == "result[0].b5"


def test_repeat_is_clamped_so_one_call_cannot_spin_the_target_forever():
    assert _stability(["v1"], ["v1"], 100)["runs"] == 8
    assert _stability(["v1"], ["v1"], 0)["runs"] == 3
    assert _stability(["v1"], ["v1"], -5)["runs"] == 3


def test_first_difference_walks_objects_and_arrays_and_names_the_deepest_path():
    assert o.first_difference({"a": 1}, {"a": 1}) is None
    assert o.first_difference({"a": [1, 2]}, {"a": [1, 3]}) == "a[1]"
    assert o.first_difference({"a": {"b": "x"}}, {"a": {"b": "y"}}) == "a.b"
    assert o.first_difference({"a": 1}, {"b": 1}) == "a"
    assert o.first_difference(None, {"a": 1}) == "<root>"


# ── JavaScript semantics the port keeps (each checked against oracle.ts by a parity fuzz) ──

def test_equality_follows_json_stringify():
    assert o.js_stringify(1.0) == o.js_stringify(1) == "1"
    assert o.js_stringify(2**53 + 1) == o.js_stringify(2**53)  # one double in JavaScript
    assert o.js_stringify({"b": 1, "1": 2, "0": 3}) == '{"0":3,"1":2,"b":1}'  # integer keys first
    assert o.js_stringify({"b": 1, "a": 2}) != o.js_stringify({"a": 2, "b": 1})  # insertion order counts
    assert o.js_stringify([o.UNDEFINED]) == "[null]" and o.js_stringify({"a": o.UNDEFINED}) == "{}"
    assert o.js_stringify(o.UNDEFINED) is None


def test_first_difference_is_strict_about_types():
    assert o.first_difference(True, 1) == "<root>"  # === never equates true and 1
    assert o.first_difference([1], {"0": 1}) is None  # an array and an object compared key by key
    assert o.first_difference(2**53 + 1, 2**53) is None


def test_array_indexes_follow_number():
    assert o.get_path([10, 20], " 1") == 20 and o.get_path([10, 20], "0x1") == 20
    assert o.get_path([10, 20], "1.5") is o.UNDEFINED and o.get_path([10, 20], "-1") is o.UNDEFINED
    # a named key on an array is dropped, as JSON drops it in the TypeScript
    assert o.to_json(o.set_path([1], "[0].x", 2)) == [{"x": 2}]
    assert o.to_json(o.set_path([1], "name", 2)) == [1]
    assert o.to_json(o.set_path([], "[2]", 7)) == [None, None, 7]


def test_a_huge_index_is_refused_instead_of_growing_the_array():
    with pytest.raises(o.OracleError, match="above 4096"):
        o.set_path([], "[4097]", 1)
    assert len(o.set_path([], "[4096]", 1)) == 4097


def test_a_patch_without_value_drops_the_key():
    store, fake = o.Templates(), FakeAgent()
    rec = o.record(store, fake, {**SPEC, "args": [{"a": 1, "b": 2}]}, "result", session="s1")
    o.replay(store.get(rec["id"]), fake, [{"path": "[0].a"}])
    assert fake.calls[1] == [{"b": 2}]


def test_templates_are_capped():
    store = o.Templates()
    for _ in range(o.MAX_TEMPLATES):
        store.add({"args": []})
    with pytest.raises(o.OracleError, match="drop one first"):
        store.add({"args": []})


# ── handler: session rules, timeout, guard ──────────────────────────────────

class _Exports:
    def __init__(self, states):
        self.states = states
        self.specs: list = []

    def call(self, spec):
        self.specs.append(spec)
        return {"ok": True, "callId": len(self.specs), "detached": True}

    def result(self, call_id):
        return self.states(call_id, self.specs[call_id - 1])

    def inspect(self, spec):
        return {"ok": True, "action": spec["action"], "className": spec["className"]}


class _Script:
    def __init__(self, exports):
        self.exports_sync = exports
        self.loaded = 0

    def load(self):
        self.loaded += 1


@pytest.fixture
def handler(monkeypatch):
    exports = _Exports(lambda cid, spec: {"state": "done", "result": {"result": "r:" + json.dumps(spec["args"])}})
    created: list = []

    def fake_agent(session, source):
        assert "frida-java-bridge" in source  # the bundled java_oracle agent
        created.append(_Script(exports))
        return created[-1]

    monkeypatch.setattr(dyn, "create_agent", fake_agent)
    h = DynamicHandler()
    h._frida_session = object()
    h.created = created
    h.exports = exports
    return h


def _record(h, **extra):
    return h.oracle({"action": "record", "class_name": "a.B", "method": "m", "args": [1], **extra})


def test_oracle_needs_a_session():
    r = DynamicHandler().oracle({"action": "record", "class_name": "a.B", "method": "m"})
    assert r["status"] == "error" and r["reason"] == "no_session"


def test_oracle_loads_one_agent_per_session_and_marks_old_templates_stale(handler):
    rec = _record(handler)
    assert rec["status"] == "ok" and rec["output"]["baseline"] == "r:[1]"
    assert handler.oracle({"action": "replay", "id": 1, "patches": [{"path": "[0]", "value": 2}]})["output"]["value"] == "r:[2]"
    assert len(handler.created) == 1 and handler.created[0].loaded == 1
    handler.frida_detach({})
    assert handler.oracle({"action": "replay", "id": 1})["reason"] == "no_session"
    handler._frida_session = object()  # a new attach or spawn
    r = handler.oracle({"action": "replay", "id": 1})
    assert r["status"] == "error" and r["reason"] == "stale_oracle" and "record it again" in r["error"]
    assert handler.oracle({"action": "list"})["output"]["oracles"][0]["stale"] is True
    assert _record(handler)["status"] == "ok" and len(handler.created) == 2  # a fresh agent for the new session


def test_oracle_times_out_without_waiting_for_the_target(handler):
    handler.exports.states = lambda cid, spec: {"state": "running"}
    r = _record(handler, timeout_ms=100)
    assert r["status"] == "error" and r["reason"] == "call_timeout"
    assert "android-re-mcp-oracle-1" in r["error"] and r["output"]["call"]["state"] == "running"


def test_oracle_reports_the_targets_exception(handler):
    handler.exports.states = lambda cid, spec: {"state": "failed", "error": "java.lang.NumberFormatException: x"}
    r = _record(handler)
    assert r["reason"] == "call_failed" and r["error"] == "java.lang.NumberFormatException: x"


def test_oracle_passes_the_spec_the_agent_expects(handler):
    _record(handler, params="int", field="INSTANCE")
    assert handler.exports.specs[0] == {"className": "a.B", "method": "m", "params": "int", "field": "INSTANCE",
                                        "args": [1], "detach": True}
    _record(handler)
    assert handler.exports.specs[1]["params"] is None  # omitted: the only overload


def test_oracle_drop_and_unknown_ids(handler):
    _record(handler)
    assert handler.oracle({"action": "replay", "id": 9})["reason"] == "unknown_oracle"
    assert handler.oracle({"action": "drop", "id": 9})["reason"] == "unknown_oracle"
    assert handler.oracle({"action": "drop", "id": 1})["output"] == {"dropped": 1, "id": 1}
    _record(handler)
    _record(handler)
    assert handler.oracle({"action": "drop"})["output"] == {"dropped": 2, "all": True}


def test_java_inspect_invoke_goes_through_the_detached_call(handler):
    r = handler.java_inspect({"action": "invoke", "class_name": "a.B", "method": "get", "field": "I"})
    assert r["status"] == "ok" and handler.exports.specs[0]["params"] == "" and handler.exports.specs[0]["args"] == []
    assert handler.java_inspect({"action": "enum", "class_name": "a.B"})["output"]["className"] == "a.B"


@pytest.mark.parametrize(("args", "message"), [
    ({"action": "record", "method": "m"}, "needs class_name"),
    ({"action": "record", "class_name": "a.B"}, "needs method"),
    ({"action": "record", "class_name": "../B", "method": "m"}, "dotted Java class name"),
    ({"action": "record", "class_name": "a.B", "method": "<init>"}, "Java member name"),
    ({"action": "record", "class_name": "a.B", "method": "m", "params": "int);x"}, "Java type names"),
    ({"action": "record", "class_name": "a.B", "method": "m", "args": {"a": 1}}, "must be an array"),
    ({"action": "replay", "id": 1, "patches": [{"value": 1}]}, "string 'path'"),
    ({"action": "replay", "id": 1, "patches": [{"path": "a" * 513}]}, "1 to 512"),
    ({"action": "diff", "id": 1, "variants": [{"label": "x", "patches": [], "extra": 1}]}, "variants[0]"),
    ({"action": "diff", "id": 1, "variants": [{}] * 33}, "at most 32"),
    ({"action": "record", "class_name": "a.B", "method": "m", "args": ["x" * (1 << 20)]}, "1 MiB"),
    ({"action": "record", "class_name": "a.B", "method": "m", "timeout_ms": 10}, "between 100"),
    ({"action": "boom"}, "'action' must be one of"),
])
def test_guard_refuses_bad_oracle_arguments(monkeypatch, args, message):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "runtime-extra")
    with pytest.raises(guard.GuardError, match=message.replace("(", r"\(").replace("[", r"\[")):
        guard.validate("oracle", args)


def test_java_inspect_needs_class_name(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "runtime-extra")
    with pytest.raises(guard.GuardError, match="needs class_name"):
        guard.validate("java_inspect", {"action": "enum"})


def test_the_tools_are_in_the_runtime_extra_group(monkeypatch):
    assert guard.tool_group("oracle") == guard.tool_group("java_inspect") == "runtime-extra"
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "")
    with pytest.raises(guard.GuardError, match="runtime-extra"):
        guard.validate("oracle", {"action": "list"})
