"""WP9 tests for adb_send_intent: argv construction (quoting, extras
typing, flag combining) and the success/denial/failure output checks.

Hermetic: a fake adb logs its argv and answers scripted am output.
"""

from __future__ import annotations

import os
import stat

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod


@pytest.fixture()
def am_script(monkeypatch, tmp_path):
    """A fake adb that logs argv and answers per-command from a dict."""
    log = tmp_path / "argv.log"

    def install(responses: dict[str, str] | None = None,
                rc: dict[str, int] | None = None):
        if log.exists():
            log.unlink()
        responses = responses or {}
        rc_map = rc or {}
        bin_dir = tmp_path / f"bin-{len(list(tmp_path.iterdir()))}"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        lines = [
            "#!/bin/sh",
            'for a in "$@"; do printf \'%s\\n\' "$a" >> "' + str(log) + '"; done',
            'printf \'%s\\n\' __END__ >> "' + str(log) + '"',
            'case "$*" in',
        ]
        for pattern, payload in responses.items():
            safe = pattern.replace('"', '\\"')
            code = rc_map.get(pattern, 0)
            lines.append(f'  *"{safe}"*) printf \'%s\' "{payload}"; exit {code} ;;')
        lines.append('  *) exit 0 ;;')
        lines.append("esac")
        adb.write_text("\n".join(lines) + "\n")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        return log

    return install


def _calls(log) -> list[list[str]]:
    if not log.exists():
        return []
    calls: list[list[str]] = []
    current: list[str] = []
    for line in log.read_text().splitlines():
        if line == "__END__":
            calls.append(current)
            current = []
        else:
            current.append(line)
    return calls


def _am_call(log):
    calls = _calls(log)
    return next(c for c in calls if "am" in c)


def test_send_intent_view_activity_argv(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity",
        "action": "android.intent.action.VIEW",
        "data": "https://example.com/a b?q=1&x=;y",
    })
    assert result["status"] == "ok", result
    call = _am_call(log)
    # NEW_TASK is always added for activities.
    assert call[-1] == str(device_mod._INTENT_FLAG_VALUES["FLAG_ACTIVITY_NEW_TASK"])
    assert call[call.index("-a") + 1] == "'android.intent.action.VIEW'"
    data_index = call.index("-d")
    quoted = call[data_index + 1]
    assert quoted.startswith("'") and quoted.endswith("'")
    # The whole URI travels as one single-quoted word (spaces, &, ; intact).
    assert "example.com/a b?q=1&x=;y" in quoted
    # The scheme is lowercased.
    assert quoted.startswith("'https://")


def test_send_intent_scheme_is_lowercased(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity", "action": "android.intent.action.VIEW",
        "data": "HTTPS://example.com",
    })
    assert result["status"] == "ok", result
    call = _am_call(log)
    assert call[call.index("-d") + 1] == "'https://example.com'"


def test_send_intent_requires_a_target(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({"type": "activity"})
    assert result["status"] == "error"
    assert result["reason"] == "invalid_argument"
    assert not _calls(log)


@pytest.mark.parametrize("intent_type,verb", [
    ("activity", "start"),
    ("broadcast", "broadcast"),
    ("service", "start-service"),
])
def test_send_intent_type_picks_the_am_verb(am_script, intent_type, verb):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": intent_type, "action": "android.intent.action.MAIN",
    })
    assert result["status"] == "ok", result
    call = _am_call(log)
    assert ["shell", "am", verb][:2] == call[:2][:2]
    assert call[2] == verb


def test_send_intent_component_package_mime_flags_argv(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity",
        "component": "com.example.app/.MainActivity",
        "package": "com.example.app",
        "mime_type": "text/plain",
        "flags": ["FLAG_ACTIVITY_SINGLE_TOP", "FLAG_ACTIVITY_CLEAR_TOP"],
    })
    assert result["status"] == "ok", result
    call = _am_call(log)
    assert call[call.index("-n") + 1] == "'com.example.app/.MainActivity'"
    assert call[call.index("-p") + 1] == "'com.example.app'"
    assert call[call.index("-t") + 1] == "'text/plain'"
    expected = (device_mod._INTENT_FLAG_VALUES["FLAG_ACTIVITY_NEW_TASK"]
                | device_mod._INTENT_FLAG_VALUES["FLAG_ACTIVITY_SINGLE_TOP"]
                | device_mod._INTENT_FLAG_VALUES["FLAG_ACTIVITY_CLEAR_TOP"])
    assert call[call.index("-f") + 1] == str(expected)


def test_send_intent_unknown_flag_is_refused(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity", "action": "x", "flags": ["FLAG_NOT_A_THING"],
    })
    assert result["status"] == "error"
    assert result["reason"] == "invalid_argument"
    assert "FLAG_NOT_A_THING" in result["error"]
    assert not _calls(log)


def test_send_intent_deprecated_flag_notes(am_script):
    am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity", "action": "x",
        "flags": ["FLAG_ACTIVITY_CLEAR_WHEN_TASK_RESET"],
    })
    assert result["status"] == "ok", result
    assert any("deprecated" in note for note in result["output"]["notes"])


def test_send_intent_extras_typing_and_esa_escaping(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "broadcast", "action": "com.example.SEND",
        "extras": {
            "str": "hello world", "i": 42, "l": 5000000000, "f": 1.5,
            "d": 2.5, "b": True, "whole": 7.0,
            "arr": ["a,b", "c\\d"],
        },
    })
    assert result["status"] == "ok", result
    call = _am_call(log)
    joined = " ".join(call)
    assert "--es 'str' 'hello world'" in joined
    assert "--ei 'i' 42" in joined
    assert "--el 'l' 5000000000" in joined
    assert "--ed 'd' 2.5" in joined
    assert "--ez 'b' true" in joined
    assert "--ei 'whole' 7" in joined
    # --esa: backslashes and commas are escaped inside each element.
    assert "--esa 'arr' 'a\\,b,c\\\\d'" in joined


def test_send_intent_extras_types_override(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "broadcast", "action": "com.example.SEND",
        "extras": {"n": 5},
        "extras_types": {"n": "long"},
    })
    assert result["status"] == "ok", result
    assert "--el 'n' 5" in " ".join(_am_call(log))


def test_send_intent_high_bit_flag_is_sent_signed(am_script):
    """am -f parses a signed int; 0x80000000 as 2147483648 is a NumberFormatException."""
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "broadcast", "action": "com.example.SEND",
        "flags": ["FLAG_RECEIVER_OFFLOAD", "FLAG_RECEIVER_FOREGROUND"],
    })
    assert result["status"] == "ok", result
    call = _am_call(log)
    assert call[call.index("-f") + 1] == str(0x80000000 + 0x10000000 - 2 ** 32)


@pytest.mark.parametrize("value, override", [
    ("false", "boolean"),   # a truthy string must not become --ez true
    ("abc", "int"),         # used to raise ValueError inside the handler
    (2 ** 40, "int"),       # does not fit int32
    (1.5, "long"),
    (True, "int"),
    ([1], "string"),
])
def test_send_intent_override_must_fit_the_value(am_script, value, override):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "broadcast", "action": "com.example.SEND",
        "extras": {"k": value}, "extras_types": {"k": override},
    })
    assert result["status"] == "error", result
    assert result["reason"] == "invalid_argument"
    assert not _calls(log)


def test_send_intent_override_accepts_fitting_values(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "broadcast", "action": "com.example.SEND",
        "extras": {"b": False, "f": 2, "s": 7},
        "extras_types": {"b": "boolean", "f": "float", "s": "string"},
    })
    assert result["status"] == "ok", result
    joined = " ".join(_am_call(log))
    assert "--ez 'b' false" in joined
    assert "--ef 'f' 2.0" in joined
    assert "--es 's' '7'" in joined


def test_send_intent_bad_extra_type_refused(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "broadcast", "action": "x",
        "extras": {"n": {"nested": 1}},
    })
    assert result["status"] == "error"
    assert result["reason"] == "invalid_argument"
    assert not _calls(log)


def test_send_intent_bad_extras_type_name_refused(am_script):
    log = am_script()
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "broadcast", "action": "x",
        "extras": {"n": 5}, "extras_types": {"n": "float128"},
    })
    assert result["status"] == "error"
    assert not _calls(log)


def test_send_intent_permission_denial(am_script):
    am_script({
        "am": "Starting: Intent { act=x }\n\n"
              "SecurityException: Permission Denial: starting Intent requires "
              "android.permission.START_ANY_ACTIVITY\n",
    })
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity", "action": "x",
    })
    assert result["status"] == "error"
    assert result["reason"] == "am_permission_denied"
    assert "android.permission.START_ANY_ACTIVITY" in result["error"]


def test_send_intent_exit_zero_without_effect_is_an_error(am_script):
    """adb exits 0 even when am refuses; an Error: line is the tell."""
    am_script({"am": "Error: Activity not started, unable to resolve Intent\n"})
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity", "action": "x",
    })
    assert result["status"] == "error"
    assert result["reason"] == "am_failed"
    assert "unable to resolve Intent" in result["error"]


def test_send_intent_success_carries_raw(am_script):
    am_script({"am": "Starting: Intent { act=x }\n"})
    result = device_mod.DeviceHandler().adb_send_intent({
        "type": "activity", "action": "x",
    })
    assert result["status"] == "ok"
    assert "Starting: Intent" in result["output"]["raw"]


# ── guard rules ──────────────────────────────────────────────────────────

def test_guard_intent_shapes():
    guard.validate("adb_send_intent", {"type": "activity", "action": "x"})
    guard.validate("adb_send_intent", {
        "type": "activity", "component": "com.example.app/.MainActivity",
    })
    guard.validate("adb_send_intent", {"type": "activity", "data": "https://x/y"})
    for bad in (
        {"type": "activity", "component": "nodot"},
        {"type": "activity", "component": "a/b", "data": "no-scheme-uri"},
        {"type": "activity", "action": "x", "extras": [1, 2]},
        {"type": "activity", "action": "x", "extras_types": {"k": "char"}},
        {"type": "activity", "action": "x", "flags": "FLAG_ACTIVITY_NEW_TASK"},
        {"type": "activity", "action": "x", "data": "bad uri\nwith newline"},
    ):
        with pytest.raises(guard.GuardError):
            guard.validate("adb_send_intent", bad)
