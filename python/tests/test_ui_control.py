"""Hermetic tests for the UI control tools (ui_tap/swipe/text/key and
ui_tap_text/ui_tap_id/ui_wait_for).

No device: a fake `adb` script on PATH logs its argv and answers
uiautomator dumps with fixture XML (same style as test_adb_ui_dump.py), and
the polling tests stub `_adb` with a fake clock.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import os
import stat
import textwrap
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from android_re_mcp.handlers import device as device_mod


@pytest.fixture(autouse=True)
def _ui_group_on(monkeypatch):
    """These tests exercise the UI tools, which sit in the opt-in ui group."""
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "ui")

UI_XML = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="0">
      <node index="0" text="" resource-id="" class="android.widget.FrameLayout"
            package="com.example.notes" content-desc=""
            clickable="false" scrollable="false" checked="false"
            bounds="[0,0][1080,2400]">
        <node index="0" text="Notes" resource-id="com.example.notes:id/title"
              class="android.widget.TextView" package="com.example.notes"
              content-desc="" clickable="false" bounds="[42,110][300,180]"/>
        <node index="1" text="" resource-id="com.example.notes:id/fab"
              class="android.widget.Button" package="com.example.notes"
              content-desc="Add note" clickable="true"
              bounds="[900,2200][1050,2350]"/>
        <node index="2" text="Item" resource-id="" class="android.widget.TextView"
              package="com.example.notes" content-desc=""
              bounds="[10,300][110,340]"/>
        <node index="3" text="Item" resource-id="" class="android.widget.TextView"
              package="com.example.notes" content-desc=""
              bounds="[10,400][110,440]"/>
        <node index="4" text="" resource-id="com.example.notes:id/nameless"
              class="android.view.View" package="com.example.notes" content-desc=""
              bounds="[0,500][100,600]"/>
      </node>
    </hierarchy>
""")

UI_XML_NO_MATCH = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="0">
      <node index="0" text="Other" resource-id="com.example.notes:id/title"
            class="android.widget.TextView" package="com.example.notes"
            bounds="[42,110][300,180]"/>
    </hierarchy>
""")


@pytest.fixture()
def make_adb(monkeypatch, tmp_path):
    log = tmp_path / "argv.log"

    def install(xml: str = UI_XML, body: str | None = None):
        if log.exists():
            log.unlink()
        bin_dir = tmp_path / f"bin-{len(list(tmp_path.iterdir()))}"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        if body is None:
            script = (
                "#!/bin/sh\n"
                f'for a in "$@"; do printf \'%s\\n\' "$a" >> "{log}"; done\n'
                f'printf \'%s\\n\' __END__ >> "{log}"\n'
                "cat <<'XMLEOF'\n" + xml + "XMLEOF\n"
            )
        else:
            script = "#!/bin/sh\n" + body
        adb.write_text(script)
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


async def _until(reached, timeout: float = 15.0) -> None:
    """Wait for a state instead of sleeping a fixed time, which a busy host outlasts."""
    deadline = time.monotonic() + timeout
    while not reached():
        assert time.monotonic() < deadline, "the expected state was never reached"
        await asyncio.sleep(0.02)


def _fake_clock(monkeypatch):
    clock = {"t": 0.0}

    def sleep(seconds):
        clock["t"] += seconds

    class FakeTime:
        """Only the device module sees it: subprocess polls a child with the real
        time.sleep, and a process-wide fake let that loop run the clock out under load."""

        monotonic = staticmethod(lambda: clock["t"])

        def __getattr__(self, name):
            return getattr(time, name)

    fake = FakeTime()
    fake.sleep = sleep
    monkeypatch.setattr(device_mod, "time", fake)
    return clock


# ── raw input wrappers ────────────────────────────────────────────────────

def test_ui_tap_runs_input_tap_with_serial(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap({"x": 250, "y": 600, "serial": "emulator-5"})
    assert out["status"] == "ok", out
    assert out["output"]["x"] == 250 and out["output"]["y"] == 600
    assert _calls(log) == [["-s", "emulator-5", "shell", "input", "tap", "250", "600"]]


@pytest.mark.parametrize("args", [
    {"x": -1, "y": 5},
    {"x": 5, "y": 100001},
    {"x": "abc", "y": 5},
    {"x": True, "y": 5},
    {"y": 5},
    {"x": 5},
])
def test_ui_tap_refuses_bad_coordinates_before_adb(make_adb, args):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap(args)
    assert out["status"] == "error", out
    assert not _calls(log), "adb ran despite invalid coordinates"


def test_ui_swipe_default_and_custom_duration(make_adb):
    log = make_adb()
    handler = device_mod.DeviceHandler()
    out = handler.ui_swipe({"x1": 10, "y1": 20, "x2": 30, "y2": 40})
    assert out["status"] == "ok", out
    assert out["output"]["duration_ms"] == 300
    assert _calls(log) == [["shell", "input", "swipe", "10", "20", "30", "40", "300"]]

    log = make_adb()
    out = handler.ui_swipe({"x1": 10, "y1": 20, "x2": 30, "y2": 40, "duration_ms": 150})
    assert out["status"] == "ok", out
    assert out["output"]["duration_ms"] == 150
    assert _calls(log) == [["shell", "input", "swipe", "10", "20", "30", "40", "150"]]


@pytest.mark.parametrize("args", [
    {"x1": -1, "y1": 0, "x2": 1, "y2": 1},
    {"x1": 0, "y1": 0, "x2": 1, "y2": 1, "duration_ms": 0},
    {"x1": 0, "y1": 0, "x2": 1},
])
def test_ui_swipe_refuses_bad_arguments_before_adb(make_adb, args):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_swipe(args)
    assert out["status"] == "error", out
    assert not _calls(log)


def test_ui_text_quotes_metacharacters_and_spends_spaces_as_percent_s(make_adb):
    log = make_adb()
    handler = device_mod.DeviceHandler()
    out = handler.ui_text({"text": "hello world; rm -rf /"})
    assert out["status"] == "ok", out
    assert out["output"]["text"] == "hello world; rm -rf /"
    # The whole text is one single-quoted shell word; spaces became %s, and
    # the ';' is inside the quotes so the device shell treats it as data.
    assert _calls(log) == [["shell", "input", "text",
                            "'hello%sworld;%srm%s-rf%s/'"]]

    log = make_adb()
    out = handler.ui_text({"text": "it's ok"})
    assert out["status"] == "ok", out
    assert _calls(log) == [["shell", "input", "text", "'it'\\''s%sok'"]]


@pytest.mark.parametrize("text", ["", "nul\x00byte", "esc\x1b[0m"])
def test_ui_text_refuses_empty_nul_and_control_chars(make_adb, text):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_text({"text": text})
    assert out["status"] == "error", out
    assert not _calls(log)


def test_ui_text_names_offending_control_characters(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_text({"text": "a\x00b\x07c"})
    assert out["status"] == "error"
    assert "U+0000" in out["error"] and "U+0007" in out["error"]
    assert not _calls(log)


def test_ui_text_multiline_types_enter_and_tab(make_adb):
    """WP3.5: newline → KEYCODE_ENTER, tab → KEYCODE_TAB, CRLF collapses."""
    log = make_adb()
    handler = device_mod.DeviceHandler()
    out = handler.ui_text({"text": "line1\nline2\tcol\r\nline3"})
    assert out["status"] == "ok", out
    assert _calls(log) == [
        ["shell", "input", "text", "'line1'"],
        ["shell", "input", "keyevent", "KEYCODE_ENTER"],
        ["shell", "input", "text", "'line2'"],
        ["shell", "input", "keyevent", "KEYCODE_TAB"],
        ["shell", "input", "text", "'col'"],
        ["shell", "input", "keyevent", "KEYCODE_ENTER"],
        ["shell", "input", "text", "'line3'"],
    ]


def test_ui_text_dead_key_accents_travel_the_ascii_path(make_adb):
    """WP3.2: é/ñ/ü type via `input text` as dead-key mark + base."""
    log = make_adb()
    handler = device_mod.DeviceHandler()
    out = handler.ui_text({"text": "café naïve"})
    assert out["status"] == "ok", out
    assert _calls(log) == [
        ["shell", "input", "text", "'caf\u0301e%sna\u0308ive'"],
    ]
    log = make_adb()
    out = handler.ui_text({"text": "Ü"})
    assert out["status"] == "ok", out
    assert _calls(log) == [["shell", "input", "text", "'\u0308U'"]]


def test_ui_text_dead_key_model_exhaustive():
    """WP3.2: the payload plan decodes back to the exact requested text.

    Every combination of %/space/accent chars for lengths 1-5, plus the
    five accents, mirrors Android-MCP's device-model test.
    """
    import itertools

    alphabet = ["%", "s", " ", "a", "\u0301", "\u0300", "\u0302", "\u0303",
                "\u0308", "e"]
    for length in range(1, 6):
        for combo in itertools.product(alphabet, repeat=length):
            text = "".join(combo)
            rewritten = device_mod._dead_key_rewrite(text)
            if rewritten is None:
                continue  # a non-compose-able char: the ADBKeyboard chain runs
            # The rewrite can never create a literal %s that was not there.
            plan = device_mod._text_plan(rewritten)
            if plan is None:
                continue  # unrepresentable %s: same refusal as before WP3
            # The core invariant: each `input text` call decodes back to its
            # segment of the rewrite, so the device composes mark+base into
            # exactly the requested text.
            decoded = "".join(
                payload.replace("%s", " ") for payload in plan
            )
            assert decoded == rewritten


def test_ui_text_dead_key_rewrite_never_creates_percent_s():
    for char, mark in (("é", "\u0301"), ("è", "\u0300"), ("ê", "\u0302"),
                       ("ñ", "\u0303"), ("ü", "\u0308")):
        rewritten = device_mod._dead_key_rewrite(char)
        assert rewritten is not None
        assert rewritten == mark + rewritten[1]
        assert "%s" not in rewritten


def test_ui_text_non_ascii_still_needs_the_keyboard_for_cedilla(monkeypatch, tmp_path):
    """ç/ß/å/ø/CJK/emoji are not compose-able: ADBKeyboard chain unchanged."""
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=False),
        name="bin-adbk-missing-cedilla",
    )
    handler_result = _mcp_result("ui_text", {"text": "garçon"})
    assert handler_result.isError is True
    body = _body(handler_result)
    assert body["reason"] == "non_ascii_no_fallback"
    assert not _input_text_calls(_calls(log))


def _script_adb_call(log_path: Path, body: str, name: str):
    import stat as stat_mod

    bin_dir = log_path.parent / name
    bin_dir.mkdir(exist_ok=True)
    adb = bin_dir / "adb"
    adb.write_text("#!/bin/sh\n" + body)
    adb.chmod(adb.stat().st_mode | stat_mod.S_IEXEC)
    return bin_dir


def test_ui_key_normalizes_names_and_accepts_numbers(make_adb):
    handler = device_mod.DeviceHandler()

    log = make_adb()
    out = handler.ui_key({"key": "KEYCODE_BACK"})
    assert out["status"] == "ok", out
    assert out["output"]["key"] == "KEYCODE_BACK"
    assert _calls(log) == [["shell", "input", "keyevent", "KEYCODE_BACK"]]

    log = make_adb()
    out = handler.ui_key({"key": "HOME"})
    assert out["status"] == "ok", out
    assert out["output"]["key"] == "KEYCODE_HOME"
    assert _calls(log) == [["shell", "input", "keyevent", "KEYCODE_HOME"]]

    log = make_adb()
    out = handler.ui_key({"key": "4"})
    assert out["status"] == "ok", out
    assert _calls(log) == [["shell", "input", "keyevent", "4"]]


@pytest.mark.parametrize("key", ["", "home", "HOME; id", "-4", "HOME x", None])
def test_ui_key_refuses_bad_keycodes_before_adb(make_adb, key):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_key({"key": key})
    assert out["status"] == "error", out
    assert not _calls(log)


def test_input_failure_is_reported(make_adb):
    make_adb(body="echo 'Exception: no such thing' >&2\nexit 1\n")
    out = device_mod.DeviceHandler().ui_tap({"x": 1, "y": 2})
    assert out["status"] == "error"
    assert "no such thing" in out["error"]


# ── bounds-based helpers ──────────────────────────────────────────────────

def test_ui_tap_text_taps_bounds_centre_by_text_or_desc(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_text({"text": "Add note"})
    assert out["status"] == "ok", out
    assert out["output"]["x"] == 975 and out["output"]["y"] == 2275
    assert out["output"]["bounds"] == "[900,2200][1050,2350]"
    assert out["output"]["element"]["desc"] == "Add note"
    assert _calls(log) == [
        ["exec-out", "uiautomator", "dump", "/dev/tty"],
        ["shell", "input", "tap", "975", "2275"],
    ]

    # A TextView with text (not clickable) is tappable at its centre too.
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_text({"text": "Notes"})
    assert out["status"] == "ok", out
    assert (out["output"]["x"], out["output"]["y"]) == (171, 145)


def test_ui_tap_text_nth_selects_among_matches(make_adb):
    handler = device_mod.DeviceHandler()

    log = make_adb()
    out = handler.ui_tap_text({"text": "Item"})
    assert out["status"] == "ok", out
    assert (out["output"]["x"], out["output"]["y"]) == (60, 320)
    assert out["output"]["match_count"] == 2

    log = make_adb()
    out = handler.ui_tap_text({"text": "Item", "nth": 1})
    assert out["status"] == "ok", out
    assert (out["output"]["x"], out["output"]["y"]) == (60, 420)

    log = make_adb()
    out = handler.ui_tap_text({"text": "Item", "nth": 2})
    assert out["status"] == "error" and "out of range" in out["error"]
    assert len(_calls(log)) == 1, "no tap should run when nth is out of range"


def test_ui_tap_text_reports_missing_label_without_tapping(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_text({"text": "Does not exist"})
    assert out["status"] == "error"
    assert "no UI element" in out["error"]
    assert len(_calls(log)) == 1


def test_ui_tap_id_taps_resource_id_including_id_only_nodes(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_id({"resource_id": "com.example.notes:id/fab"})
    assert out["status"] == "ok", out
    assert (out["output"]["x"], out["output"]["y"]) == (975, 2275)
    assert _calls(log)[1] == ["shell", "input", "tap", "975", "2275"]

    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_id({"resource_id": "com.example.notes:id/nameless"})
    assert out["status"] == "ok", out
    assert (out["output"]["x"], out["output"]["y"]) == (50, 550)

    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_id({"resource_id": "com.example.notes:id/nope"})
    assert out["status"] == "error" and "no UI element" in out["error"]
    assert len(_calls(log)) == 1


def test_adb_ui_dump_lists_resource_id_only_nodes(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().adb_ui_dump({})
    assert out["status"] == "ok"
    assert "id=com.example.notes:id/nameless" in out["output"]["report"]


# ── ui_wait_for ───────────────────────────────────────────────────────────

def test_ui_wait_for_returns_immediately_when_present(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_wait_for({"text": "Add note", "timeout_s": 5})
    assert out["status"] == "ok", out
    assert out["output"]["found"] is True
    assert out["output"]["element"]["desc"] == "Add note"
    assert len(_calls(log)) == 1, "one dump is enough when the element is visible"


def test_ui_wait_for_matches_resource_id(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().ui_wait_for({"resource_id": "com.example.notes:id/fab"})
    assert out["status"] == "ok", out
    assert out["output"]["element"]["id"] == "com.example.notes:id/fab"


def test_ui_wait_for_polls_until_the_element_appears(monkeypatch):
    _fake_clock(monkeypatch)
    responses = [UI_XML_NO_MATCH, UI_XML]
    calls: list = []

    def fake_adb(*args, serial=None, timeout=120):  # noqa: ARG001
        calls.append(args)
        xml = responses[min(len(calls) - 1, len(responses) - 1)]
        return SimpleNamespace(returncode=0, stdout=xml, stderr="")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    out = device_mod.DeviceHandler().ui_wait_for(
        {"text": "Add note", "timeout_s": 2, "interval_ms": 500},
    )
    assert out["status"] == "ok", out
    assert out["output"]["elapsed_s"] == 0.5
    assert len(calls) == 2


def test_ui_wait_for_times_out_with_last_poll_info(monkeypatch):
    _fake_clock(monkeypatch)
    calls: list = []

    def fake_adb(*args, serial=None, timeout=120):  # noqa: ARG001
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout=UI_XML_NO_MATCH, stderr="")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    out = device_mod.DeviceHandler().ui_wait_for(
        {"text": "Add note", "timeout_s": 1, "interval_ms": 500},
    )
    assert out["status"] == "error"
    assert "timed out after 1s" in out["error"]
    assert out["output"]["elapsed_s"] == 1.0
    assert out["output"]["element_count"] == 1
    assert out["output"]["package"] == "com.example.notes"
    assert out["reason"] == "timeout_condition"
    assert "reason=timeout_condition" in out["error"]
    # The hard deadline is checked before a dump: t=0 and t=0.5 dump, then
    # t=1.0 returns timeout without starting a third dump.
    assert len(calls) == 2


def test_ui_wait_for_retries_transient_dump_errors(monkeypatch):
    _fake_clock(monkeypatch)
    calls: list = []

    def fake_adb(*args, serial=None, timeout=120):  # noqa: ARG001
        calls.append(args)
        if args[:2] == ("exec-out", "uiautomator"):
            # Attempt 1: /dev/tty fails. Attempt 2: /dev/tty answers with XML.
            if len([c for c in calls if c[:2] == ("exec-out", "uiautomator")]) == 1:
                return SimpleNamespace(returncode=1, stdout="", stderr="ERROR: could not get idle state.")
            return SimpleNamespace(returncode=0, stdout=UI_XML, stderr="")
        if args == ("shell", "uiautomator", "dump"):
            # Fallback dump failed after rm; cat must not run (no stale XML).
            return SimpleNamespace(returncode=1, stdout="", stderr="ERROR: could not get idle state.")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(device_mod, "_adb", fake_adb)
    out = device_mod.DeviceHandler().ui_wait_for(
        {"text": "Add note", "timeout_s": 2, "interval_ms": 500},
    )
    assert out["status"] == "ok", out
    assert out["output"]["elapsed_s"] == 0.5
    # Attempt 1: exec-out, rm, failed dump (no cat); attempt 2: exec-out.
    assert len(calls) == 4
    assert ["shell", "cat", "/sdcard/window_dump.xml"] not in calls


def test_ui_wait_for_requires_a_target(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_wait_for({})
    assert out["status"] == "error"
    assert "requires 'text', 'resource_id', 'desc' or 'class_name'" in out["error"]
    assert not _calls(log)


@pytest.mark.parametrize("args", [
    {"text": "Add note", "timeout_s": 0},
    {"text": "Add note", "timeout_s": 121},
    {"text": "Add note", "interval_ms": 10},
    {"text": "Add note", "interval_ms": "abc"},
    {"text": ""},
])
def test_ui_wait_for_refuses_bad_timing_and_empty_text(make_adb, args):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_wait_for(args)
    assert out["status"] == "error", out
    assert not _calls(log)


# ── P0: hard deadline, cancellation cleanup, literal %s, ADBKeyboard ──────

def _script_adb(monkeypatch, tmp_path, body: str, name: str = "bin-script"):
    """Install a fake adb executable that logs argv and runs `body`."""
    log = tmp_path / f"{name}.log"
    bin_dir = tmp_path / name
    bin_dir.mkdir(exist_ok=True)
    adb = bin_dir / "adb"
    adb.write_text(
        "#!/bin/sh\n"
        f"for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"{log}\"; done\n"
        f"printf '%s\\n' __END__ >> \"{log}\"\n"
        + body
    )
    adb.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    return log


def _xml_response_body() -> str:
    return (
        "case \" $* \" in\n"
        "  *\" uiautomator dump /dev/tty \"*)\n"
        "    cat <<'XMLEOF'\n" + UI_XML + "XMLEOF\n"
        "    ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )


def _mcp_result(name: str, args: dict):
    """Call a tool through the real MCP server factory and return its result."""
    from mcp import types

    from android_re_mcp.server import create_server

    request = types.CallToolRequest(
        method="tools/call",
        params=types.CallToolRequestParams(name=name, arguments=args),
    )
    result = asyncio.run(
        create_server().request_handlers[types.CallToolRequest](request)
    ).root
    return result


def _body(result) -> dict:
    return json.loads(result.content[0].text)


def test_ui_wait_for_hard_deadline_kills_dump_and_cleans_up_through_mcp(
    monkeypatch, tmp_path
):
    log = _script_adb(
        monkeypatch, tmp_path,
        "case \" $* \" in\n"
        "  *\" uiautomator dump /dev/tty \"*) sleep 30 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        name="bin-slow-dump",
    )
    started = time.monotonic()
    result = _mcp_result("ui_wait_for", {"text": "Never", "timeout_s": 0.3})
    elapsed = time.monotonic() - started
    assert elapsed < 2.0, f"hard deadline not enforced promptly: {elapsed:.2f}s"
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "error"
    assert body["reason"] == "timeout_dump_killed"
    assert "reason=timeout_dump_killed" in body["error"]
    assert result.structuredContent == {
        "status": "error", "reason": "timeout_dump_killed",
    }
    calls = _calls(log)
    assert ["shell", "pkill", "-x", "uiautomator"] in calls


def test_ui_wait_for_timeout_condition_is_structured_error_through_mcp(
    monkeypatch, tmp_path
):
    log = _script_adb(monkeypatch, tmp_path, _xml_response_body(), name="bin-nomatch")
    # UI_XML matches "Add note", so waiting for an absent label hits the deadline.
    result = _mcp_result(
        "ui_wait_for",
        # one dump, then the long pause: the deadline never lands inside a dump
        {"text": "Never", "timeout_s": 3, "interval_ms": 10000},
    )
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "error"
    assert body["reason"] == "timeout_condition"
    assert "timed out after 3s" in body["error"]
    assert "reason=timeout_condition" in body["error"]
    assert result.structuredContent == {
        "status": "error", "reason": "timeout_condition",
    }
    assert len(_calls(log)) >= 1


def test_ui_wait_for_cancellation_kills_dump_cleans_up_and_returns_promptly(
    monkeypatch, tmp_path
):
    from mcp import types

    from android_re_mcp.server import create_server

    log = _script_adb(
        monkeypatch, tmp_path,
        "case \" $* \" in\n"
        "  *\" uiautomator dump /dev/tty \"*) sleep 30 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        name="bin-cancel-dump",
    )
    request = types.CallToolRequest(
        method="tools/call",
        params=types.CallToolRequestParams(
            name="ui_wait_for",
            arguments={"text": "Never", "timeout_s": 30},
        ),
    )
    def forbidden(*args, **kwargs):
        raise AssertionError("async cancellation cleanup called blocking _adb")

    monkeypatch.setattr(device_mod, "_adb", forbidden)
    handler = create_server().request_handlers[types.CallToolRequest]

    async def go():
        task = asyncio.create_task(handler(request))
        await _until(lambda: any("dump" in call for call in _calls(log)))
        started = time.monotonic()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return time.monotonic() - started

    cancel_elapsed = asyncio.run(go())
    assert cancel_elapsed < 2.0, f"cancellation cleanup stalled: {cancel_elapsed:.2f}s"
    assert ["shell", "pkill", "-x", "uiautomator"] in _calls(log)


def test_cancelling_adb_while_it_starts_kills_its_children(monkeypatch, tmp_path):
    """asyncio alone killed only adb and waited 30 s for the child holding the pipes."""
    log = _script_adb(monkeypatch, tmp_path, "sleep 30\n", name="bin-cancel-start")

    async def go():
        task = asyncio.create_task(device_mod._adb_async("devices"))
        real_popen, spawned = subprocess.Popen, []
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: spawned.append(1) or real_popen(*a, **k))
        while not spawned:
            await asyncio.sleep(0)
        # Spawned, but asyncio has not connected its pipes: block the loop until adb has a child.
        deadline = time.monotonic() + 10
        while not _calls(log) and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.3)
        started = time.monotonic()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return time.monotonic() - started

    assert asyncio.run(go()) < 5.0


def test_ui_wait_for_async_does_not_block_the_event_loop(monkeypatch, tmp_path):
    _script_adb(
        monkeypatch, tmp_path,
        "case \" $* \" in\n"
        "  *\" uiautomator dump /dev/tty \"*) sleep 0.4; cat <<'XMLEOF'\n"
        + UI_XML + "XMLEOF\n"
        "    ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        name="bin-slow-ok",
    )
    from android_re_mcp.server import _run_tool

    async def go():
        task = asyncio.create_task(
            _run_tool("ui_wait_for", {"text": "Add note", "timeout_s": 2},
                      {"ui_wait_for": device_mod.DeviceHandler().ui_wait_for_async}, {})
        )
        started = time.monotonic()
        await asyncio.sleep(0.1)
        tick = time.monotonic() - started
        assert task.done() is False
        result = await task
        return tick, result

    tick, result = asyncio.run(go())
    assert tick < 0.3, f"event loop blocked for {tick:.2f}s"
    assert result.isError is False
    assert _body(result)["status"] == "ok"


def test_concurrent_ui_wait_for_dumps_are_serialized(monkeypatch, tmp_path):
    order = tmp_path / "order.log"
    _script_adb(
        monkeypatch, tmp_path,
        "case \" $* \" in\n"
        "  *\" uiautomator dump /dev/tty \"*)\n"
        f"    echo START >> \"{order}\"\n"
        "    sleep 0.15\n"
        f"    echo END >> \"{order}\"\n"
        "    cat <<'XMLEOF'\n" + UI_XML + "XMLEOF\n"
        "    ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        name="bin-serialized",
    )
    from android_re_mcp.server import _run_tool

    handler = device_mod.DeviceHandler()
    dispatch = {"ui_wait_for": handler.ui_wait_for_async}

    async def go():
        return await asyncio.gather(
            _run_tool("ui_wait_for", {"text": "Add note", "timeout_s": 2}, dispatch, {}),
            _run_tool("ui_wait_for", {"text": "Notes", "timeout_s": 2}, dispatch, {}),
        )

    results = asyncio.run(go())
    assert all(r.isError is False for r in results)
    assert order.read_text().splitlines() == ["START", "END", "START", "END"]


def test_ui_text_literal_percent_s_splits_across_calls_through_mcp(
    monkeypatch, tmp_path
):
    log = _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-text")
    result = _mcp_result("ui_text", {"text": "50%sale"})
    assert result.isError is False
    body = _body(result)
    assert body["status"] == "ok"
    assert body["output"]["calls"] == 2
    calls = _calls(log)
    assert calls == [
        ["shell", "input", "text", "'50%'"],
        ["shell", "input", "text", "'sale'"],
    ]


def test_ui_text_literal_percent_s_with_spaces_reconstructs_exactly(
    monkeypatch, tmp_path
):
    log = _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-text-spaces")
    text = "a %s b%s c"
    result = _mcp_result("ui_text", {"text": text})
    assert result.isError is False
    payloads = []
    for call in _calls(log):
        assert call[:3] == ["shell", "input", "text"]
        raw = call[3]
        assert raw.startswith("'") and raw.endswith("'")
        payloads.append(raw[1:-1].replace("'\\''", "'"))
    assert "".join(p.replace("%s", " ") for p in payloads) == text
    # Three literal-%s occurrences split into three calls; each decodes back
    # to its segment before space encoding.
    assert payloads == ["a%s%", "s%sb%", "s%sc"]


def test_ui_text_plain_ascii_stays_one_call(monkeypatch, tmp_path):
    log = _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-text-one")
    result = _mcp_result("ui_text", {"text": "hello world"})
    assert result.isError is False
    assert _body(result)["output"]["calls"] == 1
    assert _calls(log) == [["shell", "input", "text", "'hello%sworld'"]]


def test_ui_text_percent_s_unrepresentable_is_structured_error(monkeypatch, tmp_path):
    log = _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-unrep")
    monkeypatch.setattr(device_mod, "_text_plan", lambda text: None)
    result = _mcp_result("ui_text", {"text": "50%sale"})
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "error"
    assert body["reason"] == "percent_s_unrepresentable"
    assert "reason=percent_s_unrepresentable" in body["error"]
    assert result.structuredContent == {
        "status": "error", "reason": "percent_s_unrepresentable",
    }
    assert _calls(log) == []


# A state marker file the fake adb touches when it sees `ime enable`, so the
# `ime list -s` poll observes the newly enabled IME (like a real device does).
def _enable_marker(tmp_path: Path) -> str:
    return str(tmp_path / "adbk-enabled-marker")


def _adbkeyboard_body(
    *,
    installed: bool = True,
    enabled: bool = False,
    active: str = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
    broadcast_rc: int = 0,
    broadcast_ack: bool = True,
    api: str | None = None,
    enable_works: bool = True,
    set_rc: int = 0,
    disable_rc: int = 0,
    connection: str | None = None,
    enable_marker: str = "/nonexistent-adbk-marker",
) -> str:
    """A stateful fake adb for the ADBKeyboard flow (WP3).

    `ime list -s -a` answers with every installed IME; `ime list -s` answers
    with the enabled set, which grows once the fake saw `ime enable` (the
    marker file, so the poll observes the change like a real device).
    `am broadcast` prints the `Broadcast completed` ack unless
    ``broadcast_ack=False``.
    """
    installed_list = (
        "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME\n"
        + ("com.android.adbkeyboard/.AdbIME\n" if installed else "")
    )
    enabled_list = (
        "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME\n"
        + ("com.android.adbkeyboard/.AdbIME\n" if enabled else "")
    )
    after_enable = (
        "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME\n"
        "com.android.adbkeyboard/.AdbIME\n"
    )
    if enable_works:
        enable_effect = f'printf x >> "{enable_marker}"\n'
    else:
        enable_effect = "exit 1\n"
    ack = "printf '%s\\n' 'Broadcast completed: result=0'\n" if broadcast_ack else ""
    api_branch = (
        f"  *\" getprop ro.build.version.sdk \"*) printf '%s\\n' '{api}' ;;\n"
        if api is not None else ""
    )
    connection_lines = {
        None: "",
        "null": "    printf '%s\\n' '      mStartedInputConnection=null'\n",
        "open": "    printf '%s\\n' '      mStartedInputConnection=IInputMethodWrapper@3'\n",
    }[connection]
    # The IME lists keep their real newlines: sh allows multi-line
    # single-quoted arguments, and printf '%s' prints them verbatim.
    return (
        "case \" $* \" in\n"
        "  *\" ime list -s -a \"*) printf '%s' '" + installed_list + "' ;;\n"
        "  *\" ime list -s \"*)\n"
        f"    if [ -f \"{enable_marker}\" ]; then printf '%s' '{after_enable}'; "
        f"else printf '%s' '{enabled_list}'; fi ;;\n"
        "  *\" ime enable \"*) " + enable_effect + " exit 0 ;;\n"
        "  *\" ime set \"*) exit " + str(set_rc) + " ;;\n"
        "  *\" ime disable \"*) exit " + str(disable_rc) + " ;;\n"
        "  *\" ime reset \"*) exit 0 ;;\n"
        "  *\" settings get secure default_input_method \"*) printf '%s\\n' '"
        + active + "' ;;\n"
        + api_branch
        + "  *\" am broadcast \"*) " + ack + "exit " + str(broadcast_rc) + " ;;\n"
        "  *\" dumpsys input_method \"*)\n"
        "    printf '%s\\n' '      mCurId=com.android.adbkeyboard/.AdbIME'\n"
        "    printf '%s\\n' '      mCurMethod=com.android.server.inputmethod.IInputMethodInvoker@1'\n"
        "    printf '%s\\n' '  mCurMethod=com.android.internal.inputmethod.IInputMethodSession$Stub$Proxy@2'\n"
        "    printf '%s\\n' '      mInputShown=true'\n"
        + connection_lines
        + "    ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )


def _input_text_calls(calls: list[list[str]]) -> list[list[str]]:
    return [c for c in calls if "input" in c and "text" in c]


def test_ui_text_non_ascii_uses_adbkeyboard_and_restores_ime(monkeypatch, tmp_path):
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True,
                          enable_marker=_enable_marker(tmp_path)),
        name="bin-adbk-enabled",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    body = _body(result)
    assert body["status"] == "ok"
    assert body["output"]["via"] == "adbkeyboard"
    assert body["output"]["chunks"] == 1
    calls = _calls(log)
    assert not _input_text_calls(calls)
    # Already enabled: no ime enable, no ime disable afterwards.
    assert not any(c[:3] == ["shell", "ime", "enable"] for c in calls)
    assert not any(c[:3] == ["shell", "ime", "disable"] for c in calls)
    set_idx = calls.index(
        ["shell", "ime", "set", "com.android.adbkeyboard/.AdbIME"]
    )
    broadcast_idx = calls.index(
        ["shell", "am", "broadcast", "-a", "ADB_INPUT_TEXT",
         "--es", "msg", "'ça'"]
    )
    restore_idx = calls.index([
        "shell", "ime", "set",
        "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
    ])
    assert set_idx < broadcast_idx < restore_idx
    assert ["shell", "cmd", "clipboard", "set", "''"] not in calls
    assert "clipboard_probe_error" not in body
    assert "clipboard_probe_error" not in body["output"]
    assert result.structuredContent is None


def test_ui_text_non_ascii_disabled_adbkeyboard_is_enabled_and_restored(
    monkeypatch, tmp_path
):
    """WP3.3: an installed-but-disabled ADBKeyboard is enabled, used, undone."""
    previous = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"
    marker = _enable_marker(tmp_path)
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=False, active=previous,
                          enable_marker=marker),
        name="bin-adbk-disabled",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    body = _body(result)
    assert body["status"] == "ok"
    assert body["output"]["via"] == "adbkeyboard"
    calls = _calls(log)
    assert not _input_text_calls(calls)
    enable_idx = calls.index(
        ["shell", "ime", "enable", "com.android.adbkeyboard/.AdbIME"]
    )
    set_idx = calls.index(
        ["shell", "ime", "set", "com.android.adbkeyboard/.AdbIME"]
    )
    broadcast_idx = calls.index(
        ["shell", "am", "broadcast", "-a", "ADB_INPUT_TEXT", "--es", "msg", "'ça'"]
    )
    restore_idx = calls.index(["shell", "ime", "set", previous])
    disable_idx = calls.index(["shell", "ime", "disable", "com.android.adbkeyboard/.AdbIME"])
    assert enable_idx < set_idx < broadcast_idx < restore_idx < disable_idx
    assert "warning" not in body["output"]


def test_ui_text_non_ascii_disabled_adbkeyboard_enable_failure_falls_back(
    monkeypatch, tmp_path
):
    """A failing `ime enable` falls through to the clipboard chain."""
    previous = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=False, active=previous,
                          enable_works=False),
        name="bin-adbk-enable-fail",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["reason"] == "non_ascii_no_fallback"
    assert body["adbkeyboard_available"] is True
    assert body["clipboard_available"] is False
    assert body["clipboard_probe_error"] == "unknown"
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert ["shell", "ime", "enable", "com.android.adbkeyboard/.AdbIME"] in calls
    # The IME was never selected and nothing was disabled afterwards.
    assert not any(c[:3] == ["shell", "ime", "disable"] for c in calls)


def test_ui_text_non_ascii_risky_characters_use_b64_broadcast(monkeypatch, tmp_path):
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True),
        name="bin-adbk-b64",
    )
    text = "ça; it's"
    result = _mcp_result("ui_text", {"text": text})
    assert result.isError is False, _body(result)
    calls = _calls(log)
    assert not _input_text_calls(calls)
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    assert ["shell", "am", "broadcast", "-a", "ADB_INPUT_B64",
            "--es", "msg", f"'{encoded}'"] in calls


@pytest.mark.parametrize("api", ["26", "28"])
def test_ui_text_non_ascii_oreo_pie_uses_b64_broadcast(
    monkeypatch, tmp_path, api
):
    """Oreo/Pie (API 26-28) broadcasts non-ASCII text via ADB_INPUT_B64."""
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True, api=api),
        name=f"bin-adbk-api{api}",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    calls = _calls(log)
    encoded = base64.b64encode("ça".encode("utf-8")).decode("ascii")
    assert ["shell", "getprop", "ro.build.version.sdk"] in calls
    assert ["shell", "am", "broadcast", "-a", "ADB_INPUT_B64",
            "--es", "msg", f"'{encoded}'"] in calls
    assert ["shell", "am", "broadcast", "-a", "ADB_INPUT_TEXT",
            "--es", "msg", "'ça'"] not in calls


@pytest.mark.parametrize("api", ["29", "30"])
def test_ui_text_non_ascii_modern_api_uses_text_broadcast(
    monkeypatch, tmp_path, api
):
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True, api=api),
        name=f"bin-adbk-api{api}",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    calls = _calls(log)
    assert ["shell", "getprop", "ro.build.version.sdk"] in calls
    assert ["shell", "am", "broadcast", "-a", "ADB_INPUT_TEXT",
            "--es", "msg", "'ça'"] in calls


def _structured_no_fallback(
    *,
    probe_error: str = "unknown",
    remedy: str = "install_adbkeyboard",
    adbkeyboard_available: bool = False,
) -> dict:
    return {
        "status": "error",
        "reason": "non_ascii_no_fallback",
        "attempted": ["adbkeyboard", "clipboard"],
        "adbkeyboard_available": adbkeyboard_available,
        "clipboard_available": False,
        "clipboard_probe_error": probe_error,
        "remedy": remedy,
    }


def test_ui_text_non_ascii_without_adbkeyboard_never_falls_back_to_input_text(
    monkeypatch, tmp_path
):
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=False, enabled=False),
        name="bin-adbk-missing",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "error"
    assert body["reason"] == "non_ascii_no_fallback"
    assert "ADBKeyboard" in body["error"]
    assert "clipboard-paste is not available" in body["error"]
    assert "Install and enable ADBKeyboard" in body["error"]
    assert "Android 10" not in body["error"]
    assert "reason=non_ascii_no_fallback" in body["error"]
    assert result.structuredContent == _structured_no_fallback()
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert not any("broadcast" in c for c in calls)
    # The clipboard probe ran (empty response => unavailable), but no text was
    # pushed there and KEYCODE_PASTE was not sent.
    assert ["shell", "cmd", "clipboard", "set", "''"] in calls
    assert ["shell", "cmd", "clipboard", "set", "'ça'"] not in calls
    assert ["shell", "input", "keyevent", "279"] not in calls


def test_ui_text_non_ascii_probe_transport_error_is_structured(
    monkeypatch, tmp_path
):
    """An ADBKeyboard probe failure falls through, never a protocol error."""
    _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-probe-err")

    async def boom(*args, **kwargs):
        raise asyncio.TimeoutError()

    monkeypatch.setattr(device_mod, "_adb_async", boom)
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "error"
    assert body["reason"] == "non_ascii_no_fallback"
    assert "reason=non_ascii_no_fallback" in body["error"]
    assert result.structuredContent == _structured_no_fallback(
        probe_error="transport",
        remedy="check_adb_connection_then_install_adbkeyboard",
    )
    assert "adb transport failure" in body["error"]
    assert "not implemented" not in body["error"]
    assert "Android build" not in body["error"]


def test_ui_text_non_ascii_sync_probe_timeout_is_structured(monkeypatch, tmp_path):
    _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-probe-sync-err")

    def boom(*args, **kwargs):
        raise device_mod.subprocess.TimeoutExpired("adb", 30)

    monkeypatch.setattr(device_mod, "_adb", boom)
    out = device_mod.DeviceHandler().ui_text({"text": "ça"})
    assert out["status"] == "error"
    assert out["reason"] == "non_ascii_no_fallback"
    assert out["attempted"] == ["adbkeyboard", "clipboard"]
    assert out["adbkeyboard_available"] is False
    assert out["clipboard_available"] is False
    assert out["clipboard_probe_error"] == "transport"
    assert out["remedy"] == "check_adb_connection_then_install_adbkeyboard"
    assert "adb transport failure" in out["error"]
    assert "not implemented" not in out["error"]


def _non_ascii_fallback_body(
    *,
    api: str = "28",
    probe_stdout: str = "Success",
    probe_stderr: str = "",
    probe_rc: int = 0,
    set_stdout: str = "",
    set_stderr: str = "",
    set_rc: int = 0,
    paste_rc: int = 0,
) -> str:
    def q(value: str) -> str:
        return "'" + value.replace("'", "'\"'\"'") + "'"

    return (
        "case \" $* \" in\n"
        "  *\" ime list -s \"*) printf '%s\\n' 'com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME' ;;\n"
        "  *\" pm list packages \"*) ;;\n"
        f"  *\" getprop ro.build.version.sdk \"*) printf '%s\\n' {q(api)} ;;\n"
        "  *\" cmd clipboard set '' \"*)\n"
        + (f"    printf '%s\\n' {q(probe_stdout)}\n" if probe_stdout else "")
        + (f"    printf '%s\\n' {q(probe_stderr)} >&2\n" if probe_stderr else "")
        + f"    exit {probe_rc} ;;\n"
        "  *\" cmd clipboard set \"*)\n"
        + (f"    printf '%s\\n' {q(set_stdout)}\n" if set_stdout else "")
        + (f"    printf '%s\\n' {q(set_stderr)} >&2\n" if set_stderr else "")
        + f"    exit {set_rc} ;;\n"
        f"  *\" input keyevent 279 \"*) exit {paste_rc} ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )


def test_ui_text_non_ascii_clipboard_probe_works_below_api_29(monkeypatch, tmp_path):
    """Clipboard is chosen from a real probe, never from ro.build.version.sdk."""
    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(api="28", probe_stdout="clipboard set ok"),
        name="bin-api28-clipboard-ok",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    body = _body(result)
    assert body["status"] == "ok"
    assert body["output"]["via"] == "clipboard"
    assert body["output"]["clipboard_overwritten"] is True
    assert body["output"]["message"] == (
        "ADBKeyboard is not installed or not enabled; used clipboard-paste fallback."
    )
    assert "clipboard_probe_error" not in body
    assert "clipboard_probe_error" not in body["output"]
    assert result.structuredContent is None
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert not any("getprop" in c for c in calls)
    probe = ["shell", "cmd", "clipboard", "set", "''"]
    set_text = ["shell", "cmd", "clipboard", "set", "'ça'"]
    paste = ["shell", "input", "keyevent", "279"]
    assert probe in calls
    assert set_text in calls
    assert paste in calls
    assert calls.index(probe) < calls.index(set_text) < calls.index(paste)


@pytest.mark.parametrize(
    ("probe_stdout", "probe_stderr", "probe_rc", "probe_error"),
    [
        ("", "", 0, "unknown"),  # empty response is not proof
        ("No shell command implementation.", "", 0, "not_implemented"),
        ("Unknown command: clipboard", "", 0, "not_implemented"),
        ("cmd: not found", "", 0, "not_implemented"),
        ("", "permission denied", 1, "unknown"),
    ],
)
def test_ui_text_non_ascii_clipboard_probe_failures_report_no_fallback(
    monkeypatch, tmp_path, probe_stdout, probe_stderr, probe_rc, probe_error
):
    safe_name = "".join(
        ch for ch in probe_stdout[:8] if ch.isalnum()
    ) or "empty"
    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(
            api="36", probe_stdout=probe_stdout, probe_stderr=probe_stderr,
            probe_rc=probe_rc,
        ),
        name=f"bin-clipboard-probe-fail-{probe_rc}-{safe_name}",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "error"
    assert body["reason"] == "non_ascii_no_fallback"
    assert "ADBKeyboard" in body["error"]
    assert "clipboard-paste is not available" in body["error"]
    assert "Android 10" not in body["error"]
    assert "reason=non_ascii_no_fallback" in body["error"]
    if probe_rc != 0 or not probe_stdout:
        assert "clipboard probe failed:" in body["error"]
    else:
        assert (
            "cmd clipboard set is not implemented on this Android build"
            in body["error"]
        )
    if probe_stdout == "No shell command implementation.":
        assert (
            "Non-ASCII input requires ADBKeyboard on this device. ADBKeyboard "
            "is not installed or not enabled, and clipboard-paste is not available (cmd "
            "clipboard set is not implemented on this Android build). Install "
            "and enable ADBKeyboard to enable non-ASCII input."
        ) in body["error"]
    assert result.structuredContent == _structured_no_fallback(
        probe_error=probe_error,
        remedy="install_adbkeyboard",
    )
    assert body["clipboard_probe_error"] == probe_error
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert ["shell", "cmd", "clipboard", "set", "''"] in calls
    assert ["shell", "cmd", "clipboard", "set", "'ça'"] not in calls
    assert ["shell", "input", "keyevent", "279"] not in calls


def test_ui_text_clipboard_probe_not_implemented_is_distinct(
    monkeypatch, tmp_path
):
    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(
            api="36", probe_stdout="No shell command implementation.",
        ),
        name="bin-clipboard-probe-not-impl",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert result.structuredContent == _structured_no_fallback(
        probe_error="not_implemented",
        remedy="install_adbkeyboard",
    )
    assert "not implemented on this Android build" in body["error"]
    assert "transport" not in body["error"]
    calls = _calls(log)
    assert ["shell", "cmd", "clipboard", "set", "''"] in calls
    assert ["shell", "cmd", "clipboard", "set", "'ça'"] not in calls


def test_ui_text_clipboard_probe_transport_failure_is_distinct(
    monkeypatch, tmp_path
):
    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(
            api="36", probe_stdout="", probe_stderr="error: device offline",
            probe_rc=1,
        ),
        name="bin-clipboard-probe-transport",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert result.structuredContent == _structured_no_fallback(
        probe_error="transport",
        remedy="check_adb_connection_then_install_adbkeyboard",
    )
    assert "clipboard probe could not be completed due to an adb transport failure" in body["error"]
    assert "not implemented" not in body["error"]
    assert "Android build" not in body["error"]
    assert "clipboard-paste is not available" not in body["error"]
    calls = _calls(log)
    assert ["shell", "cmd", "clipboard", "set", "''"] in calls
    assert ["shell", "cmd", "clipboard", "set", "'ça'"] not in calls


def test_ui_text_non_ascii_clipboard_command_failure_does_not_paste(
    monkeypatch, tmp_path
):
    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(api="30", probe_stdout="ok", set_rc=1,
                                 set_stderr="clipboard write failed"),
        name="bin-clipboard-set-fail",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["reason"] == "non_ascii_no_fallback"
    assert body["clipboard_available"] is True
    assert body["adbkeyboard_available"] is False
    assert body["attempted"] == ["adbkeyboard", "clipboard"]
    assert result.structuredContent["clipboard_available"] is True
    assert result.structuredContent["reason"] == "non_ascii_no_fallback"
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert ["shell", "input", "keyevent", "279"] not in calls


def test_ui_text_clipboard_set_unsupported_output_is_unavailable(
    monkeypatch, tmp_path
):
    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(
            api="36", probe_stdout="ok",
            set_stdout="No shell command implementation.",
        ),
        name="bin-clipboard-set-unsupported",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["reason"] == "non_ascii_no_fallback"
    assert body["clipboard_available"] is False
    assert body["adbkeyboard_available"] is False
    assert body["clipboard_probe_error"] == "not_implemented"
    assert body["remedy"] == "install_adbkeyboard"
    assert "cmd clipboard set is not implemented on this Android build" in body["error"]
    assert result.structuredContent == _structured_no_fallback(
        probe_error="not_implemented",
        remedy="install_adbkeyboard",
    )
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert ["shell", "cmd", "clipboard", "set", "'ça'"] in calls
    assert ["shell", "input", "keyevent", "279"] not in calls


def test_ui_text_clipboard_probe_cached_per_serial_through_one_server(
    monkeypatch, tmp_path
):
    from mcp import types

    from android_re_mcp.server import create_server

    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(api="36", probe_stdout="ok"),
        name="bin-clipboard-cache",
    )
    server = create_server()
    caller = server.request_handlers[types.CallToolRequest]

    def call(serial: str, text: str):
        request = types.CallToolRequest(
            method="tools/call",
            params=types.CallToolRequestParams(
                name="ui_text", arguments={"text": text, "serial": serial},
            ),
        )
        return asyncio.run(caller(request)).root

    assert call("serial-a", "ça").isError is False
    assert call("serial-a", "garçon").isError is False
    assert call("serial-b", "garçonnet").isError is False
    # Switching back to serial-a reuses its cached probe for the session.
    assert call("serial-a", "garçonnet").isError is False
    calls = _calls(log)

    def probes(serial: str) -> list[list[str]]:
        return [
            c for c in calls
            if c[:2] == ["-s", serial]
            and c[-3:] == ["clipboard", "set", "''"]
        ]

    assert len(probes("serial-a")) == 1
    assert len(probes("serial-b")) == 1
    # The cached probe is only paid once per serial; each actual call still
    # sets the clipboard and pastes.
    assert len([
        c for c in calls
        if c[:2] == ["-s", "serial-a"] and c[-3:] == ["clipboard", "set", "'ça'"]
    ]) == 1
    assert len([
        c for c in calls
        if c[:2] == ["-s", "serial-a"] and c[-3:] == ["clipboard", "set", "'garçon'"]
    ]) == 1
    assert len([
        c for c in calls
        if c[:2] == ["-s", "serial-a"] and c[-3:] == ["clipboard", "set", "'garçonnet'"]
    ]) == 1


def test_ui_text_clipboard_probe_cache_invalidated_on_disconnect(
    monkeypatch, tmp_path
):
    import shlex

    state = tmp_path / "devices.txt"
    state.write_text("List of devices attached\n\n")
    body = (
        "case \" $* \" in\n"
        "  *\" ime list -s \"*) printf '%s\\n' 'com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME' ;;\n"
        "  *\" pm list packages \"*) ;;\n"
        "  *\" cmd clipboard set '' \"*) printf '%s\\n' 'ok' ;;\n"
        "  *\" cmd clipboard set \"*) exit 0 ;;\n"
        "  *\" input keyevent 279 \"*) exit 0 ;;\n"
        f"  *\" devices -l \"*) cat {shlex.quote(str(state))} ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )
    log = _script_adb(monkeypatch, tmp_path, body, name="bin-cache-disconnect")
    handler = device_mod.DeviceHandler()
    assert handler.ui_text({"text": "ça", "serial": "dev-1"})["status"] == "ok"
    assert handler.ui_text({"text": "garçon", "serial": "dev-1"})["status"] == "ok"

    def probes() -> int:
        return sum(
            1 for c in _calls(log) if c[-3:] == ["clipboard", "set", "''"]
        )

    assert probes() == 1
    state.write_text("List of devices attached\n\n")
    assert handler.adb_devices({})["status"] == "ok"
    assert handler.ui_text({"text": "garçonnet", "serial": "dev-1"})["status"] == "ok"
    assert probes() == 2


def test_ui_text_clipboard_probe_cache_invalidated_on_transport_error(
    monkeypatch, tmp_path
):
    fail_flag = tmp_path / "fail"
    body = (
        "case \" $* \" in\n"
        "  *\" ime list -s \"*) printf '%s\\n' 'com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME' ;;\n"
        "  *\" pm list packages \"*) ;;\n"
        "  *\" cmd clipboard set '' \"*) printf '%s\\n' 'ok' ;;\n"
        "  *\" cmd clipboard set \"*)\n"
        f"    if [ -e {fail_flag} ]; then\n"
        "      printf '%s\\n' 'error: device offline' >&2\n"
        "      exit 1\n"
        "    fi\n"
        "    exit 0 ;;\n"
        "  *\" input keyevent 279 \"*) exit 0 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )
    log = _script_adb(monkeypatch, tmp_path, body, name="bin-cache-transport")
    handler = device_mod.DeviceHandler()
    assert handler.ui_text({"text": "ça", "serial": "dev-1"})["status"] == "ok"
    fail_flag.write_text("1")
    failed = handler.ui_text({"text": "garçon", "serial": "dev-1"})
    assert failed["status"] == "error"
    assert failed["reason"] == "non_ascii_no_fallback"
    fail_flag.unlink()
    assert handler.ui_text({"text": "garçonnet", "serial": "dev-1"})["status"] == "ok"
    probes = [
        c for c in _calls(log) if c[-3:] == ["clipboard", "set", "''"]
    ]
    assert len(probes) == 2


def test_ui_text_adbkeyboard_broadcast_failure_restores_ime_and_reports(
    monkeypatch, tmp_path
):
    previous = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True, active=previous,
                          broadcast_rc=1),
        name="bin-adbk-bcast-fail",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "error"
    assert body["reason"] == "non_ascii_no_fallback"
    assert body["adbkeyboard_available"] is True
    assert body["clipboard_available"] is False
    assert body["clipboard_probe_error"] == "unknown"
    assert body["attempted"] == ["adbkeyboard", "clipboard"]
    assert body["remedy"] == "retry_adbkeyboard"
    assert "ADBKeyboard is installed but could not type" in body["error"]
    assert "is not installed" not in body["error"]
    assert result.structuredContent["adbkeyboard_available"] is True
    assert result.structuredContent["reason"] == "non_ascii_no_fallback"
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert ["shell", "ime", "set", previous] in calls
    # IME is restored before the clipboard fallback probe runs.
    assert calls.index(["shell", "ime", "set", previous]) < calls.index(
        ["shell", "cmd", "clipboard", "set", "''"]
    )
    assert ["shell", "cmd", "clipboard", "set", "'ça'"] not in calls


def test_ui_text_adbkeyboard_broadcast_failure_falls_back_to_clipboard(
    monkeypatch, tmp_path
):
    previous = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"

    def q(value: str) -> str:
        return "'" + value.replace("'", "'\"'\"'") + "'"

    log = _script_adb(
        monkeypatch, tmp_path,
        "case \" $* \" in\n"
        "  *\" ime list -s \"*) printf '%s\\n' 'com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME' 'com.android.adbkeyboard/.AdbIME' ;;\n"
        "  *\" pm list packages \"*) printf '%s\\n' 'package:com.android.adbkeyboard' ;;\n"
        f"  *\" settings get secure default_input_method \"*) printf '%s\\n' {q(previous)} ;;\n"
        "  *\" ime enable \"*) exit 0 ;;\n"
        "  *\" ime set \"*) exit 0 ;;\n"
        "  *\" dumpsys input_method \"*)\n"
        "    printf '%s\\n' '      mCurId=com.android.adbkeyboard/.AdbIME'\n"
        "    printf '%s\\n' '      mCurMethod=com.android.server.inputmethod.IInputMethodInvoker@1'\n"
        "    printf '%s\\n' '      mInputShown=true' ;;\n"
        "  *\" getprop ro.build.version.sdk \"*) printf '%s\\n' '30' ;;\n"
        "  *\" am broadcast \"*) printf '%s\\n' 'broadcast failed' >&2; exit 1 ;;\n"
        "  *\" cmd clipboard set '' \"*) printf '%s\\n' 'ok' ;;\n"
        "  *\" cmd clipboard set \"*) exit 0 ;;\n"
        "  *\" input keyevent 279 \"*) exit 0 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        name="bin-adbk-bcast-fallback-clipboard",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    body = _body(result)
    assert body["status"] == "ok"
    assert body["output"]["via"] == "clipboard"
    assert body["output"]["clipboard_overwritten"] is True
    assert body["output"]["adbkeyboard_available"] is True
    assert body["output"]["message"] == (
        "ADBKeyboard could not type the text; used clipboard-paste fallback."
    )
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert ["shell", "ime", "set", previous] in calls
    assert ["shell", "cmd", "clipboard", "set", "'ça'"] in calls
    assert ["shell", "input", "keyevent", "279"] in calls


def test_ui_text_non_ascii_cancellation_restores_ime_promptly(monkeypatch, tmp_path):
    previous = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"
    log = _script_adb(
        monkeypatch, tmp_path,
        "case \" $* \" in\n"
        "  *\" ime list -s \"*) printf '%s\\n' 'com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME' 'com.android.adbkeyboard/.AdbIME' ;;\n"
        "  *\" pm list packages \"*) printf '%s\\n' 'package:com.android.adbkeyboard' ;;\n"
        f"  *\" settings get secure default_input_method \"*) printf '%s\\n' '{previous}' ;;\n"
        "  *\" am broadcast \"*) sleep 30 ;;\n"
        "  *\" dumpsys input_method \"*)\n"
        "    printf '%s\\n' '      mCurId=com.android.adbkeyboard/.AdbIME'\n"
        "    printf '%s\\n' '      mCurMethod=com.android.server.inputmethod.IInputMethodInvoker@1'\n"
        "    printf '%s\\n' '      mInputShown=true' ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        name="bin-adbk-cancel",
    )

    def forbidden(*args, **kwargs):
        raise AssertionError("async cancellation restore called blocking _adb")

    monkeypatch.setattr(device_mod, "_adb", forbidden)
    from android_re_mcp.server import _run_tool

    handler = device_mod.DeviceHandler()

    async def go():
        task = asyncio.create_task(
            _run_tool("ui_text", {"text": "ça"}, {"ui_text": handler.ui_text_async}, {})
        )
        await asyncio.sleep(0.25)
        started = time.monotonic()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return time.monotonic() - started

    cancel_elapsed = asyncio.run(go())
    assert cancel_elapsed < 2.0
    calls = _calls(log)
    assert not _input_text_calls(calls)
    assert ["shell", "ime", "set", previous] in calls


def test_ui_text_long_text_is_broadcast_in_chunks(monkeypatch, tmp_path):
    """WP3.3: a 1200-char text sends 3 ≤500-codepoint broadcasts, all acked."""
    marker = _enable_marker(tmp_path)
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True, enable_marker=marker),
        name="bin-adbk-chunks",
    )
    text = "ç" * 1200
    result = _mcp_result("ui_text", {"text": text})
    assert result.isError is False, _body(result)
    body = _body(result)
    assert body["output"]["chunks"] == 3
    calls = _calls(log)
    broadcasts = [c for c in calls if "broadcast" in c]
    assert len(broadcasts) == 3
    # 'ç' has no shell-risky characters and the API is unknown here, so the
    # chunks travel as plain ADB_INPUT_TEXT payloads.
    assert all(call[4] == "ADB_INPUT_TEXT" for call in broadcasts)
    decoded = [c[-1].strip("'") for c in broadcasts]
    assert "".join(decoded) == text
    assert all(len(part) <= 500 for part in decoded)
    # The IME is restored exactly once, after the last chunk.
    restore_idx = calls.index([
        "shell", "ime", "set",
        "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
    ])
    assert restore_idx > calls.index(broadcasts[-1])


def test_ui_text_broadcast_without_ack_is_a_failure(monkeypatch, tmp_path):
    """WP3.3: adb exits 0 without `Broadcast completed` → the fallback chain."""
    marker = _enable_marker(tmp_path)
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True, broadcast_ack=False,
                          enable_marker=marker),
        name="bin-adbk-noack",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["reason"] == "non_ascii_no_fallback"
    # The IME was still restored before the fallback ran.
    calls = _calls(log)
    assert ["shell", "ime", "set",
            "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"] in calls


def test_ui_text_no_previous_ime_restores_with_ime_reset(monkeypatch, tmp_path):
    """WP3.3: with no previous IME the restore is `ime reset`, not `ime set`."""
    marker = _enable_marker(tmp_path)
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=False, active="",
                          enable_marker=marker),
        name="bin-adbk-no-previous",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    calls = _calls(log)
    assert ["shell", "ime", "reset"] in calls
    assert not any(
        c[:4] == ["shell", "ime", "set", "com.google"] for c in calls
    )


def test_ui_text_restore_failure_is_a_non_fatal_warning(monkeypatch, tmp_path):
    """WP3: a failed IME restore is a `warning`, naming the manual fix."""
    marker = _enable_marker(tmp_path)
    body = _adbkeyboard_body(installed=True, enabled=True,
                             enable_marker=marker)
    body = body.replace("  *\" ime set \"*) exit 0 ;;",
                        "  *\" ime set \"*) exit 1 ;;")
    _script_adb(monkeypatch, tmp_path, body, name="bin-adbk-restore-fail")
    result = _mcp_result("ui_text", {"text": "ça"})
    # The set failure also failed typing → clipboard fallback; the restore
    # warning must still surface in the result.
    assert result.isError is True
    body_json = _body(result)
    assert "warning" in body_json
    assert "ime set com.google.android.inputmethod.latin" in body_json["warning"]


def test_ui_text_started_input_connection_null_is_not_ready(monkeypatch, tmp_path):
    """WP3.4: mStartedInputConnection=null keeps polling; broadcast never sent."""
    marker = _enable_marker(tmp_path)
    log = _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True, connection="null",
                          enable_marker=marker),
        name="bin-adbk-conn-null",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is True
    body = _body(result)
    assert body["reason"] == "non_ascii_no_fallback"
    calls = _calls(log)
    assert not any("broadcast" in c for c in calls)
    assert calls.count(["shell", "dumpsys", "input_method"]) > 1


def test_ui_text_started_input_connection_absent_keeps_grace_path(
    monkeypatch, tmp_path,
):
    """WP3.4: no mStartedInputConnection line at all → current behavior."""
    marker = _enable_marker(tmp_path)
    _script_adb(
        monkeypatch, tmp_path,
        _adbkeyboard_body(installed=True, enabled=True,
                          enable_marker=marker),
        name="bin-adbk-conn-absent",
    )
    result = _mcp_result("ui_text", {"text": "ça"})
    assert result.isError is False, _body(result)
    assert _body(result)["output"]["via"] == "adbkeyboard"


def test_ui_text_clear_flag_clears_before_typing(make_adb):
    """WP3.6: clear:true runs Ctrl+A (keycombination 113 29) before typing."""
    log = make_adb()
    handler = device_mod.DeviceHandler()
    out = handler.ui_text({"text": "abc", "clear": True})
    assert out["status"] == "ok", out
    assert out["output"]["cleared"] is True
    calls = _calls(log)
    assert calls[0] == ["shell", "input", "keycombination", "113", "29"]
    assert calls[1] == ["shell", "input", "keyevent", "67"]
    assert calls[2] == ["shell", "input", "text", "'abc'"]


def test_ui_text_clear_never_runs_when_the_text_is_untypeable(make_adb):
    """WP3.6 ordering: validation happens before the clear."""
    log = make_adb()
    handler = device_mod.DeviceHandler()
    # %s splitting refuses this text via the guard; the direct call exercises
    # the handler's own plan check. Either way the clear must not run first.
    out = handler.ui_text({"text": "a\x00b", "clear": True})
    assert out["status"] == "error"
    assert ["shell", "input", "keycombination", "113", "29"] not in _calls(log)


def test_ui_text_clear_only_uses_ctrl_a_then_delete_fallback(make_adb):
    """WP3.6: ui_text(text="", clear=true) only clears; a keycombination refusal falls back to pairs."""
    log = make_adb()
    handler = device_mod.DeviceHandler()
    out = handler.ui_text({"text": "", "clear": True})
    assert out["status"] == "ok"
    assert out["output"]["cleared_via"] == "ctrl_a"
    # Ctrl+A only selects; the DEL that follows is what empties the field.
    assert _calls(log) == [["shell", "input", "keycombination", "113", "29"],
                           ["shell", "input", "keyevent", "67"]]
    # serial passthrough (WP3.6).
    log = make_adb()
    out = handler.ui_text({"text": "", "clear": True, "serial": "emu-9"})
    assert out["status"] == "ok", out
    assert out["output"] == {"text": "", "serial": "emu-9", "calls": 0, "cleared": True,
                             "cleared_via": "ctrl_a"}
    assert _calls(log) == [["-s", "emu-9", "shell", "input",
                            "keycombination", "113", "29"],
                           ["-s", "emu-9", "shell", "input", "keyevent", "67"]]

    log = make_adb(body=(
        "#!/bin/sh\n"
        f'for a in "$@"; do printf \'%s\\n\' "$a" >> "{log}"; done\n'
        f'printf \'%s\\n\' __END__ >> "{log}"\n'
        "if [ \"$3\" = keycombination ]; then echo 'Unknown command'; exit 0; fi\n"
        "exit 0\n"
    ))
    out = handler.ui_text({"text": "", "clear": True})
    assert out["status"] == "ok", out
    assert out["output"]["cleared_via"] == "delete_pairs"
    calls = _calls(log)
    delete_calls = [c for c in calls if "keyevent" in c]
    assert len(delete_calls) == 1
    assert delete_calls[0][3:5] == ["67", "112"]
    assert len(delete_calls[0]) - 3 == 400


def test_ui_text_clear_only_async_path_sends_del_after_ctrl_a(make_adb):
    """The MCP path is async: it must also delete the selection."""
    import asyncio

    log = make_adb()
    handler = device_mod.DeviceHandler()
    out = asyncio.run(handler.ui_text_async({"text": "", "clear": True, "serial": "emu-9"}))
    assert out["status"] == "ok", out
    assert _calls(log) == [["-s", "emu-9", "shell", "input", "keycombination", "113", "29"],
                           ["-s", "emu-9", "shell", "input", "keyevent", "67"]]


@pytest.mark.parametrize("path", ["sync", "mcp"])
def test_ui_text_clear_never_wipes_a_field_it_cannot_retype(monkeypatch, tmp_path, path):
    """Non-ASCII with no ADBKeyboard and no clipboard: refuse before clearing."""
    log = _script_adb(
        monkeypatch, tmp_path,
        _non_ascii_fallback_body(probe_stdout="No shell command implementation.", probe_rc=255),
        name=f"bin-noime-{path}",
    )
    if path == "sync":
        body = device_mod.DeviceHandler().ui_text({"text": "日本", "clear": True})
    else:
        result = _mcp_result("ui_text", {"text": "日本", "clear": True})
        assert result.isError is True
        body = _body(result)
    assert body["status"] == "error", body
    assert body["reason"] == "non_ascii_no_fallback"
    joined = [" ".join(c) for c in _calls(log)]
    assert not any("keycombination" in c for c in joined), joined
    assert not any(c.endswith("keyevent 67") for c in joined), joined


def test_ui_wait_for_missing_adb_is_structured_error(monkeypatch, tmp_path):
    # Simulate a host with no adb at all (the SDK fallback would find one).
    monkeypatch.setattr(device_mod, "adb_resolution", lambda: (None, "missing"))
    monkeypatch.setattr(device_mod, "find_adb", lambda: None)
    result = _mcp_result("ui_wait_for", {"text": "Add note"})
    assert result.isError is True
    body = _body(result)
    assert body["status"] == "missing_tool"
    assert result.structuredContent["status"] == "missing_tool"


# ── WP6: ui_tap_selector ─────────────────────────────────────────────────

def _tap_calls(calls: list[list[str]]) -> list[list[str]]:
    return [c for c in calls if "input" in c and "tap" in c]


def test_ui_tap_selector_strict_taps_the_single_match(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector({"text": "Add note"})
    assert out["status"] == "ok", out
    assert _tap_calls(_calls(log)) == [["shell", "input", "tap", "975", "2275"]]


def test_ui_tap_selector_ambiguity_lists_candidates(make_adb):
    make_adb()  # UI_XML has two "Item" TextViews
    out = device_mod.DeviceHandler().ui_tap_selector({"text": "Item"})
    assert out["status"] == "error"
    assert out["reason"] == "ui_element_ambiguous"
    assert len(out["candidates"]) == 2
    assert out["candidates"][0]["text"] == "Item"
    assert all("bounds" in c and "name" in c for c in out["candidates"])
    # structuredContent carries the candidates through _run_tool.
    result = _mcp_result("ui_tap_selector", {"text": "Item"})
    assert result.isError is True
    assert result.structuredContent.get("reason") == "ui_element_ambiguous"
    assert len(result.structuredContent.get("candidates", [])) == 2


def test_ui_tap_selector_zero_matches_is_not_found(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector({"text": "Nope"})
    assert out["status"] == "error"
    assert out["reason"] == "ui_element_not_found"
    assert not _tap_calls(_calls(log))


def test_ui_tap_selector_requires_a_criterion(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector({})
    assert out["status"] == "error"
    assert not _tap_calls(_calls(log))


def test_ui_tap_selector_dry_run_never_taps(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector(
        {"text": "Item", "dry_run": True},
    )
    assert out["status"] == "ok", out
    assert out["output"]["match_count"] == 2
    matches = out["output"]["matches"]
    assert all(m["class"] == "TextView" for m in matches)
    assert all("tappable" in m and "name" in m for m in matches)
    assert not _tap_calls(_calls(log)), "dry_run must not tap"


def test_ui_tap_selector_dry_run_zero_matches_errors(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector(
        {"text": "Nope", "dry_run": True},
    )
    assert out["status"] == "error"
    assert out["reason"] == "ui_element_not_found"


def test_ui_tap_selector_dry_run_caps_and_counts(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector(
        {"text": "Item", "dry_run": True, "max_results": 1},
    )
    assert out["status"] == "ok"
    assert out["output"]["match_count"] == 1
    assert out["output"]["total_matches"] == 2


def test_ui_tap_selector_short_resource_id(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector(
        {"resource_id": "com.example.notes:id/nameless"},
    )
    assert out["status"] == "ok", out
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_selector({"resource_id": "nameless"})
    assert out["status"] == "ok", out
    assert _tap_calls(_calls(log)) == [["shell", "input", "tap", "50", "550"]]


def test_ui_tap_selector_full_id_does_not_match_other_packages():
    """A full-id query never matches another package's same short id."""
    xml = (
        "<?xml version='1.0'?><hierarchy>"
        "<node class=\"android.widget.Button\" resource-id=\"com.other:id/save\""
        " text=\"B\" bounds=\"[0,0][10,10]\"/></hierarchy>"
    )
    from android_re_mcp.handlers.device import _parse_ui_xml
    from android_re_mcp.handlers import uitree
    _result, roots = _parse_ui_xml(xml, "test")
    assert uitree.find_nodes(roots, resource_id="com.example:id/save") == []
    assert len(uitree.find_nodes(roots, resource_id="save")) == 1


def test_ui_tap_selector_zero_area_match_is_refused(make_adb):
    xml = UI_XML.replace(
        'bounds="[0,500][100,600]"', 'bounds="[50,500][50,500]"',
    )
    log = make_adb(xml=xml)
    out = device_mod.DeviceHandler().ui_tap_selector(
        {"resource_id": "com.example.notes:id/nameless"},
    )
    assert out["status"] == "error"
    assert out["reason"] == "ui_element_bounds_invalid"
    assert not _tap_calls(_calls(log))


def test_ui_tap_text_zero_area_match_is_refused(make_adb):
    xml = (
        "<?xml version='1.0'?><hierarchy>"
        "<node class=\"android.widget.TextView\" text=\"Corner\""
        " bounds=\"[5,5][5,5]\"/></hierarchy>"
    )
    log = make_adb(xml=xml)
    out = device_mod.DeviceHandler().ui_tap_text({"text": "Corner"})
    assert out["status"] == "error"
    assert out["reason"] == "ui_element_bounds_invalid"
    assert not _tap_calls(_calls(log))


def test_ui_tap_id_short_id_taps(make_adb):
    log = make_adb()
    out = device_mod.DeviceHandler().ui_tap_id({"resource_id": "nameless"})
    assert out["status"] == "ok", out
    assert _tap_calls(_calls(log)) == [["shell", "input", "tap", "50", "550"]]


def test_ui_wait_for_desc_and_class_criteria(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().ui_wait_for(
        {"desc": "Add note", "timeout_s": 1},
    )
    assert out["status"] == "ok", out
    assert out["output"]["found"] is True
    make_adb()
    out = device_mod.DeviceHandler().ui_wait_for(
        {"class_name": "android.widget.Button", "desc": "Add note", "timeout_s": 1},
    )
    assert out["status"] == "ok", out
    make_adb()
    out = device_mod.DeviceHandler().ui_wait_for(
        {"class_name": "android.widget.TextView", "desc": "Add note", "timeout_s": 1},
    )
    assert out["status"] == "error"
    assert out["reason"] == "timeout_condition"


def test_ui_wait_for_nth_selects_among_matches(make_adb):
    make_adb()
    handler = device_mod.DeviceHandler()
    dumped = handler._dump_ui(None, "ui_wait_for")
    matches = handler._wait_for_matches(
        dumped["elements"], "Item", None, None, None,
    )
    assert len(matches) == 2
    assert matches[1]["bounds"] == "[10,400][110,440]"


# ── WP7: ui_wait_idle ────────────────────────────────────────────────────

IDLE_XML_A = UI_XML
IDLE_XML_B = UI_XML.replace('layout-inst="7"', 'layout-inst="8"')
IDLE_XML_CHANGED = UI_XML.replace('text="Notes"', 'text="Notes!"')


def test_ui_wait_idle_returns_idle_when_two_dumps_match(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().ui_wait_idle({"timeout_s": 5})
    assert out["status"] == "ok", out
    out2 = device_mod.DeviceHandler().ui_wait_idle({"timeout_s": 5})
    # The same dump twice: the second call's first two dumps already match.
    assert out2["status"] == "ok", out2
    assert out2["output"]["idle"] is True
    assert out2["output"]["similarity"] == 100


def test_ui_wait_idle_times_out_when_the_screen_keeps_changing(
    monkeypatch, tmp_path,
):
    """Alternating dumps never settle → timeout_idle with the counters."""
    bin_dir = tmp_path / "bin-idle-changing"
    bin_dir.mkdir()
    adb = bin_dir / "adb"
    seq = tmp_path / "seq"
    seq.write_text("0")
    (tmp_path / "a.xml").write_text(IDLE_XML_A)
    (tmp_path / "b.xml").write_text(IDLE_XML_CHANGED)
    script = (
        "#!/bin/sh\n"
        "if [ \"$1\" = exec-out ]; then\n"
        f"  n=$(cat {seq} 2>/dev/null || echo 0)\n"
        "  if [ $((n % 2)) = 0 ]; then\n"
        f"    cat {tmp_path / 'a.xml'}\n"
        "  else\n"
        f"    cat {tmp_path / 'b.xml'}\n"
        "  fi\n"
        f"  echo $((n+1)) > {seq}\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n"
    )
    adb.write_text(script)
    adb.chmod(adb.stat().st_mode | 0o111)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    _fake_clock(monkeypatch)
    out = device_mod.DeviceHandler().ui_wait_idle({"timeout_s": 2, "interval_ms": 100})
    assert out["status"] == "error", out
    assert out["reason"] == "timeout_idle"
    assert out["output"]["idle"] is False
    assert out["output"]["checks"] >= 2
    assert out["output"]["last_similarity"] is not None
    assert out["output"]["last_similarity"] < 100


def test_ui_wait_idle_low_match_percentage_tolerates_drift(
    monkeypatch, tmp_path,
):
    """match_percentage=70 accepts the slightly-changed dump pair."""
    bin_dir = tmp_path / "bin-idle-drift"
    bin_dir.mkdir()
    adb = bin_dir / "adb"
    seq = tmp_path / "seq"
    seq.write_text("0")
    (tmp_path / "a.xml").write_text(IDLE_XML_A)
    (tmp_path / "b.xml").write_text(IDLE_XML_CHANGED)
    script = (
        "#!/bin/sh\n"
        "if [ \"$1\" = exec-out ]; then\n"
        f"  n=$(cat {seq} 2>/dev/null || echo 0)\n"
        "  if [ \"$n\" = 0 ]; then\n"
        f"    cat {tmp_path / 'a.xml'}\n"
        "  else\n"
        f"    cat {tmp_path / 'b.xml'}\n"
        "  fi\n"
        f"  echo $((n+1)) > {seq}\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n"
    )
    adb.write_text(script)
    adb.chmod(adb.stat().st_mode | 0o111)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    _fake_clock(monkeypatch)
    out = device_mod.DeviceHandler().ui_wait_idle(
        {"timeout_s": 5, "match_percentage": 70, "interval_ms": 100},
    )
    assert out["status"] == "ok", out
    assert out["output"]["idle"] is True


def test_ui_wait_idle_requires_timeout(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().ui_wait_idle({})
    assert out["status"] == "error"
    assert out["reason"] == "invalid_argument"


def test_ui_wait_idle_refuses_out_of_range(make_adb):
    make_adb()
    for args in ({"timeout_s": 0}, {"timeout_s": 31}, {"timeout_s": 5, "match_percentage": 101},
                 {"timeout_s": 5, "interval_ms": 50}):
        out = device_mod.DeviceHandler().ui_wait_idle(args)
        assert out["status"] == "error", args


def test_ui_wait_idle_transient_dump_error_resets_the_streak(
    monkeypatch, tmp_path,
):
    """error → error → ok dumps: the streak starts after the errors."""
    bin_dir = tmp_path / "bin-idle-transient"
    bin_dir.mkdir()
    adb = bin_dir / "adb"
    seq = tmp_path / "seq"
    seq.write_text("0")
    (tmp_path / "a.xml").write_text(IDLE_XML_A)
    script = (
        "#!/bin/sh\n"
        "if [ \"$1\" = exec-out ]; then\n"
        f"  n=$(cat {seq} 2>/dev/null || echo 0)\n"
        "  echo $((n+1)) > " + str(seq) + "\n"
        "  if [ \"$n\" -lt 2 ]; then\n"
        "    echo 'ERROR: could not get idle state.' >&2; exit 1\n"
        "  fi\n"
        f"  cat {tmp_path / 'a.xml'}\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n"
    )
    adb.write_text(script)
    adb.chmod(adb.stat().st_mode | 0o111)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    _fake_clock(monkeypatch)
    out = device_mod.DeviceHandler().ui_wait_idle(
        {"timeout_s": 5, "interval_ms": 100},
    )
    assert out["status"] == "ok", out
    # checks counts the two successful dumps only.
    assert out["output"]["checks"] == 2


def test_ui_wait_idle_is_error_through_mcp(make_adb):
    make_adb()
    from android_re_mcp.server import _run_tool

    result = asyncio.run(_run_tool(
        "ui_wait_idle", {"timeout_s": 1},
        {"ui_wait_idle": device_mod.DeviceHandler().ui_wait_idle_async}, {},
    ))
    assert result.isError is False  # a settled screen answers ok


# ── WP15: prompt-injection caution (opt-in) ─────────────────────────────

def test_untrusted_warning_is_off_by_default(monkeypatch):
    monkeypatch.delenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", raising=False)
    from android_re_mcp import config
    monkeypatch.setattr(config, "load_config", lambda: {})
    assert config.ui_untrusted_warning() is False


def test_untrusted_warning_config_and_env(monkeypatch):
    from android_re_mcp import config
    monkeypatch.delenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", raising=False)
    monkeypatch.setattr(config, "load_config", lambda: {"ui": {"untrusted_warning": True}})
    assert config.ui_untrusted_warning() is True
    monkeypatch.setattr(config, "load_config", lambda: {"ui": {"untrusted_warning": "yes"}})
    assert config.ui_untrusted_warning() is True
    monkeypatch.setenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", "0")
    assert config.ui_untrusted_warning() is False
    monkeypatch.setenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", "1")
    monkeypatch.setattr(config, "load_config", lambda: {})
    assert config.ui_untrusted_warning() is True
    monkeypatch.setenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", "bogus")
    monkeypatch.setattr(config, "load_config", lambda: {"ui": {"untrusted_warning": True}})
    assert config.ui_untrusted_warning() is True


def test_caution_line_appears_only_when_enabled(make_adb, monkeypatch):
    monkeypatch.delenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", raising=False)
    from android_re_mcp import config
    monkeypatch.setattr(config, "load_config", lambda: {"ui": {"untrusted_warning": True}})
    make_adb(
        body=(
            "#!/bin/sh\n"
            "case \"$*\" in\n"
            '  *\" wm size \"*) printf \'Physical size: 1080x2400\\n\' ;;\n'
            '  *\" wm density \"*) printf \'Physical density: 440\\n\' ;;\n'
            "  *) cat <<'XMLEOF'\n" + UI_XML + "XMLEOF\n;;\nesac\n"
        )
    )
    handler = device_mod.DeviceHandler()
    result = handler.adb_ui_dump({})
    report = result["output"]["report"]
    assert "note:screen text comes from an untrusted app" in report
    # The output element list is unaffected.
    assert result["output"]["element_count"] == 5

    monkeypatch.setenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", "0")
    result = device_mod.DeviceHandler().adb_ui_dump({})
    assert "untrusted app" not in result["output"]["report"]



    """Tap/swipe confirmations carry no caution line (WP15 scope)."""
    monkeypatch.setenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", "1")
    make_adb()
    handler = device_mod.DeviceHandler()
    out = handler.ui_tap({"x": 10, "y": 10})
    assert out["status"] == "ok"
    assert "untrusted" not in str(out)
    out = handler.ui_swipe({"x1": 1, "y1": 2, "x2": 3, "y2": 4})
    assert out["status"] == "ok"
    assert "untrusted" not in str(out)


# ── P1: resident UI Automator service ───────────────────────────────────


_FAKE_SERVICES: dict[int, "_FakeUiService"] = {}


class _FakeUiService:
    """Hermetic standby for the on-device resident HTTP service.

    Like the real service it answers 403 unless the request carries the token
    from the launch command; the fake adb writes that token to ``token_file``
    when it sees the app_process launch.
    """

    def __init__(self, xml: str = UI_XML, *, health_failures: int = 0,
                 dump_delay: float = 0.0):
        import http.server
        import tempfile
        import threading

        self.token_file = Path(tempfile.mkdtemp()) / "token"
        self.tokens_seen: list[str | None] = []
        self.forbidden: list[str] = []
        self.xml = xml
        self.health_failures = health_failures
        self.dump_delay = dump_delay
        self.requests: list[str] = []
        self._lock = threading.Lock()
        service = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002, ARG002
                pass

            def _reply(self, status: int, body: bytes,
                       content_type: str = "application/json") -> None:
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):  # noqa: N802
                presented = self.headers.get("X-Android-RE-MCP-Token")
                expected = (service.token_file.read_text().strip()
                            if service.token_file.exists() else None)
                with service._lock:
                    service.tokens_seen.append(presented)
                    if not expected or presented != expected:
                        service.forbidden.append(self.path)
                if not expected or presented != expected:
                    self._reply(403, b"forbidden\n", "text/plain")
                    return
                with service._lock:
                    service.requests.append(self.path)
                if self.path == "/health":
                    with service._lock:
                        fail = service.health_failures != 0
                        if fail:
                            service.health_failures -= 1
                    if fail:
                        self._reply(503, b'{"status":"starting"}')
                    else:
                        self._reply(200, json.dumps({
                            "status": "ok",
                            "service": "android-re-ui-resident",
                            "version": 1,
                            "pid": 4242,
                        }).encode("utf-8"))
                    return
                if self.path == "/dump":
                    if service.dump_delay:
                        time.sleep(service.dump_delay)
                    self._reply(200, service.xml.encode("utf-8"),
                                "application/xml; charset=utf-8")
                    return
                if self.path == "/shutdown":
                    self._reply(200, b'{"status":"shutting_down"}')
                    return
                self._reply(404, b"not found\n", "text/plain")

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            block_on_close = False

        self._httpd = Server(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        _FAKE_SERVICES[self.port] = self
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


@pytest.fixture()
def fake_ui_service():
    services: list[_FakeUiService] = []

    def make(**kwargs) -> _FakeUiService:
        service = _FakeUiService(**kwargs)
        services.append(service)
        return service

    yield make
    for service in services:
        service.close()


def _resident_adb_body(port: int, *, launch_rc: int = 0) -> str:
    token_file = _FAKE_SERVICES[port].token_file
    return (
        "case \" $* \" in\n"
        "  *\" push \"*) exit 0 ;;\n"
        f"  *\" forward tcp:0 tcp:19876 \"*) printf '%s\\n' '{port}' ;;\n"
        "  *\" app_process \"*)\n"
        f"    printf '%s' \"$*\" | sed -n 's/.*--token \\([0-9a-f]*\\).*/\\1/p' > '{token_file}'\n"
        f"    printf '%s\\n' '4242'\n"
        f"    exit {launch_rc} ;;\n"
        "  *\" forward --remove \"*) exit 0 ;;\n"
        "  *\" kill \"*) exit 0 ;;\n"
        "  *\" pkill -x uiautomator \"*) exit 0 ;;\n"
        "  *\" uiautomator dump /dev/tty \"*)\n"
        "    cat <<'XMLEOF'\n" + UI_XML + "XMLEOF\n"
        "    ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )


def test_ui_resident_service_serves_dumps_and_shuts_down(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service(health_failures=1)
    log = _script_adb(
        monkeypatch, tmp_path, _resident_adb_body(service.port),
        name="bin-resident-ok",
    )
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()
    try:
        first = handler._dump_ui(None, "adb_ui_dump", timeout=5)
        assert first["status"] == "ok", first
        assert first["element_count"] == 5
        second = handler._dump_ui(None, "adb_ui_dump", timeout=5)
        assert second["status"] == "ok", second
        calls = _calls(log)
        assert ["exec-out", "uiautomator", "dump", "/dev/tty"] not in calls
        assert any(c[:1] == ["push"] for c in calls)
        assert any(c[:2] == ["forward", "tcp:0"] for c in calls)
        assert any("app_process" in " ".join(c) for c in calls)
        assert service.requests == ["/health", "/health", "/dump", "/dump"]
    finally:
        handler.shutdown_ui_services()
    assert service.requests[-1] == "/shutdown"
    assert any(c[:2] == ["forward", "--remove"] for c in _calls(log))
    assert handler._ui_services == {}


def test_ui_resident_service_start_removes_forwards_a_killed_server_left(
    monkeypatch, tmp_path, fake_ui_service
):
    """A server killed with SIGKILL leaves its forward to device port 19876 behind."""
    service = fake_ui_service()
    # `adb forward --list` lines as the real adb prints them (device run, reports/open-items-2026-12-21.md)
    listing = ("emulator-5554 tcp:27142 tcp:27042\n"
               "f982678d tcp:19810 tcp:19810\n"
               "f982678d tcp:40737 tcp:19876\n"
               "f982678d tcp:41709 tcp:19876\n"
               "emulator-5554 tcp:45000 tcp:19876\n")
    body = _resident_adb_body(service.port).replace(
        "  *) exit 0 ;;\n",
        "  *\" get-serialno \"*) printf '%s\\n' f982678d ;;\n"
        f"  *\" forward --list \"*) printf '%s' '{listing}' ;;\n"
        "  *) exit 0 ;;\n")
    log = _script_adb(monkeypatch, tmp_path, body, name="bin-resident-stale")
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()
    try:
        assert handler._dump_ui(None, "adb_ui_dump", timeout=5)["status"] == "ok"
        removed = [c[2] for c in _calls(log) if c[:2] == ["forward", "--remove"]]
        assert removed == ["tcp:40737", "tcp:41709"]
    finally:
        handler.shutdown_ui_services()
    # the async start does the same
    log.write_text("")
    handler = device_mod.DeviceHandler()
    try:
        assert asyncio.run(handler._dump_ui_async(None, "adb_ui_dump", timeout=5))["status"] == "ok"
        removed = [c[2] for c in _calls(log) if c[:2] == ["forward", "--remove"]]
        assert removed == ["tcp:40737", "tcp:41709"]
    finally:
        handler.shutdown_ui_services()


def test_ui_resident_service_disabled_uses_only_one_shot(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service()
    log = _script_adb(
        monkeypatch, tmp_path, _resident_adb_body(service.port),
        name="bin-resident-off",
    )
    monkeypatch.delenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", raising=False)
    handler = device_mod.DeviceHandler()
    out = handler._dump_ui(None, "adb_ui_dump", timeout=5)
    assert out["status"] == "ok", out
    assert _calls(log) == [["exec-out", "uiautomator", "dump", "/dev/tty"]]
    assert service.requests == []
    assert handler._ui_services == {}


def test_ui_resident_service_config_flag_and_env_override(monkeypatch, tmp_path):
    from android_re_mcp import config

    cfg = tmp_path / "config.toml"
    monkeypatch.setenv("ANDROID_RE_MCP_CONFIG", str(cfg))
    monkeypatch.delenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", raising=False)
    assert config.ui_resident_service() is False
    cfg.write_text("[ui]\nresident_service = true\n", encoding="utf-8")
    assert config.ui_resident_service() is True
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "0")
    assert config.ui_resident_service() is False
    cfg.write_text("[ui]\nresident_service = false\n", encoding="utf-8")
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    assert config.ui_resident_service() is True


def test_ui_resident_startup_failure_falls_back_to_one_shot(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service(health_failures=-1)
    log = _script_adb(
        monkeypatch, tmp_path, _resident_adb_body(service.port, launch_rc=1),
        name="bin-resident-start-fail",
    )
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()
    out = handler._dump_ui(None, "ui_tap_text", timeout=5)
    assert out["status"] == "ok", out
    assert out["element_count"] == 5
    calls = _calls(log)
    assert ["exec-out", "uiautomator", "dump", "/dev/tty"] in calls
    assert any(c[:2] == ["forward", "--remove"] for c in calls)
    assert handler._ui_services == {}


def test_ui_resident_dump_timeout_honors_deadline_and_cleans_up(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service(dump_delay=1.5)
    log = _script_adb(
        monkeypatch, tmp_path, _resident_adb_body(service.port),
        name="bin-resident-slow",
    )
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()
    started = time.monotonic()
    out = handler._dump_ui(None, "ui_wait_for", timeout=0.25)
    elapsed = time.monotonic() - started
    assert elapsed < 1.0, f"resident deadline exceeded: {elapsed:.2f}s"
    assert out["status"] == "error"
    assert out["reason"] == "timeout_dump_killed"
    calls = _calls(log)
    assert ["shell", "pkill", "-x", "uiautomator"] in calls
    assert ["exec-out", "uiautomator", "dump", "/dev/tty"] not in calls
    assert handler._ui_services == {}


def test_ui_resident_async_cancellation_uses_async_dispose_and_cleans_up(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service(dump_delay=5.0)
    log = _script_adb(
        monkeypatch, tmp_path, _resident_adb_body(service.port),
        name="bin-resident-cancel-async",
    )
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")

    def forbidden(*args, **kwargs):
        raise AssertionError("resident cancellation called blocking _adb")

    monkeypatch.setattr(device_mod, "_adb", forbidden)
    handler = device_mod.DeviceHandler()

    async def go():
        task = asyncio.create_task(
            handler.ui_wait_for_async({"text": "Never", "timeout_s": 30})
        )
        await _until(lambda: "/dump" in service.requests)
        started = time.monotonic()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return time.monotonic() - started

    elapsed = asyncio.run(go())
    assert elapsed < 1.0, f"resident cancellation stalled: {elapsed:.2f}s"
    assert handler._ui_services == {}
    calls = _calls(log)
    assert ["shell", "pkill", "-x", "uiautomator"] in calls
    assert ["exec-out", "uiautomator", "dump", "/dev/tty"] not in calls
    assert "/shutdown" in service.requests


def test_ui_resident_async_cancellation_returns_promptly(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service(dump_delay=5.0)
    log = _script_adb(
        monkeypatch, tmp_path, _resident_adb_body(service.port),
        name="bin-resident-cancel",
    )
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()

    async def go():
        task = asyncio.create_task(
            handler.ui_wait_for_async({"text": "Never", "timeout_s": 30})
        )
        await _until(lambda: "/dump" in service.requests)
        started = time.monotonic()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        elapsed = time.monotonic() - started
        await asyncio.to_thread(handler.shutdown_ui_services)
        return elapsed

    elapsed = asyncio.run(go())
    assert elapsed < 1.0, f"resident cancellation stalled: {elapsed:.2f}s"
    calls = _calls(log)
    assert ["shell", "pkill", "-x", "uiautomator"] in calls
    assert ["exec-out", "uiautomator", "dump", "/dev/tty"] not in calls


def test_ui_wait_for_protocol_cancellation_notification_kills_dump(
    monkeypatch, tmp_path
):
    """End-to-end JSON-RPC notifications/cancelled through the MCP server."""
    import anyio
    from mcp import types
    from mcp.shared.memory import create_client_server_memory_streams
    from mcp.shared.message import SessionMessage

    log = _script_adb(
        monkeypatch, tmp_path,
        "case \" $* \" in\n"
        "  *\" uiautomator dump /dev/tty \"*) sleep 30 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        name="bin-proto-cancel",
    )
    from android_re_mcp.server import create_server

    async def go() -> float:
        server = create_server()
        async with create_client_server_memory_streams() as (client_streams,
                                                            server_streams):
            client_read, client_write = client_streams
            server_read, server_write = server_streams
            async with anyio.create_task_group() as tg:
                tg.start_soon(
                    lambda: server.run(
                        server_read, server_write,
                        server.create_initialization_options(),
                    )
                )
                init = types.JSONRPCRequest(
                    jsonrpc="2.0", id=1, method="initialize",
                    params={
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1"},
                    },
                )
                await client_write.send(
                    SessionMessage(types.JSONRPCMessage(init))
                )
                with anyio.fail_after(2):
                    await client_read.receive()
                await client_write.send(SessionMessage(types.JSONRPCMessage(
                    types.JSONRPCNotification(
                        jsonrpc="2.0", method="notifications/initialized",
                    )
                )))
                call = types.CallToolRequest(
                    method="tools/call",
                    params=types.CallToolRequestParams(
                        name="ui_wait_for",
                        arguments={"text": "Never", "timeout_s": 30},
                    ),
                )
                request = types.JSONRPCRequest(
                    jsonrpc="2.0", id=2, method="tools/call",
                    params=call.params.model_dump(by_alias=True, exclude_none=True),
                )
                await client_write.send(
                    SessionMessage(types.JSONRPCMessage(request))
                )
                await anyio.sleep(0.25)
                cancel = types.CancelledNotification(
                    method="notifications/cancelled",
                    params=types.CancelledNotificationParams(
                        requestId=2, reason="test cancellation",
                    ),
                )
                started = time.monotonic()
                await client_write.send(SessionMessage(types.JSONRPCMessage(
                    types.JSONRPCNotification(
                        jsonrpc="2.0", method=cancel.method,
                        params=cancel.params.model_dump(
                            by_alias=True, exclude_none=True,
                        ),
                    )
                )))
                with anyio.fail_after(2):
                    while True:
                        message = await client_read.receive()
                        root = getattr(
                            getattr(message, "message", message), "root", None,
                        )
                        if getattr(root, "id", None) == 2:
                            break
                elapsed = time.monotonic() - started
                tg.cancel_scope.cancel()
                return elapsed

    elapsed = anyio.run(go)
    assert elapsed < 2.0, f"protocol cancellation stalled: {elapsed:.2f}s"
    assert ["shell", "pkill", "-x", "uiautomator"] in _calls(log)


def test_ui_resident_service_requests_carry_the_launch_token(
    monkeypatch, tmp_path, fake_ui_service
):
    """Device loopback is shared by every app: the service is launched with a fresh
    random token and every host request (health, dump, shutdown) presents it."""
    service = fake_ui_service()
    log = _script_adb(monkeypatch, tmp_path, _resident_adb_body(service.port),
                      name="bin-resident-token")
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()
    try:
        assert handler._dump_ui(None, "adb_ui_dump", timeout=5)["status"] == "ok"
    finally:
        handler.shutdown_ui_services()
    launches = [" ".join(c) for c in _calls(log) if "app_process" in " ".join(c)]
    assert len(launches) == 1
    token = re.search(r"--token ([0-9a-f]+)", launches[0]).group(1)
    assert len(token) == 32
    assert service.forbidden == [], service.forbidden
    assert service.requests[-1] == "/shutdown"
    assert set(service.tokens_seen) == {token}


def test_ui_resident_service_token_is_fresh_per_launch(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service()
    log = _script_adb(monkeypatch, tmp_path, _resident_adb_body(service.port),
                      name="bin-resident-token2")
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    tokens = []
    for _ in range(2):
        handler = device_mod.DeviceHandler()
        try:
            assert handler._dump_ui(None, "adb_ui_dump", timeout=5)["status"] == "ok"
        finally:
            handler.shutdown_ui_services()
    for call in _calls(log):
        match = re.search(r"--token ([0-9a-f]+)", " ".join(call))
        if match:
            tokens.append(match.group(1))
    assert len(tokens) == 2 and tokens[0] != tokens[1]


def test_ui_resident_service_kills_a_stale_service_before_launch(
    monkeypatch, tmp_path, fake_ui_service
):
    """A service left by an earlier session holds the device port with an unknown
    token; it is killed (by a pattern that cannot match pkill's own shell) and the
    owner-only directory is made before the jar is pushed into it and launched."""
    service = fake_ui_service()
    log = _script_adb(monkeypatch, tmp_path, _resident_adb_body(service.port),
                      name="bin-resident-stale")
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()
    try:
        assert handler._dump_ui(None, "adb_ui_dump", timeout=5)["status"] == "ok"
    finally:
        handler.shutdown_ui_services()
    joined = [" ".join(c) for c in _calls(log)]
    prepare = [i for i, c in enumerate(joined) if c == (
        "shell pkill -f 'com[.]androidremcp[.]uidump[.]UiDumpService'; "
        "mkdir -p /data/local/tmp/android_re_mcp_ui && chmod 700 /data/local/tmp/android_re_mcp_ui")]
    push = [i for i, c in enumerate(joined)
            if c.startswith("push ") and c.endswith(" /data/local/tmp/android_re_mcp_ui/ui_service.jar")]
    launch = [i for i, c in enumerate(joined) if "app_process" in c]
    assert prepare and push and launch, joined
    assert prepare[0] < push[0] < launch[0], joined
    assert joined[launch[0]].startswith(
        "shell umask 077; chmod 600 /data/local/tmp/android_re_mcp_ui/ui_service.jar; "), joined


def test_ui_resident_async_requests_carry_the_launch_token(
    monkeypatch, tmp_path, fake_ui_service
):
    service = fake_ui_service()
    _script_adb(monkeypatch, tmp_path, _resident_adb_body(service.port),
                name="bin-resident-token-async")
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    handler = device_mod.DeviceHandler()

    async def go():
        try:
            return await handler._dump_ui_async(None, "ui_wait_for", timeout=5)
        finally:
            await asyncio.to_thread(handler.shutdown_ui_services)

    assert asyncio.run(go())["status"] == "ok"
    assert service.forbidden == [], service.forbidden
    assert "/dump" in service.requests and service.requests[-1] == "/shutdown"


@pytest.mark.parametrize("key", ["ENTRE", "KEYCODE_NOPE_ZZ", "KEYCODE_", "UNKNOWN", "KEYCODE_UNKNOWN"])
def test_ui_key_refuses_unknown_key_names(monkeypatch, tmp_path, key):
    """`input keyevent` exits 0 and does nothing for a name it does not know
    (checked on Android 16), so a misspelt key must not report ok."""
    from android_re_mcp import guard

    log = _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-badkey")
    with pytest.raises(guard.GuardError):
        guard.validate("ui_key", {"key": key})
    result = device_mod.DeviceHandler().ui_key({"key": key})
    assert result["status"] == "error" and result["reason"] == "invalid_argument", result
    assert not any(c[:3] == ["shell", "input", "keyevent"] for c in _calls(log))


@pytest.mark.parametrize("key,sent", [
    ("HOME", "KEYCODE_HOME"), ("KEYCODE_ENTER", "KEYCODE_ENTER"),
    ("MOVE_END", "KEYCODE_MOVE_END"), ("CONTEXTUAL_QUERY", "KEYCODE_CONTEXTUAL_QUERY"), ("66", "66"),
])
def test_ui_key_accepts_known_names_and_numbers(monkeypatch, tmp_path, key, sent):
    from android_re_mcp import guard

    log = _script_adb(monkeypatch, tmp_path, "exit 0\n", name="bin-goodkey")
    guard.validate("ui_key", {"key": key})
    assert device_mod.DeviceHandler().ui_key({"key": key})["status"] == "ok"
    assert ["shell", "input", "keyevent", sent] in _calls(log)


def test_ui_text_empty_text_needs_clear(make_adb):
    """An empty text only means "clear the field" with clear: true."""
    from android_re_mcp import guard

    log = make_adb()
    handler = device_mod.DeviceHandler()
    for args in ({"text": ""}, {"text": "", "clear": False}):
        # The guard answers first over MCP, so it must name the clear form too.
        with pytest.raises(guard.GuardError, match="only with clear: true"):
            guard.validate("ui_text", args)
        out = handler.ui_text(args)
        assert out["status"] == "error"
        assert out["reason"] == "invalid_argument"
    assert _calls(log) == []
    guard.validate("ui_text", {"text": "", "clear": True})


def test_ui_tap_selector_has_no_nth(make_adb):
    """Strict mode taps only a unique match, so nth is not offered."""
    from android_re_mcp.server import TOOL_SCHEMAS

    schema = next(s for s in TOOL_SCHEMAS if s["name"] == "ui_tap_selector")
    assert "nth" not in schema["inputSchema"]["properties"]
