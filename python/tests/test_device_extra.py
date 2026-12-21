"""The device-extra group: argv, parsing and refusals against a fake adb.

Device output in the fixtures is what f982678d (Android 16) printed on
2026-12-20: `wm size`, `pm list packages`, `dumpsys package` version lines,
`dumpsys input_method` mInputShown, `dumpsys window` isKeyguardShowing,
`dumpsys power` mWakefulness and the `cmd statusbar` usage text.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers.device_extra import DeviceExtraHandler

WM_SIZE = "Physical size: 1240x2772\n"
PM_ALL = "package:com.android.settings\npackage:com.liuzh.deviceinfo\npackage:com.dbs.dbspaylah\n"
PM_USER = "package:com.dbs.dbspaylah\npackage:com.liuzh.deviceinfo\n"
PM_SYSTEM = "package:com.android.settings\n"
DUMPSYS_SETTINGS = (
    "    versionCode=16000000 minSdk=33 targetSdk=36\n"
    "    minExtensionVersions=[]\n"
    "    versionName=16.0.0\n"
)
STATUSBAR_USAGE = (
    "  Usage: adb shell cmd statusbar <command>\n"
    "    known commands:\n"
    "     status-bar-insets\n"
    "     tile-service-add\n"
)


@pytest.fixture
def fake_adb(monkeypatch, tmp_path):
    """Install an adb that logs its argv and answers from a state directory."""
    log = tmp_path / "argv.log"
    state = tmp_path / "state"
    state.mkdir()

    def install(**files: str):
        for name, text in files.items():
            (state / name).write_text(text)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        adb = bin_dir / "adb"
        adb.write_text(f"""#!/bin/sh
for a in "$@"; do printf '%s\\n' "$a" >> "{log}"; done
printf '%s\\n' __END__ >> "{log}"
S="{state}"
[ "$1" = "-s" ] && shift 2
[ "$1" = "shell" ] && shift
case "$*" in
  "wm size") cat "$S/wm_size" ;;
  "pm list packages -3") cat "$S/pm_user" ;;
  "pm list packages -s") cat "$S/pm_system" ;;
  "pm list packages") cat "$S/pm_all" ;;
  "dumpsys package "*) cat "$S/dumpsys_package" 2>/dev/null || : ;;
  "dumpsys input_method")
    n=$(cat "$S/ime_calls" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$S/ime_calls"
    if [ -f "$S/ime_$n" ]; then cat "$S/ime_$n"; else cat "$S/ime_last"; fi ;;
  "dumpsys window")
    n=$(cat "$S/win_calls" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$S/win_calls"
    if [ -f "$S/win_$n" ]; then cat "$S/win_$n"; else cat "$S/win_last"; fi ;;
  "dumpsys power") cat "$S/power" ;;
  "cmd statusbar "*) cat "$S/statusbar" 2>/dev/null || : ;;
  "input draganddrop "*) cat "$S/drag" 2>/dev/null || : ;;
  *"; "*|*" && "*) sh -c "$*" ;;
  *) : ;;
esac
""")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        # The device's `input`, for scripts the fake runs (double tap, held drag):
        # call n exits with the code in input_rc_<n> (default 0) and prints input_err_<n>.
        device_input = bin_dir / "input"
        device_input.write_text(f"""#!/bin/sh
S="{state}"
n=$(cat "$S/input_calls" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$S/input_calls"
[ -f "$S/input_err_$n" ] && cat "$S/input_err_$n" >&2
[ -f "$S/input_rc_$n" ] && exit $(cat "$S/input_rc_$n")
exit 0
""")
        device_input.chmod(device_input.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        return log

    return install


def _calls(log) -> list[list[str]]:
    calls, current = [], []
    if not log.exists():
        return calls
    for line in log.read_text().splitlines():
        if line == "__END__":
            calls.append(current)
            current = []
        else:
            current.append(line)
    return calls


def _shell(calls) -> list[list[str]]:
    """Each call's argv after `adb [-s serial] shell`."""
    out = []
    for argv in calls:
        if argv[:1] == ["-s"]:
            argv = argv[2:]
        if argv[:1] == ["shell"]:
            out.append(argv[1:])
    return out


@pytest.fixture
def extra():
    return DeviceExtraHandler(device_mod.DeviceHandler())


@pytest.mark.parametrize("direction, check", [
    ("down", lambda x1, y1, x2, y2: y1 > y2 and x1 == x2),
    ("up", lambda x1, y1, x2, y2: y1 < y2 and x1 == x2),
    ("left", lambda x1, y1, x2, y2: x1 < x2 and y1 == y2),
    ("right", lambda x1, y1, x2, y2: x1 > x2 and y1 == y2),
])
def test_ui_scroll_swipes_the_finger_against_the_content_direction(fake_adb, extra, direction, check):
    log = fake_adb(wm_size=WM_SIZE)
    out = extra.ui_scroll({"direction": direction, "amount": "medium", "variance_pct": 0})
    assert out["status"] == "ok", out
    swipe = [argv for argv in _shell(_calls(log)) if argv[:2] == ["input", "swipe"]]
    assert len(swipe) == 1
    x1, y1, x2, y2, duration = map(int, swipe[0][2:])
    assert check(x1, y1, x2, y2) and duration == 350
    travel = abs(y1 - y2) if direction in ("up", "down") else abs(x1 - x2)
    span = 2772 if direction in ("up", "down") else 1240
    assert abs(travel - span * 0.5) <= 2
    assert out["output"]["swipe"] == [x1, y1, x2, y2]


def test_ui_scroll_amounts_and_clamping(fake_adb, extra):
    log = fake_adb(wm_size=WM_SIZE)
    for amount, fraction in (("small", 0.25), ("large", 0.75)):
        out = extra.ui_scroll({"direction": "down", "amount": amount, "variance_pct": 0})
        x1, y1, x2, y2 = out["output"]["swipe"]
        assert abs((y1 - y2) - 2772 * fraction) <= 2
        assert all(0 <= v < 2772 for v in (y1, y2))
    assert len([a for a in _shell(_calls(log)) if a[:2] == ["input", "swipe"]]) == 2


def test_ui_scroll_without_a_screen_size_errors(fake_adb, extra):
    fake_adb(wm_size="")
    out = extra.ui_scroll({"direction": "down"})
    assert out["status"] == "error" and out["reason"] == "screen_size_unknown"


def test_long_press_double_tap_and_drag_argv(fake_adb, extra):
    log = fake_adb(wm_size=WM_SIZE)
    assert extra.ui_long_press({"x": 10, "y": 20})["status"] == "ok"
    assert extra.ui_long_press({"x": 10, "y": 20, "duration_ms": 2500, "serial": "f982678d"})["status"] == "ok"
    assert extra.ui_double_tap({"x": 5, "y": 6})["status"] == "ok"
    assert extra.ui_drag({"x1": 1, "y1": 2, "x2": 3, "y2": 4})["status"] == "ok"
    assert extra.ui_drag({"x1": 1, "y1": 2, "x2": 3, "y2": 4, "duration_ms": 900})["status"] == "ok"
    calls = _calls(log)
    assert calls[1][:2] == ["-s", "f982678d"]
    shell = _shell(calls)
    assert shell[0] == ["input", "swipe", "10", "20", "10", "20", "1000"]
    assert shell[1] == ["input", "swipe", "10", "20", "10", "20", "2500"]
    assert shell[2] == ["input tap 5 6 & p=$!; sleep 0.1; input tap 5 6 || exit $?; wait $p"]
    assert shell[3] == ["input", "draganddrop", "1", "2", "3", "4", "500"]
    assert shell[4] == ["input", "draganddrop", "1", "2", "3", "4", "900"]


def test_drag_on_a_build_without_draganddrop_errors(fake_adb, extra):
    fake_adb(drag="Error: Unknown command: draganddrop\n")
    out = extra.ui_drag({"x1": 1, "y1": 2, "x2": 3, "y2": 4})
    assert out["status"] == "error" and out["reason"] == "draganddrop_unsupported"


def test_open_uri_sends_a_view_intent_with_a_lowercased_scheme(fake_adb, extra):
    log = fake_adb()
    out = extra.adb_open_uri({"uri": "HTTPS://example.com/a?b=c&d=e", "package": "com.android.chrome",
                              "mime_type": "text/html", "serial": "f982678d"})
    assert out["status"] == "ok", out
    assert out["tool"] == "adb_open_uri" and out["output"]["uri"] == "https://example.com/a?b=c&d=e"
    shell = _shell(_calls(log))
    am = " ".join(shell[-1])
    assert "android.intent.action.VIEW" in am
    assert "'https://example.com/a?b=c&d=e'" in am
    assert "com.android.chrome" in am and "text/html" in am


def test_open_uri_refuses_other_schemes_unless_allowed(fake_adb, extra):
    log = fake_adb()
    out = extra.adb_open_uri({"uri": "myapp://open/item/1"})
    assert out["status"] == "error" and out["reason"] == "scheme_not_allowed"
    assert _calls(log) == []
    out = extra.adb_open_uri({"uri": "myapp://open/item/1", "allow_any_scheme": True})
    assert out["status"] == "ok", out
    assert "myapp://open/item/1" in " ".join(_shell(_calls(log))[-1])


def test_adb_apps_filters_and_versions(fake_adb, extra):
    log = fake_adb(pm_all=PM_ALL, pm_user=PM_USER, pm_system=PM_SYSTEM, dumpsys_package=DUMPSYS_SETTINGS)
    out = extra.adb_apps({})["output"]
    assert out["count"] == 3 and out["packages"][0] == "com.android.settings"
    assert "name_query" in out["note"]
    assert extra.adb_apps({"filter": "user"})["output"]["packages"] == [
        "com.dbs.dbspaylah", "com.liuzh.deviceinfo"]
    assert extra.adb_apps({"filter": "system"})["output"]["count"] == 1
    out = extra.adb_apps({"name_query": "SETTINGS"})["output"]
    assert out["packages"] == [{"package": "com.android.settings", "version_name": "16.0.0",
                                "version_code": 16000000}]
    out = extra.adb_apps({"name_query": "com.", "max_details": 1})["output"]
    assert out["packages"] == sorted(PM_ALL.replace("package:", "").split())
    assert "max_details" in out["note"]
    shell = _shell(_calls(log))
    assert ["pm", "list", "packages", "-3"] in shell and ["pm", "list", "packages", "-s"] in shell
    assert ["dumpsys", "package", "com.android.settings"] in shell
    assert sum(1 for a in shell if a[:2] == ["dumpsys", "package"]) == 1


def test_open_panel_commands_and_unsupported_build(fake_adb, extra):
    log = fake_adb(statusbar="")
    for panel, sub in (("notifications", "expand-notifications"), ("quick_settings", "expand-settings"),
                       ("collapse", "collapse")):
        assert extra.ui_open_panel({"panel": panel})["status"] == "ok"
        assert _shell(_calls(log))[-1] == ["cmd", "statusbar", sub]
    fake_adb(statusbar=STATUSBAR_USAGE)
    out = extra.ui_open_panel({"panel": "notifications"})
    assert out["status"] == "error" and out["reason"] == "statusbar_unsupported"


def test_dismiss_keyboard_sends_back_only_when_shown(fake_adb, extra):
    log = fake_adb(ime_1="      mInputShown=false\n  mIsInputViewShown=true mStatusIcon=0\n",
                   ime_last="      mInputShown=false\n")
    out = extra.ui_dismiss_keyboard({})
    assert out["output"]["keyboard_visible"] is False and out["output"]["dismissed"] is False
    assert not any(a[:1] == ["input"] for a in _shell(_calls(log)))

    log = fake_adb(ime_1="      mInputShown=true\n", ime_last="      mInputShown=false\n")
    (log.parent / "state" / "ime_calls").unlink()
    out = extra.ui_dismiss_keyboard({})
    assert out["output"] == {"keyboard_visible": False, "dismissed": True}
    assert ["input", "keyevent", "4"] in _shell(_calls(log))


def test_dismiss_keyboard_unknown_state_errors(fake_adb, extra):
    fake_adb(ime_1="nothing here\n", ime_last="")
    out = extra.ui_dismiss_keyboard({})
    assert out["status"] == "error" and out["reason"] == "ime_state_unknown"


def test_power_wake_dismisses_a_keyguard_and_reports_it(fake_adb, extra):
    log = fake_adb(win_1="    isKeyguardShowing=true\n", win_last="    isKeyguardShowing=false\n",
                   power="  mWakefulness=Awake\n")
    out = extra.adb_power({"action": "wake"})["output"]
    assert out["keyguard"] == "dismissed" and out["screen_on"] is True
    shell = _shell(_calls(log))
    assert ["input", "keyevent", "KEYCODE_WAKEUP"] in shell and ["wm", "dismiss-keyguard"] in shell


def test_power_wake_on_a_secure_keyguard_stays_locked(fake_adb, extra):
    fake_adb(win_1="    isKeyguardShowing=true\n", win_last="    isKeyguardShowing=true\n",
             power="  mWakefulness=Awake\n")
    assert extra.adb_power({"action": "wake"})["output"]["keyguard"] == "locked"


def test_power_wake_without_keyguard_and_sleep(fake_adb, extra):
    log = fake_adb(win_last="    isKeyguardShowing=false\n", power="  mWakefulness=Asleep\n")
    out = extra.adb_power({"action": "wake"})["output"]
    assert out["keyguard"] == "none"
    assert ["wm", "dismiss-keyguard"] not in _shell(_calls(log))
    out = extra.adb_power({"action": "sleep"})["output"]
    assert out["screen_on"] is False and "keyguard" not in out
    assert ["input", "keyevent", "KEYCODE_SLEEP"] in _shell(_calls(log))


@pytest.fixture
def group_on(monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")


@pytest.mark.parametrize("tool, args", [
    ("ui_scroll", {}),
    ("ui_scroll", {"direction": "sideways"}),
    ("ui_scroll", {"direction": "down", "amount": "huge"}),
    ("ui_scroll", {"direction": "down", "variance_pct": 21}),
    ("ui_long_press", {"x": 1}),
    ("ui_long_press", {"x": 1, "y": 2, "duration_ms": 0}),
    ("ui_double_tap", {"x": -1, "y": 2}),
    ("ui_drag", {"x1": 1, "y1": 2, "x2": 3}),
    ("ui_drag", {"x1": 1, "y1": 2, "x2": 3, "y2": 4, "duration_ms": 60001}),
    ("adb_open_uri", {}),
    ("adb_open_uri", {"uri": "no-scheme-here"}),
    ("adb_open_uri", {"uri": "https://a\nb"}),
    ("adb_open_uri", {"uri": "https://a", "package": "not a package"}),
    ("adb_open_uri", {"uri": "https://a", "allow_any_scheme": "yes"}),
    ("adb_apps", {"filter": "games"}),
    ("adb_apps", {"max_details": 201}),
    ("ui_open_panel", {"panel": "recents"}),
    ("adb_power", {"action": "reboot"}),
])
def test_guard_refuses_bad_arguments(group_on, tool, args):
    with pytest.raises(guard.GuardError):
        guard.validate(tool, args)


def test_guard_accepts_good_arguments(group_on):
    for tool, args in (
        ("ui_scroll", {"direction": "down", "amount": "small", "variance_pct": 0}),
        ("ui_long_press", {"x": 1, "y": 2, "duration_ms": 60000}),
        ("ui_double_tap", {"x": 0, "y": 0}),
        ("ui_drag", {"x1": 1, "y1": 2, "x2": 3, "y2": 4}),
        ("adb_open_uri", {"uri": "content://media/x", "allow_any_scheme": True}),
        ("adb_apps", {"filter": "user", "name_query": "chrome", "max_details": 0}),
        ("ui_open_panel", {"panel": "quick_settings"}),
        ("ui_dismiss_keyboard", {}),
        ("adb_power", {"action": "sleep", "serial": "f982678d"}),
    ):
        guard.validate(tool, args)


def test_device_extra_tools_are_refused_while_the_group_is_off():
    with pytest.raises(guard.GuardError, match="'device-extra' tool group"):
        guard.validate("ui_scroll", {"direction": "down"})


def test_device_extra_queues_behind_the_device_handler(extra):
    assert extra._SERIALIZE is True and extra._serial_owner is extra.device


def test_dismiss_keyboard_waits_for_the_hide_animation(fake_adb, extra, monkeypatch):
    """Right after BACK the keyboard still reads as shown (seen live on Android 16)."""
    from android_re_mcp.handlers import device_extra

    monkeypatch.setattr(device_extra, "_IME_POLL_S", 0)
    log = fake_adb(ime_1="      mInputShown=true\n", ime_2="      mInputShown=true\n",
                   ime_3="      mInputShown=true\n", ime_last="      mInputShown=false\n")
    out = extra.ui_dismiss_keyboard({})
    assert out["output"] == {"keyboard_visible": False, "dismissed": True}
    assert sum(1 for a in _shell(_calls(log)) if a == ["input", "keyevent", "4"]) == 1


# ── ui_batch ──────────────────────────────────────────────────────────────

def _call(name: str, arguments: dict):
    import asyncio
    import json

    from mcp.types import CallToolRequest, CallToolRequestParams

    from android_re_mcp import server as server_mod

    srv = server_mod.create_server()
    handler = srv.request_handlers[CallToolRequest]
    result = asyncio.run(handler(CallToolRequest(
        method="tools/call", params=CallToolRequestParams(name=name, arguments=arguments)))).root
    return result, json.loads(result.content[0].text)


def test_ui_batch_runs_each_step_through_the_tool_with_the_serial(fake_adb, group_on):
    log = fake_adb(wm_size=WM_SIZE)
    result, body = _call("ui_batch", {"serial": "f982678d", "steps": [
        {"tool": "ui_tap", "args": {"x": 1, "y": 2}},
        {"tool": "delay", "args": {"milliseconds": 5}},
        {"tool": "ui_key", "args": {"key": "HOME"}},
        {"tool": "ui_long_press", "args": {"x": 3, "y": 4, "duration_ms": 700}},
    ]})
    assert result.isError is not True, body
    out = body["output"]
    assert [s["tool"] for s in out["steps"]] == ["ui_tap", "delay", "ui_key", "ui_long_press"]
    assert out["completed"] == 4 and "failed_at" not in out
    calls = _calls(log)
    assert all(argv[:2] == ["-s", "f982678d"] for argv in calls)
    shell = _shell(calls)
    assert ["input", "tap", "1", "2"] in shell
    assert ["input", "swipe", "3", "4", "3", "4", "700"] in shell
    assert any(a[:2] == ["input", "keyevent"] for a in shell)


def test_ui_batch_stops_at_the_first_failure_unless_told_not_to(fake_adb, group_on):
    log = fake_adb()
    steps = [{"tool": "ui_tap_text", "args": {"text": "Nowhere"}}, {"tool": "ui_tap", "args": {"x": 9, "y": 9}}]
    result, body = _call("ui_batch", {"steps": steps})
    assert result.isError is True and body["reason"] == "batch_step_failed"
    assert body["output"]["failed_at"] == 0 and len(body["output"]["steps"]) == 1
    assert ["input", "tap", "9", "9"] not in _shell(_calls(log))

    result, body = _call("ui_batch", {"steps": steps, "stop_on_error": False})
    assert result.isError is not True
    assert body["output"]["failed_at"] == 0 and body["output"]["completed"] == 1
    assert ["input", "tap", "9", "9"] in _shell(_calls(log))


def test_ui_batch_checks_every_step_before_running_any(fake_adb, group_on):
    log = fake_adb()
    result, body = _call("ui_batch", {"steps": [
        {"tool": "ui_tap", "args": {"x": 1, "y": 2}},
        {"tool": "ui_swipe", "args": {"x1": 1}},
    ]})
    assert result.isError is True and body["reason"] == "guard_refused"
    assert "step 1 (ui_swipe)" in body["error"]
    assert _calls(log) == []


@pytest.mark.parametrize("arguments, needle", [
    ({"steps": []}, "1 to 20"),
    ({"steps": [{"tool": "ui_tap", "args": {"x": 1, "y": 1}}] * 21}, "1 to 20"),
    ({"steps": [{"tool": "ui_batch", "args": {"steps": []}}]}, "'tool' must be one of"),
    ({"steps": [{"tool": "adb_shell", "args": {"command": "id"}}]}, "'tool' must be one of"),
    ({"steps": [{"tool": "delay", "args": {"milliseconds": 10001}}]}, "milliseconds"),
    ({"steps": [{"tool": "delay"}]}, "milliseconds"),
    ({"steps": [{"tool": "ui_tap", "args": [1, 2]}]}, "'args' must be an object"),
    ({"steps": [{"tool": "ui_tap", "args": {"x": 1, "y": 1}}], "stop_on_error": "no"}, "stop_on_error"),
])
def test_ui_batch_refusals(group_on, arguments, needle):
    with pytest.raises(guard.GuardError, match=needle):
        guard.validate("ui_batch", arguments)


def test_ui_batch_final_dump_failure_keeps_the_step_results(fake_adb, group_on):
    fake_adb()
    result, body = _call("ui_batch", {"final_dump": True,
                                      "steps": [{"tool": "ui_tap", "args": {"x": 1, "y": 2}}]})
    assert result.isError is not True, body
    out = body["output"]
    assert out["completed"] == 1 and out["steps"][0]["status"] == "ok"
    assert "final_dump_error" in out and "final_dump" not in out


def test_ui_batch_is_refused_while_the_group_is_off(fake_adb):
    result, body = _call("ui_batch", {"steps": [{"tool": "ui_tap", "args": {"x": 1, "y": 2}}]})
    assert result.isError is True and "'device-extra' tool group" in body["error"]


# ── annotated screenshots and element crops (Pillow) ─────────────────────

SHOT_XML = (
    "<?xml version='1.0'?><hierarchy rotation=\"0\">"
    "<node class=\"android.widget.Button\" text=\"OK\" clickable=\"true\" bounds=\"[20,40][120,90]\"/>"
    "<node class=\"android.widget.TextView\" text=\"Title\" bounds=\"[10,200][190,240]\"/>"
    "<node class=\"android.view.View\" bounds=\"[0,0][0,0]\"/>"
    "<node class=\"android.widget.FrameLayout\" resource-id=\"android:id/content\" bounds=\"[0,0][200,400]\"/>"
    "<node class=\"android.widget.ScrollView\" text=\"Whole page\" bounds=\"[0,0][200,380]\"/>"
    "</hierarchy>"
)


@pytest.fixture
def shot_adb(monkeypatch, tmp_path):
    """adb that answers screencap with a 200x400 white PNG and dumps SHOT_XML."""
    from PIL import Image

    png = tmp_path / "screen.png"
    Image.new("RGB", (200, 400), (255, 255, 255)).save(png)

    def install(xml: str = SHOT_XML):
        (tmp_path / "ui.xml").write_text(xml)
        bin_dir = tmp_path / "shotbin"
        bin_dir.mkdir(exist_ok=True)
        adb = bin_dir / "adb"
        adb.write_text(f"""#!/bin/sh
case " $* " in
  *" screencap "*) cat "{png}" ;;
  *" wm size "*) printf 'Physical size: 200x400\\n' ;;
  *uiautomator*) cat "{tmp_path / 'ui.xml'}" ;;
  *) : ;;
esac
""")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")

    return install


def test_annotated_screenshot_marks_each_on_screen_element(shot_adb, extra, tmp_path):
    from PIL import Image

    shot_adb()
    target = tmp_path / "marked.png"
    out = extra.ui_screenshot_annotated({"output_path": str(target)})
    assert out["status"] == "ok", out
    marks = out["output"]["marks"]
    # The id-only layout container and the near-full-screen node are not marked.
    assert [(m["i"], m["label"], m["center"]) for m in marks] == [(1, "OK", [70, 65]), (2, "Title", [100, 220])]
    image = Image.open(target).convert("RGB")
    assert image.size == (200, 400)
    assert image.getpixel((20, 60))[0] > 200 and image.getpixel((20, 60))[1] < 100  # red box edge
    assert image.getpixel((150, 350)) == (255, 255, 255)  # untouched background


def test_annotated_screenshot_scales_and_says_how_to_map_back(shot_adb, extra, tmp_path):
    from PIL import Image

    shot_adb()
    out = extra.ui_screenshot_annotated({"output_path": str(tmp_path / "s.png"), "max_size": 320})["output"]
    assert out["image_size"] == [160, 320] and "0.8000" in out["coordinates"]
    assert Image.open(tmp_path / "s.png").size == (160, 320)
    assert out["marks"][0]["center"] == [70, 65]  # still device coordinates


def test_node_screenshot_crops_to_the_element(shot_adb, extra, tmp_path):
    from PIL import Image

    shot_adb()
    out = extra.ui_node_screenshot({"text": "OK", "output_path": str(tmp_path / "n.png")})
    assert out["status"] == "ok", out
    assert out["output"]["bounds"] == [20, 40, 120, 90] and out["output"]["image_size"] == [100, 50]
    assert Image.open(tmp_path / "n.png").size == (100, 50)


def test_node_screenshot_refusals(shot_adb, extra):
    shot_adb()
    assert extra.ui_node_screenshot({"text": "Missing"})["reason"] == "ui_element_not_found"
    assert extra.ui_node_screenshot({"class_name": "android.widget", "exact": False})["reason"] == "ui_element_ambiguous"
    assert extra.ui_node_screenshot({"class_name": "android.view.View"})["reason"] == "ui_element_bounds_invalid"


def test_node_screenshot_shows_only_the_visible_part(shot_adb, extra, tmp_path):
    xml = SHOT_XML.replace("[10,200][190,240]", "[150,380][260,460]")
    shot_adb(xml)
    out = extra.ui_node_screenshot({"text": "Title", "output_path": str(tmp_path / "c.png")})["output"]
    assert out["bounds"] == [150, 380, 200, 400] and "visible part" in out["note"]


def test_screenshot_tools_without_pillow_are_missing_tool(shot_adb, extra, monkeypatch):
    from android_re_mcp.handlers import device_extra

    shot_adb()
    monkeypatch.setattr(device_extra, "_pillow", lambda: None)
    for out in (extra.ui_screenshot_annotated({}), extra.ui_node_screenshot({"text": "OK"})):
        assert out["status"] == "missing_tool" and "Pillow" in out["error"]


@pytest.mark.parametrize("tool, args", [
    ("ui_screenshot_annotated", {"max_size": 319}),
    ("ui_screenshot_annotated", {"output_path": "/tmp/x.jpg"}),
    ("ui_node_screenshot", {}),
    ("ui_node_screenshot", {"text": "OK", "exact": "yes"}),
    ("ui_node_screenshot", {"text": "OK", "output_path": "/tmp/x.gif"}),
])
def test_screenshot_guard_refusals(group_on, tool, args):
    with pytest.raises(guard.GuardError):
        guard.validate(tool, args)


# ── node actions through the resident service ─────────────────────────────

@pytest.fixture
def node_service(monkeypatch, extra):
    """Stand in for the resident service: record /action queries, answer canned JSON."""
    from android_re_mcp.handlers import device_extra

    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "1")
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    seen: dict = {"paths": []}

    def fake_dump(serial, tool, deadline):
        extra.device._ui_services[extra.device._ui_service_key(serial)] = {"port": 19876, "token": "t" * 32}
        return "<hierarchy/>", None

    monkeypatch.setattr(extra.device, "_resident_dump_sync", fake_dump)

    def answer(status: int, payload):
        def fake_get(port, path, timeout, token):
            seen["paths"].append(path)
            seen["token"] = token
            body = payload if isinstance(payload, bytes) else device_extra.json.dumps(payload).encode()
            return status, {}, body, ""
        monkeypatch.setattr(device_mod, "_http_get_sync", fake_get)

    seen["answer"] = answer
    return seen


def _query(path: str) -> dict:
    import urllib.parse

    assert path.startswith("/action?")
    return dict(urllib.parse.parse_qsl(path.split("?", 1)[1], keep_blank_values=True))


NODE = {"class": "android.widget.EditText", "text": "wifi", "desc": "", "id": "x:id/search_src_text",
        "bounds": "[196,533][1170,673]", "editable": True, "actions": ["click", "set_text", "custom:Enter"]}


def test_node_action_sends_the_selector_and_action(node_service, extra):
    node_service["answer"](200, {"status": "ok", "action": "set_text", "performed": True,
                                 "target": "node", "node": NODE})
    out = extra.ui_node_action({"resource_id": "search_src_text", "action": "set_text", "value": "a b&c=d",
                                "exact": False, "serial": "f982678d"})
    assert out["status"] == "ok" and out["output"]["performed"] is True and out["output"]["node"] == NODE
    assert _query(node_service["paths"][-1]) == {"action": "set_text", "exact": "0",
                                                 "resource_id": "search_src_text", "value": "a b&c=d"}
    assert node_service["token"] == "t" * 32
    extra.ui_node_action({"text": "Bluetooth", "action": "custom", "label": "Upvote"})
    assert _query(node_service["paths"][-1]) == {"action": "custom", "exact": "1", "text": "Bluetooth",
                                                 "label": "Upvote"}
    extra.ui_node_info({"desc": "Search box"})
    assert _query(node_service["paths"][-1]) == {"action": "info", "exact": "1", "desc": "Search box"}


@pytest.mark.parametrize("status, payload, reason", [
    (404, {"status": "error", "reason": "ui_element_not_found", "error": "no UI element matches"},
     "ui_element_not_found"),
    (404, {"status": "error", "reason": "action_not_found", "error": "no custom action"}, "action_not_found"),
    (400, {"status": "error", "reason": "invalid_argument", "error": "unknown action"}, "invalid_argument"),
    (404, b"not found\n", "resident_outdated"),
])
def test_node_action_error_answers(node_service, extra, status, payload, reason):
    node_service["answer"](status, payload)
    out = extra.ui_node_action({"text": "x", "action": "click"})
    assert out["status"] == "error" and out["reason"] == reason


def test_node_action_ambiguity_carries_the_candidates(node_service, extra):
    node_service["answer"](409, {"status": "error", "reason": "ui_element_ambiguous", "match_count": 2,
                                 "candidates": [NODE, NODE]})
    out = extra.ui_node_info({"class_name": "android.widget.EditText"})
    assert out["reason"] == "ui_element_ambiguous" and len(out["output"]["candidates"]) == 2


def test_node_action_needs_the_resident_service(node_service, extra, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_UI_RESIDENT_SERVICE", "0")
    out = extra.ui_node_action({"text": "x", "action": "click"})
    assert out["status"] == "error" and out["reason"] == "resident_required"
    assert node_service["paths"] == []


def test_node_action_reports_a_service_that_does_not_start(node_service, extra, monkeypatch):
    monkeypatch.setattr(extra.device, "_resident_dump_sync", lambda serial, tool, deadline: (None, None))
    assert extra.ui_node_info({"text": "x"})["reason"] == "resident_unavailable"


@pytest.mark.parametrize("tool, args", [
    ("ui_node_action", {"text": "x"}),
    ("ui_node_action", {"action": "click"}),
    ("ui_node_action", {"text": "x", "action": "swipe"}),
    ("ui_node_action", {"text": "x", "action": "set_text"}),
    ("ui_node_action", {"text": "x", "action": "click", "value": "v"}),
    ("ui_node_action", {"text": "x", "action": "custom"}),
    ("ui_node_action", {"text": "x", "action": "click", "label": "L"}),
    ("ui_node_action", {"text": "x", "action": "set_text", "value": "a\x00b"}),
    ("ui_node_info", {}),
    ("ui_node_info", {"text": "x", "exact": "no"}),
])
def test_node_guard_refusals(group_on, tool, args):
    with pytest.raises(guard.GuardError):
        guard.validate(tool, args)


def test_node_guard_accepts_an_empty_set_text_to_clear(group_on):
    guard.validate("ui_node_action", {"resource_id": "search_src_text", "action": "set_text", "value": ""})
    guard.validate("ui_node_action", {"text": "x", "action": "custom", "label": "Enter"})


def test_ui_service_source_guards_the_action_endpoint():
    """/action sits behind the token check and the request-line cap."""
    from pathlib import Path

    source = (Path(device_mod.__file__).parent.parent / "assets" / "UiDumpService.java").read_text()
    token_check = source.index("MessageDigest.isEqual(token, presented)")
    assert source.index('"/action".equals(path)') > token_check
    assert source.index("requestLine.length() > MAX_REQUEST_LINE") < token_check
    assert 'bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1")' in source


# ── work-order gaps: hold_ms, screenshot options, bounds crops, caution ───

def test_drag_hold_presses_first_in_one_shell(fake_adb, extra):
    log = fake_adb(wm_size=WM_SIZE)
    out = extra.ui_drag({"x1": 1, "y1": 2, "x2": 3, "y2": 4, "hold_ms": 250})
    assert out["status"] == "ok" and out["output"]["hold_ms"] == 250
    assert _shell(_calls(log))[-1] == ["input swipe 1 2 1 2 250 && input draganddrop 1 2 3 4 500"]


@pytest.mark.parametrize("failing_call", [1, 2])
def test_double_tap_reports_a_failed_tap(fake_adb, extra, failing_call):
    # A trailing bare `wait` exits 0 whatever the taps did, so a failed tap read as ok.
    fake_adb(**{f"input_rc_{failing_call}": "1", f"input_err_{failing_call}": "Error: injection failed\n"})
    out = extra.ui_double_tap({"x": 5, "y": 6})
    assert out["status"] == "error" and out["reason"] == "adb_input_failed", out


def test_double_tap_ok_when_both_taps_succeed(fake_adb, extra):
    fake_adb()
    assert extra.ui_double_tap({"x": 5, "y": 6})["status"] == "ok"


def test_drag_hold_reports_a_failed_shell(fake_adb, extra):
    # `input` exits 0 even on an unknown command; a non-zero exit (here: not found) is a failure.
    fake_adb(input_rc_1="127", input_err_1="/system/bin/sh: input: inaccessible or not found\n")
    out = extra.ui_drag({"x1": 1, "y1": 2, "x2": 3, "y2": 4, "hold_ms": 250})
    assert out["status"] == "error" and out["reason"] == "adb_input_failed", out


def test_drag_hold_guard(group_on):
    guard.validate("ui_drag", {"x1": 1, "y1": 2, "x2": 3, "y2": 4, "hold_ms": 1000})
    with pytest.raises(guard.GuardError):
        guard.validate("ui_drag", {"x1": 1, "y1": 2, "x2": 3, "y2": 4, "hold_ms": 1001})


def test_screenshot_max_size_and_jpeg(shot_adb, tmp_path):
    from PIL import Image

    shot_adb()
    target = tmp_path / "small.jpg"
    out = device_mod.DeviceHandler().scrcpy_screenshot({"output_path": str(target), "max_size": 320,
                                                        "quality": 60})
    assert out["status"] == "ok", out
    assert out["output"]["image_size"] == [160, 320]
    assert "device x = image x * 1.2500" in out["output"]["coordinates"]
    image = Image.open(target)
    assert image.format == "JPEG" and image.size == (160, 320)


def test_screenshot_without_the_new_options_is_byte_identical(shot_adb, tmp_path):
    shot_adb()
    target = tmp_path / "plain.png"
    out = device_mod.DeviceHandler().scrcpy_screenshot({"output_path": str(target)})
    assert out["status"] == "ok" and set(out["output"]) == {"screenshot_path", "size_bytes", "note"}
    assert target.read_bytes() == (tmp_path / "screen.png").read_bytes()


def test_screenshot_options_need_the_group(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_ALLOWED_DIRS", str(tmp_path))
    jpg = str(tmp_path / "a.jpg")
    # Off: the options are dropped and a .jpg path is refused.
    assert "max_size" not in guard.validate("scrcpy_screenshot", {"max_size": 500})
    with pytest.raises(guard.GuardError, match=r"\.png"):
        guard.validate("scrcpy_screenshot", {"output_path": jpg})
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")
    assert guard.validate("scrcpy_screenshot", {"output_path": jpg, "quality": 80})["quality"] == 80
    for bad in ({"max_size": 100}, {"quality": 0}, {"quality": 50, "output_path": str(tmp_path / "a.png")}):
        with pytest.raises(guard.GuardError):
            guard.validate("scrcpy_screenshot", bad)


def test_node_screenshot_by_bounds_skips_the_dump_and_saves_jpeg(shot_adb, extra, tmp_path):
    from PIL import Image

    shot_adb(xml="not xml at all")  # a dump would fail; bounds must not need one
    target = tmp_path / "crop.jpg"
    out = extra.ui_node_screenshot({"bounds": "[10,20][110,70]", "output_path": str(target)})
    assert out["status"] == "ok", out
    assert out["output"]["bounds"] == [10, 20, 110, 70] and "element" not in out["output"]
    assert Image.open(target).format == "JPEG" and Image.open(target).size == (100, 50)


def test_node_screenshot_bounds_guard(group_on):
    guard.validate("ui_node_screenshot", {"bounds": "[0,0][10,10]"})
    for bad in ({"bounds": "0,0,10,10"}, {"bounds": "[0,0][10,10]", "text": "OK"}, {}):
        with pytest.raises(guard.GuardError):
            guard.validate("ui_node_screenshot", bad)


def test_caution_reaches_the_node_and_selector_outputs(node_service, extra, monkeypatch):
    node_service["answer"](200, {"status": "ok", "action": "info", "node": NODE})
    assert "caution" not in extra.ui_node_info({"text": "x"})["output"]
    monkeypatch.setenv("ANDROID_RE_MCP_UI_UNTRUSTED_WARNING", "1")
    assert "untrusted app" in extra.ui_node_info({"text": "x"})["output"]["caution"]
    node_service["answer"](409, {"status": "error", "reason": "ui_element_ambiguous", "candidates": [NODE]})
    assert "untrusted app" in extra.ui_node_info({"text": "x"})["output"]["caution"]


def test_ui_service_source_climbs_to_an_ancestor_offering_the_action_and_emits_web_roles():
    from pathlib import Path

    source = (Path(device_mod.__file__).parent.parent / "assets" / "UiDumpService.java").read_text()
    assert "while (parent != null && !offers(parent, id))" in source
    assert '"AccessibilityNodeInfo.chromeRole"' in source and '"AccessibilityNodeInfo.targetUrl"' in source
    assert 'if ("link".equals(role) && target != null' in source


# ── the original work order's separate tools (supplement cuts restored) ───

def test_ui_find_lists_matches_and_answers_empty_on_none(shot_adb, extra):
    shot_adb()
    out = extra.ui_find({"text": "o", "exact": False})
    assert out["status"] == "ok" and out["tool"] == "ui_find", out
    assert [(m["text"], m["tappable"], m["name"]) for m in out["output"]["matches"]] == [
        ("OK", True, "OK"), ("Whole page", False, "Whole page")]
    assert out["output"]["match_count"] == 2
    none = extra.ui_find({"text": "Nothing here"})
    assert none["status"] == "ok" and none["output"]["matches"] == [] and none["output"]["match_count"] == 0


def test_transport_tools_map_onto_adb_transport(extra, monkeypatch):
    seen = []

    def fake_transport(args):
        seen.append(args)
        return {"status": "ok", "tool": "adb_transport", "output": {"echo": args["action"]}}

    monkeypatch.setattr(extra.device, "adb_transport", fake_transport)
    assert extra.adb_connect({"address": "10.0.0.5"})["tool"] == "adb_connect"
    assert extra.adb_disconnect({"address": "10.0.0.5:5555"})["tool"] == "adb_disconnect"
    assert extra.adb_mdns_connect({})["tool"] == "adb_mdns_connect"
    out = extra.adb_switch_transport({"to": "wifi", "port": 5556, "serial": "f982678d"})
    assert out["tool"] == "adb_switch_transport" and out["output"]["echo"] == "to_wifi"
    extra.adb_switch_transport({"to": "usb", "serial": "10.0.0.5:5556"})
    assert seen == [
        {"action": "connect", "address": "10.0.0.5"},
        {"action": "disconnect", "address": "10.0.0.5:5555"},
        {"action": "mdns"},
        {"action": "to_wifi", "serial": "f982678d", "port": 5556},
        {"action": "to_usb", "serial": "10.0.0.5:5556"},
    ]


def test_adb_connect_checks_the_real_output_through_adb_transport(fake_adb, extra):
    fake_adb()
    bin_adb = Path(os.environ["PATH"].split(":")[0]) / "adb"
    bin_adb.write_text("#!/bin/sh\necho 'failed to connect to 10.9.9.9:5555'\n")
    out = extra.adb_connect({"address": "10.9.9.9"})
    assert out["status"] == "error" and out["tool"] == "adb_connect" and out["reason"] == "adb_connect_failed"


@pytest.mark.parametrize("tool, args", [
    ("ui_find", {}),
    ("ui_find", {"text": "x", "max_results": 201}),
    ("ui_find", {"text": "x", "visible_only": "yes"}),
    ("adb_connect", {}),
    ("adb_connect", {"address": "-x"}),
    ("adb_disconnect", {"address": "a b\x00"}),
    ("adb_switch_transport", {}),
    ("adb_switch_transport", {"to": "bluetooth"}),
    ("adb_switch_transport", {"to": "usb", "port": 5555}),
    ("adb_switch_transport", {"to": "wifi", "port": 70000}),
])
def test_restored_tool_guard_refusals(group_on, tool, args):
    with pytest.raises(guard.GuardError):
        guard.validate(tool, args)


def test_restored_tools_are_in_the_group():
    for tool in ("ui_find", "adb_connect", "adb_disconnect", "adb_mdns_connect", "adb_switch_transport"):
        assert guard.tool_group(tool) == "device-extra"
        with pytest.raises(guard.GuardError, match="device-extra"):
            guard.validate(tool, {})


def test_scrcpy_screenshot_annotate(shot_adb, tmp_path):
    shot_adb()
    target = tmp_path / "marked.png"
    out = device_mod.DeviceHandler().scrcpy_screenshot({"annotate": True, "output_path": str(target)})
    assert out["status"] == "ok" and out["tool"] == "scrcpy_screenshot", out
    assert [m["label"] for m in out["output"]["marks"]] == ["OK", "Title"]


def test_scrcpy_screenshot_annotate_guard(monkeypatch):
    assert "annotate" not in guard.validate("scrcpy_screenshot", {"annotate": True})
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")
    assert guard.validate("scrcpy_screenshot", {"annotate": True})["annotate"] is True
    with pytest.raises(guard.GuardError):
        guard.validate("scrcpy_screenshot", {"annotate": True, "display_id": 1})
    with pytest.raises(guard.GuardError):
        guard.validate("scrcpy_screenshot", {"annotate": "yes"})


def test_ui_batch_accepts_ui_find(group_on):
    guard.validate("ui_batch", {"steps": [{"tool": "ui_find", "args": {"text": "OK"}}]})
