"""WP10/WP11 tests: app lifecycle tools and ui_scroll_to.

Hermetic with a scripted adb; the scroll tests feed dump sequences and
assert the per-direction swipe argv.
"""

from __future__ import annotations

import os
import stat
import textwrap

import pytest

from android_re_mcp.handlers import device as device_mod


@pytest.fixture()
def adb_state_script(monkeypatch, tmp_path):
    """A fake adb: per-command responses, rc overrides, and a state file
    (touched by listed commands) that switches `devices` answers."""
    log = tmp_path / "argv.log"
    marker = tmp_path / "state-marker"

    def install(responses: dict[str, str], *, rc: dict[str, int] | None = None,
                state_keys: dict[str, str] | None = None,
                touch_state: set[str] | None = None,
                dump_seq: "list[str] | None" = None):
        if log.exists():
            log.unlink()
        rc_map = rc or {}
        state_map = state_keys or {}
        touch = touch_state or set()
        bin_dir = tmp_path / f"bin-{len(list(tmp_path.iterdir()))}"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        lines = [
            "#!/bin/sh",
            'for a in "$@"; do printf \'%s\\n\' "$a" >> "' + str(log) + '"; done',
            'printf \'%s\\n\' __END__ >> "' + str(log) + '"',
        ]
        if dump_seq is not None:
            # A sequential dump source: dumps.xml.<n>, advancing a counter.
            seq = tmp_path / "dump-seq"
            lines += [
                "if [ \"$1\" = exec-out ]; then",
                f'  n=$(cat {seq} 2>/dev/null || echo 0)',
                f"  echo $((n+1)) > {seq}",
            ]
            for i, xml in enumerate(dump_seq):
                xml_file = tmp_path / f"dumps.xml.{i}"
                xml_file.write_text(xml)
                lines.append(f'  if [ "$n" = "{i}" ]; then cat {xml_file}; exit 0; fi')
            lines.append(f'  cat {tmp_path / f"dumps.xml.{len(dump_seq) - 1}"}')
            lines.append("  exit 0")
            lines.append("fi")
        lines.append('case "$*" in')
        for pattern, payload in responses.items():
            safe = pattern.replace('"', '\\"')
            code = rc_map.get(pattern, 0)
            if pattern in touch:
                lines.append(
                    f'  *"{safe}"*) printf x >> "{marker}"; '
                    f'printf \'%s\' "{payload}"; exit {code} ;;'
                )
            elif pattern in state_map:
                after = responses[state_map[pattern]]
                lines.append(
                    f'  *"{safe}"*)\n'
                    f'    if [ -f "{marker}" ]; then printf \'%s\' "{after}"; '
                    f'else printf \'%s\' "{payload}"; fi\n'
                    f'    exit {code} ;;'
                )
            else:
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


# ── WP10: app lifecycle ──────────────────────────────────────────────────

def test_app_launch_resolves_and_starts(adb_state_script):
    adb_state_script({
        "resolve-activity --brief": "priority=0 preferredOrder=0\n  com.example.app/.MainActivity\n",
        "am start -n": "Starting: Intent { cmp=com.example.app/.MainActivity }\n",
    })
    result = device_mod.DeviceHandler().adb_app_launch({"package": "com.example.app"})
    assert result["status"] == "ok", result
    assert result["output"]["component"] == "com.example.app/.MainActivity"
    assert result["output"]["via"] == "resolve-activity"


def test_app_launch_falls_back_to_monkey(adb_state_script):
    adb_state_script({
        "resolve-activity --brief": "(no resolved activity)\n",
        "monkey -p": "Events injected: 1\n",
    })
    result = device_mod.DeviceHandler().adb_app_launch({"package": "com.example.app"})
    assert result["status"] == "ok", result
    assert result["output"]["via"] == "monkey"


def test_app_launch_both_failing_is_no_launch_activity(adb_state_script):
    adb_state_script({
        "resolve-activity --brief": "",
        "monkey -p": "** Error: Not running anything\n",
    }, rc={"monkey -p": 1})
    result = device_mod.DeviceHandler().adb_app_launch({"package": "com.example.app"})
    assert result["status"] == "error"
    assert result["reason"] == "no_launch_activity"


def test_app_launch_locale_failure_is_a_warning(adb_state_script):
    adb_state_script({
        "cmd locale set-app-locales": "Error: unsupported\n",
        "resolve-activity --brief": "com.example.app/.MainActivity\n",
        "am start -n": "Starting: Intent\n",
    }, rc={"cmd locale set-app-locales": 1})
    result = device_mod.DeviceHandler().adb_app_launch({
        "package": "com.example.app", "locale": "de-DE",
    })
    assert result["status"] == "ok", result
    assert "warning" in result["output"]


def test_app_launch_locale_travels_shell_quoted(adb_state_script):
    """adb joins argv into one device-shell line: the locale must be quoted."""
    log = adb_state_script({
        "resolve-activity --brief": "com.example.app/.MainActivity\n",
        "am start -n": "Starting: Intent\n",
    })
    result = device_mod.DeviceHandler().adb_app_launch({
        "package": "com.example.app", "locale": "en-US,fr",
    })
    assert result["status"] == "ok", result
    call = next(c for c in _calls(log) if "set-app-locales" in c)
    assert call[call.index("--locales") + 1] == "'en-US,fr'"


@pytest.mark.parametrize("locale", ["en-US;touch /data/local/tmp/x", "en US", "$(id)", "de-DE,", "-x"])
def test_guard_refuses_a_locale_that_is_not_bcp47(locale):
    from android_re_mcp import guard

    with pytest.raises(guard.GuardError):
        guard.validate("adb_app_launch", {"package": "com.example.app", "locale": locale})


def test_guard_accepts_bcp47_locale_lists():
    from android_re_mcp import guard

    for locale in ("de-DE", "en-US,fr", "zh-Hans-CN", "sr-Latn"):
        guard.validate("adb_app_launch", {"package": "com.example.app", "locale": locale})


def test_app_stop_and_clear(adb_state_script):
    log = adb_state_script({"am force-stop": "", "pm clear": "Success\n"})
    result = device_mod.DeviceHandler().adb_app_stop({"package": "com.example.app"})
    assert result["status"] == "ok", result
    assert any(c[:3] == ["shell", "am", "force-stop"] for c in _calls(log))
    result = device_mod.DeviceHandler().adb_app_clear({"package": "com.example.app"})
    assert result["status"] == "ok", result
    result = device_mod.DeviceHandler().adb_app_clear({"package": "com.example.app"})
    assert result["status"] == "ok"  # second call: same scripted Success


def test_app_clear_failure_is_pm_failed(adb_state_script):
    adb_state_script({"pm clear": "Failure\n"}, rc={"pm clear": 1})
    result = device_mod.DeviceHandler().adb_app_clear({"package": "com.example.app"})
    assert result["status"] == "error"
    assert result["reason"] == "pm_failed"


def test_app_foreground_sources(adb_state_script):
    adb_state_script({
        "dumpsys activity activities":
            "  topResumedActivity=ActivityRecord{abc u0 com.example.app/.MainActivity t42}\n",
    })
    result = device_mod.DeviceHandler().adb_app_foreground({})
    assert result["status"] == "ok", result
    assert result["output"]["package"] == "com.example.app"
    assert result["output"]["activity_source"] == "top_resumed"

    adb_state_script({
        "dumpsys activity activities":
            "  mResumedActivity=ActivityRecord{abc u0 com.other.app/.Editor t7}\n",
    })
    result = device_mod.DeviceHandler().adb_app_foreground({})
    assert result["output"]["package"] == "com.other.app"
    assert result["output"]["activity_source"] == "resumed"

    adb_state_script({
        "dumpsys activity activities": "nothing here\n",
        "dumpsys window": "  mCurrentFocus=Window{def u0 com.third.app/.View}\n",
    })
    result = device_mod.DeviceHandler().adb_app_foreground({})
    assert result["output"]["package"] == "com.third.app"
    assert result["output"]["activity_source"] == "window_focus"


# ── WP11: ui_scroll_to ───────────────────────────────────────────────────

@pytest.fixture()
def make_adb(monkeypatch, tmp_path):
    """A minimal fake adb answering every command with exit 0 (refusals)."""
    log = tmp_path / "argv.log"

    def install():
        if log.exists():
            log.unlink()
        bin_dir = tmp_path / f"bin-{len(list(tmp_path.iterdir()))}"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        adb.write_text("#!/bin/sh\nexit 0\n")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        return log

    return install


SCROLL_BASE = textwrap.dedent("""\
    <?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
    <hierarchy rotation="0">
      <node index="0" text="" class="android.widget.FrameLayout"
            package="com.android.settings" bounds="[0,0][1080,2400]" enabled="true">
        <node index="0" text="" class="androidx.recyclerview.widget.RecyclerView"
              scrollable="true" package="com.android.settings"
              bounds="[0,200][1080,2200]" enabled="true">
{rows}
        </node>
      </node>
    </hierarchy>
""")

ROW = ('          <node index="0" text="{label}" class="android.widget.TextView"'
       ' package="com.android.settings" bounds="{bounds}" enabled="true"/>')


def _settings_xml(rows: "list[tuple[str, str]]") -> str:
    return SCROLL_BASE.format(rows="\n".join(
        ROW.format(label=label, bounds=bounds) for label, bounds in rows
    ))


def test_scroll_to_direction_formulas_are_exact(adb_state_script, monkeypatch):
    """The swipe argv per direction can never silently flip (WP11 guard)."""
    xml = _settings_xml([("Apps", "[0,300][1080,400]")])
    adb_state_script({"wm size": "Physical size: 1080x2400\n"}, dump_seq=[xml])
    handler = device_mod.DeviceHandler()
    # Geometry: container [0,200][1080,2200], cx=540, cy=1200,
    # distance = 75% of height = 1500.
    assert handler._swipe_argv_for_direction("up", 540, 1200, 1500) == \
        ("540", "-300", "540", "2700")          # finger downward, y1 < y2
    assert handler._swipe_argv_for_direction("down", 540, 1200, 1500) == \
        ("540", "2700", "540", "-300")          # finger upward, y1 > y2
    assert handler._swipe_argv_for_direction("left", 540, 1200, 810) == \
        ("-270", "1200", "1350", "1200")        # finger rightward, x1 < x2
    assert handler._swipe_argv_for_direction("right", 540, 1200, 810) == \
        ("1350", "1200", "-270", "1200")        # finger leftward, x1 > x2
    assert handler._swipe_argv_for_direction("bogus", 0, 0, 1) is None


def test_scroll_to_target_visible_on_first_dump(adb_state_script):
    xml = _settings_xml([("Developer options", "[0,600][1080,700]")])
    adb_state_script({"wm size": "Physical size: 1080x2400\n"}, dump_seq=[xml])
    result = device_mod.DeviceHandler().ui_scroll_to({
        "text": "Developer options", "direction": "down",
    })
    assert result["status"] == "ok", result
    assert result["output"]["scrolls"] == 0
    assert result["output"]["element"]["text"] == "Developer options"
    assert result["output"]["bounds"] == "[0,600][1080,700]"


def test_scroll_to_scrolls_until_visible(adb_state_script):
    """The target appears on the second dump (after one swipe)."""
    first = _settings_xml([("Apps", "[0,300][1080,400]")])
    second = _settings_xml([("Developer options", "[0,600][1080,700]")])
    log = adb_state_script(
        {"wm size": "Physical size: 1080x2400\n"}, dump_seq=[first, second],
    )
    result = device_mod.DeviceHandler().ui_scroll_to({
        "text": "Developer options", "direction": "down",
    })
    assert result["status"] == "ok", result
    assert result["output"]["scrolls"] == 1
    swipes = [c for c in _calls(log) if "swipe" in c]
    assert len(swipes) == 1
    # down: finger swipes upward inside the container
    # ([0,200][1080,2200]: cx=540, cy=1200, d=1500 → clamp to container:
    # 540,1950 → 540,450 — wait: the swipe is centre±750 = 450..1950.
    swipe = swipes[0]
    assert swipe[2:8] == ["swipe", "540", "1950", "540", "450", "350"]


def test_scroll_to_container_exhausted(adb_state_script):
    xml = _settings_xml([("Apps", "[0,300][1080,400]")])
    adb_state_script({"wm size": "Physical size: 1080x2400\n"},
                     dump_seq=[xml, xml, xml, xml, xml, xml])
    result = device_mod.DeviceHandler().ui_scroll_to({
        "text": "Never there", "direction": "down", "max_scrolls": 5,
        "timeout_s": 10,
    })
    # The container fingerprint never changes → exhausted on scroll 2.
    assert result["status"] == "error"
    assert result["reason"] == "container_exhausted"


def test_scroll_to_no_scrollable_container(adb_state_script):
    xml = (
        "<hierarchy rotation=\"0\"><node text=\"Only\" "
        "class=\"android.widget.TextView\" package=\"com.example\" "
        "bounds=\"[0,0][100,50]\"/></hierarchy>"
    )
    adb_state_script({"wm size": "Physical size: 1080x2400\n"}, dump_seq=[xml])
    result = device_mod.DeviceHandler().ui_scroll_to({
        "text": "Only", "direction": "down", "timeout_s": 5,
    })
    assert result["status"] == "ok"  # the only node is on-screen already


def test_scroll_to_no_container_at_all(adb_state_script):
    xml = (
        "<hierarchy rotation=\"0\"><node text=\"Off\" "
        "class=\"android.widget.TextView\" package=\"com.example\" "
        "bounds=\"[0,5000][100,5060]\"/></hierarchy>"
    )
    adb_state_script({"wm size": "Physical size: 1080x2400\n"}, dump_seq=[xml])
    result = device_mod.DeviceHandler().ui_scroll_to({
        "text": "Off", "direction": "down", "timeout_s": 5,
    })
    assert result["status"] == "error"
    assert result["reason"] == "no_scrollable_container"


def test_scroll_to_budget_exhausted_is_not_found(adb_state_script):
    first = _settings_xml([("Apps", "[0,300][1080,400]")])
    second = _settings_xml([("Apps 2", "[0,1300][1080,1400]")])  # changed tree
    adb_state_script(
        {"wm size": "Physical size: 1080x2400\n"},
        dump_seq=[first, second, first, second, first, second, first, second],
    )
    result = device_mod.DeviceHandler().ui_scroll_to({
        "text": "Never", "direction": "down", "max_scrolls": 3, "timeout_s": 10,
    })
    assert result["status"] == "error"
    assert result["reason"] == "ui_element_not_found"
    assert result["output"]["scrolls"] == 3


def test_scroll_to_requires_direction_and_target(make_adb):
    make_adb()
    out = device_mod.DeviceHandler().ui_scroll_to({"direction": "down"})
    assert out["status"] == "error"
    out = device_mod.DeviceHandler().ui_scroll_to({"text": "Notes"})
    assert out["status"] == "error"
    out = device_mod.DeviceHandler().ui_scroll_to({"text": "Notes", "direction": "sideways"})
    assert out["status"] == "error"
