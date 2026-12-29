"""adb_crash_log: parsers over captured device output, retrace, and the handler.

Fixtures are device captures; see fixtures/crash/PROVENANCE.md.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import crashlog
from android_re_mcp.handlers.mapping import parse_mapping, retrace_frames

FIX = Path(__file__).parent / "fixtures" / "crash"
LOGCAT = (FIX / "logcat_crash_r8.txt").read_text()
TOMBSTONE = (FIX / "tombstone_zygote64_head.txt").read_text()
DROPBOX = (FIX / "dropbox_data_app_crash.txt").read_text()
MAPPING = FIX / "r8_crash_mapping.txt"
ROOT_ID = "uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0\n"


def test_logcat_crash_is_read_once_though_androidruntime_prints_it_twice():
    crashes = crashlog.parse_logcat_crashes(LOGCAT, "2026")
    assert len(crashes) == 1
    crash = crashes[0]
    assert crash["time"] == "2026-12-22 16:43:31" and crash["pid"] == 16058
    assert crash["thread"] == "main" and crash["kind"] == "java"
    assert crash["exception"] == "java.lang.IllegalStateException: bad: -1"
    assert crash["frames_total"] == 5
    assert crash["frames"][0].startswith("at com.example.a.b(r8-map-id-98f4566d")


def test_tombstone_keeps_the_crashing_thread():
    crash = crashlog.parse_tombstone(TOMBSTONE)
    assert crash["process"] == "zygote64" and crash["pid"] == 11673 and crash["tid"] == 11673
    assert crash["time"] == "2026-12-10 20:29:39"
    assert crash["signal"] == "signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0000000000000518"
    assert crash["cause"] == "null pointer dereference"
    assert crash["frames_total"] == 21 and len(crash["frames"]) == 20
    assert crash["frames"][0] == "#00 pc 0000000000000518 <unknown>"
    assert crash["frames"][7].startswith("#07 pc 0000000000277e60 /system/lib64/libandroid_runtime.so")
    assert not any("NOTE" in f for f in crash["frames"])


# PAC mask order ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii),
# daemon/src/native_hook_args.ts stripArm64PacCandidates at commit b5235e86 (tests in
# daemon/test/arch_vmp_threadpool_20261229.test.ts).
def test_arm64_pac_candidates_mask_order_and_bounds():
    strip = crashlog.strip_arm64_pac_candidates
    assert strip(0) == []
    assert strip(-1) == []
    assert strip(0x518) == [0x518]
    assert strip(0x0000_007F_FFFF_FFFF) == [0x0000_007F_FFFF_FFFF]
    assert strip(0xB400_0000_0000_0518) == [0xB400000000000518, 0x518]
    assert strip(0x005A_8375_1234_5678) == [0x5A837512345678, 0x837512345678, 0x7512345678]
    assert strip(0x003C_7FFF_1234_0100) == [0x3C7FFF12340100, 0x7FFF12340100, 0xFF12340100, 0x7F12340100]
    # a mask that would yield 0 is dropped; only raw stays
    assert strip(0x0100_0000_0000_0000) == [0x0100000000000000]


def _tagged_tombstone() -> str:
    return (TOMBSTONE
            .replace("#00 pc 0000000000000518", "#00 pc b400000000000518", 1)
            .replace("#07 pc 0000000000277e60", "#07 pc 005a837512345678", 1))


def test_tombstone_pac_candidates_do_not_change_frame_strings():
    crash = crashlog.parse_tombstone(_tagged_tombstone())
    assert crash["frames"][0] == "#00 pc b400000000000518 <unknown>"
    assert crash["frames"][7].startswith("#07 pc 005a837512345678 /system/lib64/libandroid_runtime.so")
    assert crash["frames_total"] == 21 and len(crash["frames"]) == 20
    detail = crash["frames_detail"]
    assert len(detail) == len(crash["frames"]) == 20
    assert detail[0] == {"index": 0, "pc": "0xb400000000000518",
                         "pc_candidates": ["0xb400000000000518", "0x518"]}
    assert detail[1] == {"index": 1, "pc": "0x90dd4", "pc_candidates": ["0x90dd4"]}
    assert detail[7] == {"index": 7, "pc": "0x5a837512345678",
                         "pc_candidates": ["0x5a837512345678", "0x837512345678", "0x7512345678"]}
    for i, row in enumerate(detail):
        raw_pc = int(crash["frames"][i].split()[2], 16)
        assert row["index"] == i and row["pc"] == hex(raw_pc)
        if raw_pc == 0:
            assert row["pc_candidates"] == []
        else:
            assert row["pc_candidates"][0] == row["pc"]


def test_zero_tombstone_pc_has_no_symbolization_candidates():
    crash = crashlog.parse_tombstone(TOMBSTONE.replace("#00 pc 0000000000000518", "#00 pc 0000000000000000", 1))
    assert crash["frames_detail"][0] == {"index": 0, "pc": "0x0", "pc_candidates": []}


@pytest.mark.parametrize("tag", ["data_app_native_crash", "SYSTEM_TOMBSTONE"])
def test_dropbox_native_tombstones_carry_pac_candidates(tag):
    text = f"2026-12-10 20:29:39 {tag} (text, 4096 bytes)\n{_tagged_tombstone()}"
    [crash] = crashlog.parse_dropbox(text)
    assert crash["source"] == f"dropbox:{tag}" and crash["kind"] == "native"
    assert crash["frames_detail"][0]["pc_candidates"] == ["0xb400000000000518", "0x518"]


def test_crash_log_tool_returns_native_pac_candidates(fake_adb, tmp_path):
    tagged_file = tmp_path / "tagged_tombstone.txt"
    tagged_file.write_text(_tagged_tombstone())
    answers = _device()
    answers["head -n 160 /data/tombstones/tombstone_07"] = "@" + str(tagged_file)
    fake_adb(answers)
    out = crashlog.CrashLogHandler().adb_crash_log({"sources": ["tombstones"], "package": "zygote64"})["output"]
    [crash] = out["crashes"]
    assert crash["frames"][0] == "#00 pc b400000000000518 <unknown>"
    assert crash["frames_detail"][0]["pc_candidates"] == ["0xb400000000000518", "0x518"]
    assert crash["frames_detail"][7]["pc_candidates"] == ["0x5a837512345678", "0x837512345678", "0x7512345678"]


def test_dropbox_java_crash_carries_its_header_fields():
    [crash] = crashlog.parse_dropbox(DROPBOX)
    assert crash["source"] == "dropbox:data_app_crash" and crash["kind"] == "java"
    assert crash["process"] == "com.example.crashy" and crash["pid"] == 18811
    assert crash["package"] == "com.example.crashy v1 (1.0)"
    assert crash["time"] == "2026-12-22 12:31:39"
    assert crash["exception"].startswith("java.lang.NullPointerException: Attempt to invoke virtual method")
    assert crash["frames_total"] == 8 and crash["frames"][-1].startswith("Suppressed:")


def test_retrace_maps_renamed_and_inlined_frames_to_source_lines():
    crash = crashlog.parse_logcat_crashes(LOGCAT, "2026")[0]
    result = retrace_frames(parse_mapping(MAPPING), crash["frames"])
    step, run, main, native, framework = result["frames"]
    assert step == {"frame": crash["frames"][0], "status": "mapped", "class": "com.example.Parser",
                    "method": "int step()", "line": 22,
                    "inlined": [{"method": "int com.example.Guard.check(int)", "line": 30}]}
    assert (run["method"], run["line"]) == ("int run()", 18)
    assert (main["class"], main["line"]) == ("com.example.Main", 6)
    assert native["status"] == framework["status"] == "unmapped"
    assert result["mapped"] == 3 and "warning" not in result


def test_each_caused_by_is_listed_with_its_own_frames():
    first, second = crashlog.parse_dropbox((FIX / "dropbox_caused_by.txt").read_text())
    assert first["exception"] == "java.lang.ExceptionInInitializerError"
    assert first["frames_total"] == 18 and not any("Caused by" in f for f in first["frames"])
    [cause] = first["causes"]
    assert cause["exception"].startswith("java.lang.NullPointerException: Attempt to invoke interface method")
    assert cause["frames"] == [
        "at com.example.caused.Factory.<clinit>(r8-map-id-7d2ae58ded92e6e9e1c5e6decf6c9b6a2747613be84c8d9fc07e1d944edee656:503)",
        "... 17 more"]
    # the outer trace has 12 framework frames; the root cause came after the cap before
    assert second["frames_total"] == 12
    [root] = second["causes"]
    assert root["exception"].startswith('java.lang.ClassNotFoundException: Didn\'t find class "androidx.startup.InitializationProvider"')
    assert root["frames"][0] == "at dalvik.system.BaseDexClassLoader.findClass(BaseDexClassLoader.java:279)"
    assert root["frames"][6].startswith("Suppressed: java.io.IOException: Failed to open dex files")
    assert root["frames_total"] == 29 and len(root["frames"]) == 10


def test_logcat_cause_frames_are_retraced():
    [crash] = crashlog.parse_logcat_crashes((FIX / "logcat_crash_r8_caused.txt").read_text(), "2026")
    assert crash["exception"] == "java.lang.RuntimeException: wrapped" and crash["frames_total"] == 4
    [cause] = crash["causes"]
    assert cause["exception"] == "java.lang.IllegalStateException: bad: -1"
    mapping = parse_mapping(FIX / "r8_crash_caused_mapping.txt")
    step, run, more = retrace_frames(mapping, cause["frames"])["frames"]
    assert (step["method"], step["line"]) == ("int step()", 26)
    assert step["inlined"] == [{"method": "int com.example.Guard.check(int)", "line": 34}]
    assert (run["method"], run["line"]) == ("int run()", 19)
    assert more["status"] == "not_a_frame"
    top = retrace_frames(mapping, crash["frames"])["frames"][0]
    assert (top["method"], top["line"]) == ("int run()", 21)


NATIVE_LOGCAT = (FIX / "logcat_crash_native.txt").read_text()


def test_libc_fatal_signal_lines_are_native_crashes():
    crashes = crashlog.parse_logcat_crashes(NATIVE_LOGCAT, "2026", "12-23")
    assert [c["pid"] for c in crashes] == [1059, 7405, 19179, 6734]  # "Crash due to signal" lines are not crashes
    settings = crashes[3]
    assert settings == {"source": "logcat", "kind": "native", "time": "2026-12-23 08:29:19", "pid": 6734,
                        "tid": 6734, "thread": "ndroid.settings", "process": "ndroid.settings",
                        "signal": "signal 11 (SIGSEGV), code 0 (SI_USER from pid 19262, uid 0)",
                        "frames": [], "frames_total": 0, "process_truncated": True}
    assert "process_truncated" not in crashes[2]
    # the kernel kept the name's last 15 characters
    assert crashlog._matches(settings, "com.android.settings")
    assert not crashlog._matches(settings, "com.android.settingsx")
    assert not crashlog._matches(crashes[2], "com.example.sleep")


def test_a_logcat_date_after_today_is_from_last_year():
    # read on 2027-01-05, the December lines are from 2026; on 2026-12-23 June stays 2026
    times = [c["time"] for c in crashlog.parse_logcat_crashes(NATIVE_LOGCAT, "2027", "01-05")]
    assert times[0] == "2026-06-12 22:52:23" and times[3] == "2026-12-23 08:29:19"
    times = [c["time"] for c in crashlog.parse_logcat_crashes(NATIVE_LOGCAT, "2026", "12-23")]
    assert times[0] == "2026-06-12 22:52:23" and times[3] == "2026-12-23 08:29:19"
    # without the device's date the year is taken as given
    assert crashlog.parse_logcat_crashes(NATIVE_LOGCAT, "2027")[3]["time"] == "2027-12-23 08:29:19"


def test_a_native_crash_in_logcat_and_a_tombstone_is_kept_once_as_the_tombstone():
    tombstone = {**crashlog.parse_tombstone(TOMBSTONE), "source": "tombstones"}
    line = crashlog.parse_logcat_crashes(NATIVE_LOGCAT, "2026", "12-23")[3]
    line["pid"] = tombstone["pid"]  # the same crash: same pid, same signal number, same time
    line["time"] = tombstone["time"]
    [kept] = crashlog._dedupe([line, tombstone])
    assert kept is tombstone and kept["also_in"] == ["logcat"]


def test_retrace_warns_when_the_trace_came_from_another_build():
    crash = crashlog.parse_dropbox(DROPBOX)[0]
    result = retrace_frames(parse_mapping(MAPPING), crash["frames"])
    assert result["warning"].startswith("mapping_mismatch: the trace was built with r8-map-id ec98e28b")


def test_a_crash_in_logcat_and_dropbox_is_kept_once_as_the_dropbox_entry():
    from_logcat = crashlog.parse_logcat_crashes(LOGCAT, "2026")[0]
    from_dropbox = {**from_logcat, "source": "dropbox:data_app_crash", "process": "x"}
    kept = crashlog._dedupe([from_logcat, from_dropbox])
    assert len(kept) == 1 and kept[0]["source"] == "dropbox:data_app_crash"
    assert kept[0]["also_in"] == ["logcat"]


@pytest.fixture()
def fake_adb(monkeypatch, tmp_path):
    """A Python fake adb answering by substring of the joined argv; logs each call.

    An answer that starts with @ names a file whose text is the answer; one that starts with ! goes to stderr."""
    def install(answers: dict[str, str]):
        table = tmp_path / "answers.json"
        table.write_text(json.dumps(answers))
        log = tmp_path / "argv.log"
        adb = tmp_path / "bin" / "adb"
        adb.parent.mkdir(exist_ok=True)
        adb.write_text(f"""#!{sys.executable}
import json, sys
argv = sys.argv[1:]
if argv[:1] == ["-s"]:
    argv = argv[2:]
joined = " ".join(argv)
open({str(log)!r}, "a").write(joined + "\\n")
for key, path in json.load(open({str(table)!r})).items():
    if key in joined:
        if path.startswith("!"):  # an answer on stderr, exit 0 (how dumpsys reports a missing service)
            sys.stderr.write(path[1:])
        else:
            sys.stdout.write(open(path[1:]).read() if path.startswith("@") else path)
        sys.exit(0)
""")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{adb.parent}:{os.environ['PATH']}")
        monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
        return log
    return install


def _device(root: bool = True) -> dict[str, str]:
    answers = {
        "shell date +%Y": "2026\n",
        "logcat -b crash -d": "@" + str(FIX / "logcat_crash_r8.txt"),
        "--print data_app_crash": "@" + str(FIX / "dropbox_data_app_crash.txt"),
        "ls -t /data/tombstones": "tombstone_07\n",
        # the handler's Cmdline probe, as f982678d answered it
        "grep -m1 ^Cmdline:": "/data/tombstones/tombstone_07 Cmdline: zygote64\n",
        "head -n 160 /data/tombstones/tombstone_07": "@" + str(FIX / "tombstone_zygote64_head.txt"),
    }
    if root:
        answers["su -c id"] = ROOT_ID
    return answers


def test_all_sources_newest_first(fake_adb):
    fake_adb(_device())
    out = crashlog.CrashLogHandler().adb_crash_log({})["output"]
    assert [c["source"] for c in out["crashes"]] == ["logcat", "dropbox:data_app_crash", "tombstones"]
    assert out["total"] == 3 and "notes" not in out
    assert out["crashes"][2]["path"] == "/data/tombstones/tombstone_07"


def test_package_filter_and_limit(fake_adb):
    fake_adb(_device())
    out = crashlog.CrashLogHandler().adb_crash_log({"package": "zygote64"})["output"]
    assert [c["process"] for c in out["crashes"]] == ["zygote64"]
    out = crashlog.CrashLogHandler().adb_crash_log({"limit": 1})["output"]
    assert len(out["crashes"]) == 1 and out["total"] == 3 and out["truncated"] is True


def test_without_root_tombstones_are_a_note_not_an_error(fake_adb):
    log = fake_adb(_device(root=False))
    result = crashlog.CrashLogHandler().adb_crash_log({"sources": ["tombstones"]})
    assert result["status"] == "ok" and result["output"]["crashes"] == []
    assert "needs root" in result["output"]["notes"]["tombstones"]
    assert "ls -t" not in log.read_text()


def test_mapping_path_retraces_java_crashes(fake_adb):
    fake_adb(_device())
    out = crashlog.CrashLogHandler().adb_crash_log(
        {"sources": ["logcat"], "mapping_path": str(MAPPING)})["output"]
    assert out["crashes"][0]["retraced"]["frames"][0]["method"] == "int step()"


def test_mapping_path_retraces_the_causes_too(fake_adb):
    answers = _device()
    answers["logcat -b crash -d"] = "@" + str(FIX / "logcat_crash_r8_caused.txt")
    fake_adb(answers)
    out = crashlog.CrashLogHandler().adb_crash_log(
        {"sources": ["logcat"], "mapping_path": str(FIX / "r8_crash_caused_mapping.txt")})["output"]
    [cause] = out["crashes"][0]["causes"]
    assert cause["retraced"]["frames"][0]["method"] == "int step()"
    assert cause["retraced"]["mapped"] == 2


def test_an_adb_timeout_is_a_timeout_error(fake_adb, monkeypatch):
    fake_adb(_device())

    def slow(*args, serial=None, timeout=120):
        raise subprocess.TimeoutExpired(["adb", *args], timeout)

    monkeypatch.setattr(crashlog, "_adb", slow)
    result = crashlog.CrashLogHandler().adb_crash_log({})
    assert result["status"] == "error" and result["reason"] == "timeout", result
    assert "within 15 s" in result["error"]


def test_an_unreadable_mapping_is_bad_mapping(fake_adb, tmp_path):
    fake_adb(_device())
    (tmp_path / "usage.txt").write_text("com.example.Unused\n")
    result = crashlog.CrashLogHandler().adb_crash_log({"mapping_path": str(tmp_path / "usage.txt")})
    assert result["status"] == "error" and result["reason"] == "bad_mapping"


@pytest.mark.parametrize("args", [
    {"sources": ["kernel"]}, {"sources": []}, {"sources": "logcat"},
    {"limit": 0}, {"limit": 21}, {"package": "bad;pkg"},
])
def test_the_guard_refuses_bad_arguments(args):
    with pytest.raises(guard.GuardError):
        guard.validate("adb_crash_log", args)


def test_a_short_pg_map_id_that_prefixes_the_trace_id_is_not_a_mismatch(tmp_path):
    # the real mapping with its pg_map_id cut to 16 characters
    full = "98f4566d3b5d86cf492672dbfadb3ccbffa62feaa4f215405299b72739b95543"
    short = tmp_path / "mapping.txt"
    short.write_text(MAPPING.read_text().replace(f"pg_map_id: {full}", f"pg_map_id: {full[:16]}"))
    assert f"pg_map_id: {full[:16]}\n" in short.read_text()
    crash = crashlog.parse_logcat_crashes(LOGCAT, "2026")[0]
    assert "warning" not in retrace_frames(parse_mapping(short), crash["frames"])


def test_a_dropbox_dumpsys_cannot_reach_is_a_note(fake_adb):
    # f982678d's dumpsys for a service it does not have: stderr only, exit status 0
    fake_adb({"shell date +%Y": "2026\n", "dumpsys dropbox": "!Can't find service: dropbox\n"})
    out = crashlog.CrashLogHandler().adb_crash_log({"sources": ["dropbox"]})["output"]
    assert out["crashes"] == []
    assert out["notes"]["dropbox"] == "Can't find service: dropbox"
