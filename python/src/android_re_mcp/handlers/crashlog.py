"""adb_crash_log: recent app crashes from the device, optionally retraced.

Three sources, newest first: the logcat crash buffer (Java crashes, and the
one-line libc report of a native one; no root),
dropbox (Java and native crashes kept across reboots; no root) and
/data/tombstones (native crashes; root). The parsers are pure functions so the
tests can feed them the text a device printed.
"""

from __future__ import annotations

import re
import subprocess
from datetime import datetime
from typing import Optional

from android_re_mcp.handlers.device import _adb, _adb_device_failure, _check_adb, _missing_adb, _ui_error

_MAX_FRAMES = 20
_MAX_CAUSES = 5  # the innermost are kept: the last is the root cause
_MAX_CAUSE_FRAMES = 10
_TOMBSTONE_HEAD_LINES = 160
_DROPBOX_JAVA_TAGS = ("data_app_crash", "system_app_crash")
_DROPBOX_NATIVE_TAGS = ("data_app_native_crash", "system_app_native_crash", "SYSTEM_TOMBSTONE")
SOURCES = ("logcat", "dropbox", "tombstones")

_LOGCAT_LINE = re.compile(
    r"^(\d\d-\d\d) (\d\d:\d\d:\d\d)\.\d+\s+(\d+)\s+\d+\s+[VDIWEF]\s+(\S+?)\s*: ?(.*)$")
_DROPBOX_ENTRY = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (\S+) \(")
# libc's line in the crash buffer; the process name is the kernel's, cut to its last 15 characters
_FATAL_SIGNAL = re.compile(
    r"^Fatal signal (\d+) \((\w+)\), (code .*?) in tid (\d+) \((.*?)\), pid (\d+) \((.*?)\)$")
_COMM_MAX = 15
_SOURCE_RANK = {"dropbox": 0, "tombstones": 1, "logcat": 2}  # the richest report of one crash is kept
_NATIVE_FRAME = re.compile(r"^\s+#(\d+) pc ([0-9a-fA-F]+)\s+(.*)$")


def _trace_fields(lines: list[str]) -> dict:
    """Exception line and stack lines of a Java crash body, each `Caused by:` apart.

    The root cause is usually the last `Caused by:`, and its app frames come after
    the framework frames of the outer exception, past any frame cap; so causes are
    listed on their own (outermost first) with their own frames.
    """
    blocks: list[dict] = []
    for line in lines:
        if not line.strip():
            continue
        if line[:1].isspace():  # a frame, "... N more" or an indented Suppressed:
            if blocks:
                blocks[-1]["stack"].append(line.strip())
        elif line.startswith("Caused by: ") and blocks:
            blocks.append({"exception": line[len("Caused by: "):].strip(), "stack": []})
        elif not blocks:
            blocks.append({"exception": line, "stack": []})
        elif not blocks[-1]["stack"]:  # a message that runs over several lines
            blocks[-1]["exception"] += "\n" + line
    if not blocks:
        return {"exception": None, "frames": [], "frames_total": 0}
    top, causes = blocks[0], blocks[1:]
    out: dict = {"exception": top["exception"], "frames": top["stack"][:_MAX_FRAMES],
                 "frames_total": len(top["stack"])}
    if causes:
        out["causes"] = [{"exception": c["exception"], "frames": c["stack"][:_MAX_CAUSE_FRAMES],
                          "frames_total": len(c["stack"])} for c in causes[-_MAX_CAUSES:]]
        if len(causes) > _MAX_CAUSES:
            out["causes_total"] = len(causes)
    return out


def _logcat_year(year: str, day: str, today: Optional[str]) -> str:
    """Logcat prints no year: a date after today's (MM-DD) is from last year."""
    if today and year.isdigit() and day > today:
        return str(int(year) - 1)
    return year


def parse_logcat_crashes(text: str, year: str, today: Optional[str] = None) -> list[dict]:
    """Crashes in `logcat -b crash -d` output (threadtime format).

    A Java crash block starts at `FATAL EXCEPTION:` and ends at the next one, at a
    line from another pid, or where AndroidRuntime repeats the trace because it
    could not report the crash. A native crash is libc's one `Fatal signal` line
    (signal, pid, tid and the kernel's names; no frames). `today` (MM-DD, the
    device's date) moves a date later in the year than today to the year before.
    """
    crashes: list[dict] = []
    current: Optional[dict] = None
    body: list[str] = []

    def close() -> None:
        if current is not None:
            current.update(_trace_fields(body))
            crashes.append(current)

    for raw in text.splitlines():
        match = _LOGCAT_LINE.match(raw)
        if not match:
            continue
        day, clock, pid, tag, msg = match.groups()
        when = f"{_logcat_year(year, day, today)}-{day} {clock}"
        native = _FATAL_SIGNAL.match(msg) if tag == "libc" else None
        if native:
            number, name, code, tid, thread, npid, process = native.groups()
            entry = {"source": "logcat", "kind": "native", "time": when, "pid": int(npid),
                     "tid": int(tid), "thread": thread, "process": process,
                     "signal": f"signal {number} ({name}), {code}", "frames": [], "frames_total": 0}
            if len(process) >= _COMM_MAX:
                entry["process_truncated"] = True
            crashes.append(entry)
            continue
        if tag == "AndroidRuntime" and msg.startswith("FATAL EXCEPTION:"):
            close()
            current = {"source": "logcat", "kind": "java", "time": when,
                       "pid": int(pid), "process": None,
                       "thread": msg.split(":", 1)[1].strip()}
            body = []
            continue
        if current is None or int(pid) != current["pid"] or tag != "AndroidRuntime":
            continue
        if msg.startswith(("Couldn't report crash", "Error reporting crash")):
            close()
            current = None
            continue
        head = re.match(r"^Process: ([^,]+), PID: (\d+)$", msg)
        if head:
            current["process"] = head.group(1)
        elif not re.match(r"^PID: \d+$", msg):
            body.append(msg)
    close()
    return crashes


def strip_arm64_pac_candidates(pc: int) -> list[int]:
    """Candidate untagged ARM64 user-space PCs, raw first, then 56/48/40/39-bit masks.

    Ported from AndroidDecryptHub (MIT, Copyright (c) 2026 taisuii),
    ``daemon/src/native_hook_args.ts`` ``stripArm64PacCandidates`` at commit ``b5235e86``.
    Zero PCs have no code mapping and return ``[]``.
    """
    if pc <= 0:
        return []
    if pc <= 0x0000_007F_FFFF_FFFF:
        return [pc]
    masks = (
        0xFFFF_FFFF_FFFF_FFFF,
        0x00FF_FFFF_FFFF_FFFF,
        0x0000_FFFF_FFFF_FFFF,
        0x0000_00FF_FFFF_FFFF,
        0x0000_007F_FFFF_FFFF,
    )
    out: list[int] = []
    for mask in masks:
        candidate = pc & mask
        if candidate > 0 and candidate not in out:
            out.append(candidate)
    return out


def parse_tombstone(text: str) -> dict:
    """The crashing thread of a tombstone: process, signal, cause, abort message, backtrace.

    ``frames`` keeps the original strings; ``frames_detail`` aligns one row per returned
    frame with hex ``pc`` and PAC/TBI-stripped ``pc_candidates`` to try for symbolization.
    """
    out: dict = {"kind": "native"}
    frames: list[str] = []
    frames_detail: list[dict] = []
    in_backtrace = False
    for line in text.splitlines():
        if in_backtrace:
            frame = _NATIVE_FRAME.match(line)
            if frame:
                raw_hex = frame.group(2)
                frames.append(f"#{frame.group(1)} pc {raw_hex} {frame.group(3).strip()}")
                pc_value = int(raw_hex, 16)
                frames_detail.append({
                    "index": len(frames_detail),
                    "pc": hex(pc_value),
                    "pc_candidates": [hex(c) for c in strip_arm64_pac_candidates(pc_value)],
                })
                continue
            if not line.strip():  # NOTE lines and other text are not frames
                break
            continue
        if line.startswith("backtrace:"):
            in_backtrace = True
        elif line.startswith("Timestamp: "):
            out["time"] = line[len("Timestamp: "):][:19]
        elif line.startswith("Cmdline: "):
            out["process"] = line[len("Cmdline: "):].strip()
        elif line.startswith("pid: ") and "pid" not in out:
            pid = re.match(r"pid: (\d+), tid: (\d+), name: (.*?)\s+>>>", line)
            if pid:
                out["pid"], out["tid"], out["thread"] = int(pid.group(1)), int(pid.group(2)), pid.group(3)
        elif line.startswith("signal ") and "signal" not in out:
            out["signal"] = line.strip()
        elif line.startswith("Cause: "):
            out["cause"] = line[len("Cause: "):].strip()
        elif line.startswith("Abort message: "):
            out["abort_message"] = line[len("Abort message: "):].strip().strip("'").strip()[:500]
    out["frames"] = frames[:_MAX_FRAMES]
    out["frames_total"] = len(frames)
    if frames_detail:
        out["frames_detail"] = frames_detail[:_MAX_FRAMES]
    return out


def parse_dropbox(text: str) -> list[dict]:
    """Crash entries in `dumpsys dropbox --print <tag>` output."""
    crashes: list[dict] = []
    for chunk in re.split(r"(?m)^=+\s*$", text):
        lines = chunk.strip("\n").splitlines()
        if not lines:
            continue
        head = _DROPBOX_ENTRY.match(lines[0])
        if not head:
            continue
        when, tag = head.groups()
        rest = lines[1:]
        if tag in _DROPBOX_NATIVE_TAGS:
            entry = parse_tombstone("\n".join(rest))
            entry.setdefault("time", when)
        elif tag in _DROPBOX_JAVA_TAGS:
            fields: dict[str, str] = {}
            body_start = len(rest)
            for index, line in enumerate(rest):
                if not line.strip():
                    body_start = index + 1
                    break
                key, _, value = line.partition(": ")
                fields.setdefault(key.strip(), value.strip())
            entry = {"kind": "java", "time": when, "process": fields.get("Process"),
                     **_trace_fields(rest[body_start:])}
            if fields.get("PID", "").isdigit():
                entry["pid"] = int(fields["PID"])
            if fields.get("Package"):
                entry["package"] = fields["Package"]
        else:
            continue
        entry["source"] = f"dropbox:{tag}"
        crashes.append(entry)
    return crashes


def _matches(crash: dict, package: Optional[str]) -> bool:
    if not package:
        return True
    names = [crash.get("process") or "", (crash.get("package") or "").split(" ")[0]]
    if any(n == package or n.startswith(package + ":") for n in names):
        return True
    if crash.get("process_truncated"):
        # the kernel kept the last 15 characters of "<package>" or "<package>:<name>"
        cut = (crash.get("process") or "").split(":")[0]
        return bool(cut) and package.endswith(cut)
    return False


def _dedupe_key(crash: dict) -> tuple:
    if crash.get("kind") == "native":  # logcat and the tombstone word the signal differently
        number = re.match(r"signal (\d+)", crash.get("signal") or "")
        return (crash.get("pid"), "native", number.group(1) if number else crash.get("signal"))
    return (crash.get("pid"), crash.get("exception") or crash.get("signal"))


def _crash_ts(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        return datetime.strptime(value[:19], "%Y-%m-%d %H:%M:%S").timestamp()
    except ValueError:
        return None


def _dedupe(crashes: list[dict]) -> list[dict]:
    """One crash seen by several sources is kept once: the dropbox entry, else the
    tombstone, else the logcat one.

    Only cross-source entries within 60 s of each other (and not of two different
    known packages) merge: PIDs are reused and the same NullPointerException
    recurs, so two logcat crashes or two crashes hours apart are never collapsed.
    """
    out: list[dict] = []
    for crash in sorted(crashes, key=lambda c: _SOURCE_RANK.get(c["source"].split(":")[0], 3)):
        key = _dedupe_key(crash)
        base_src = crash["source"].split(":")[0]
        match = None
        if crash.get("pid") is not None:
            for prev in out:
                if prev["source"].split(":")[0] == base_src:
                    continue
                if _dedupe_key(prev) != key:
                    continue
                pa, pb = prev.get("package"), crash.get("package")
                if pa and pb and str(pa).split(" ")[0] != str(pb).split(" ")[0]:
                    continue
                t1, t2 = _crash_ts(prev.get("time")), _crash_ts(crash.get("time"))
                if t1 is None or t2 is None or abs(t1 - t2) > 60:
                    continue
                match = prev
                break
        if match is not None:
            also = match.setdefault("also_in", [])
            if crash["source"] not in also and crash["source"] != match["source"]:
                also.append(crash["source"])
            continue
        out.append(crash)
    return out


class CrashLogHandler:
    def adb_crash_log(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        try:
            return self._crash_log(args)
        except subprocess.TimeoutExpired as exc:
            return _ui_error("adb_crash_log", f"adb did not answer within {exc.timeout:g} s: "
                             f"{' '.join(str(a) for a in exc.cmd[-4:])}", reason="timeout",
                             hint="Check the device with adb_devices, or narrow sources")

    def _crash_log(self, args: dict) -> dict:
        serial = args.get("serial")
        package = args.get("package")
        limit = int(args.get("limit") or 5)
        wanted = args.get("sources") or list(SOURCES)
        mapping_path = args.get("mapping_path")
        parsed_mapping = None
        if mapping_path:
            from android_re_mcp.handlers.mapping import parse_mapping

            try:
                parsed_mapping = parse_mapping(mapping_path)
            except (OSError, ValueError) as exc:
                return _ui_error("adb_crash_log", f"cannot read mapping_path: {exc}",
                                 reason="bad_mapping")

        probe = _adb("shell", "date", "+%Y-%m-%d", serial=serial, timeout=15)
        failure = _adb_device_failure("adb_crash_log", probe, serial)
        if failure:
            return failure
        date = (probe.stdout or "").strip()
        year, today = date[:4], (date[5:10] if re.fullmatch(r"\d{4}-\d\d-\d\d", date) else None)
        crashes: list[dict] = []
        notes: dict[str, str] = {}
        if "logcat" in wanted:
            proc = _adb("logcat", "-b", "crash", "-d", serial=serial, timeout=60)
            if proc.returncode != 0:
                notes["logcat"] = (proc.stderr or "").strip()[:200] or f"exited {proc.returncode}"
            crashes += parse_logcat_crashes(proc.stdout or "", year if year.isdigit() else "????", today)
        if "dropbox" in wanted:
            for tag in (*_DROPBOX_JAVA_TAGS, *_DROPBOX_NATIVE_TAGS):
                proc = _adb("shell", "dumpsys", "dropbox", "--print", tag, serial=serial, timeout=60)
                # dumpsys reports a missing or refused service on stderr and still exits 0
                problem = (proc.stderr or "").strip()
                if (proc.returncode != 0 or problem) and "dropbox" not in notes:
                    notes["dropbox"] = problem[:200] or f"dumpsys dropbox exited {proc.returncode}"
                crashes += parse_dropbox(proc.stdout or "")
        if "tombstones" in wanted:
            crashes += self._tombstones(serial, package, limit, notes)

        found = _dedupe([c for c in crashes if _matches(c, package)])
        found.sort(key=lambda c: c.get("time") or "", reverse=True)
        shown = found[:limit]
        if parsed_mapping is not None:
            from android_re_mcp.handlers.mapping import retrace_frames

            for crash in shown:
                if crash["kind"] != "java":
                    continue
                if crash.get("frames"):
                    crash["retraced"] = retrace_frames(parsed_mapping, crash["frames"])
                for cause in crash.get("causes", ()):
                    if cause["frames"]:
                        cause["retraced"] = retrace_frames(parsed_mapping, cause["frames"])
        output: dict = {"crashes": shown, "total": len(found), "sources": wanted}
        if len(found) > limit:
            output["truncated"] = True
            output["hint"] = f"{len(found) - limit} older crashes not shown; raise limit or set package"
        if notes:
            output["notes"] = notes
        return {"status": "ok", "tool": "adb_crash_log", "output": output}

    @staticmethod
    def _tombstones(serial: Optional[str], package: Optional[str], limit: int,
                    notes: dict[str, str]) -> list[dict]:
        """Newest tombstones (text, not .pb) through su; a device without root gets a note."""
        root = _adb("shell", "su -c id", serial=serial, timeout=15)
        if "uid=0" not in (root.stdout or ""):
            notes["tombstones"] = "needs root (su); dropbox keeps native crashes without it"
            return []
        listing = _adb("shell", "su -c 'ls -t /data/tombstones'", serial=serial, timeout=15)
        if listing.returncode != 0:
            notes["tombstones"] = ((listing.stderr or listing.stdout or "").strip()[:200]
                                   or f"listing tombstones exited {listing.returncode}")
            return []
        names = [n.strip() for n in (listing.stdout or "").split()
                 if re.fullmatch(r"tombstone_\d+", n.strip())]
        if package and names:
            # read only the Cmdline of each (in bounded batches), then the heads of the matching ones
            keep_set: set[str] = set()
            for start in range(0, len(names), 50):
                batch = names[start:start + 50]
                probe = _adb("shell", "su -c 'for f in " + " ".join(f"/data/tombstones/{n}" for n in batch)
                             + "; do echo \"$f $(grep -m1 ^Cmdline: $f)\"; done'", serial=serial, timeout=30)
                if probe.returncode != 0:
                    notes["tombstones"] = ("the package filter probe failed: "
                                           + ((probe.stderr or probe.stdout or "").strip()[:200]
                                              or f"exited {probe.returncode}"))
                    return []
                for line in (probe.stdout or "").splitlines():
                    path, _, cmd = line.partition(" ")
                    process = cmd.replace("Cmdline:", "").strip()
                    if process == package or process.startswith(package + ":"):
                        keep_set.add(path.rsplit("/", 1)[-1])
            names = [n for n in names if n in keep_set]
        out = []
        unreadable = 0
        for name in names[:limit]:
            head = _adb("shell", f"su -c 'head -n {_TOMBSTONE_HEAD_LINES} /data/tombstones/{name}'",
                        serial=serial, timeout=30)
            if head.returncode != 0:
                unreadable += 1
                continue
            entry = parse_tombstone(head.stdout or "")
            if not (entry.get("pid") or entry.get("signal") or entry.get("time")):
                unreadable += 1
                continue
            entry["source"] = "tombstones"
            entry["path"] = f"/data/tombstones/{name}"
            out.append(entry)
        if unreadable:
            notes.setdefault("tombstones", f"{unreadable} tombstone file(s) could not be read (rotated or unreadable)")
        return out
