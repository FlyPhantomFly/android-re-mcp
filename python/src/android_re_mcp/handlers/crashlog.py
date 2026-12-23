"""adb_crash_log: recent app crashes from the device, optionally retraced.

Three sources, newest first: the logcat crash buffer (Java crashes; no root),
dropbox (Java and native crashes kept across reboots; no root) and
/data/tombstones (native crashes; root). The parsers are pure functions so the
tests can feed them the text a device printed.
"""

from __future__ import annotations

import re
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


def parse_logcat_crashes(text: str, year: str) -> list[dict]:
    """Java crashes in `logcat -b crash -d` output (threadtime format).

    A block starts at `FATAL EXCEPTION:` and ends at the next one, at a line from
    another pid, or where AndroidRuntime repeats the trace because it could not
    report the crash.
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
        if tag == "AndroidRuntime" and msg.startswith("FATAL EXCEPTION:"):
            close()
            current = {"source": "logcat", "kind": "java", "time": f"{year}-{day} {clock}",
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


def parse_tombstone(text: str) -> dict:
    """The crashing thread of a tombstone: process, signal, cause, abort message, backtrace."""
    out: dict = {"kind": "native"}
    frames: list[str] = []
    in_backtrace = False
    for line in text.splitlines():
        if in_backtrace:
            frame = _NATIVE_FRAME.match(line)
            if frame:
                frames.append(f"#{frame.group(1)} pc {frame.group(2)} {frame.group(3).strip()}")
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
    return any(n == package or n.startswith(package + ":") for n in names)


def _dedupe(crashes: list[dict]) -> list[dict]:
    """One crash seen by logcat and dropbox is kept once, as the dropbox entry."""
    seen: dict[tuple, dict] = {}
    out: list[dict] = []
    for crash in sorted(crashes, key=lambda c: not c["source"].startswith("dropbox")):
        key = (crash.get("pid"), crash.get("exception") or crash.get("signal"))
        if crash.get("pid") is not None and key in seen:
            seen[key].setdefault("also_in", []).append(crash["source"])
            continue
        seen[key] = crash
        out.append(crash)
    return out


class CrashLogHandler:
    def adb_crash_log(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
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

        probe = _adb("shell", "date", "+%Y", serial=serial, timeout=15)
        failure = _adb_device_failure("adb_crash_log", probe, serial)
        if failure:
            return failure
        year = (probe.stdout or "").strip()
        crashes: list[dict] = []
        notes: dict[str, str] = {}
        if "logcat" in wanted:
            proc = _adb("logcat", "-b", "crash", "-d", serial=serial, timeout=60)
            if proc.returncode != 0:
                notes["logcat"] = (proc.stderr or "").strip()[:200] or f"exited {proc.returncode}"
            crashes += parse_logcat_crashes(proc.stdout or "", year if year.isdigit() else "????")
        if "dropbox" in wanted:
            for tag in (*_DROPBOX_JAVA_TAGS, *_DROPBOX_NATIVE_TAGS):
                proc = _adb("shell", "dumpsys", "dropbox", "--print", tag, serial=serial, timeout=60)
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
        names = [n.strip() for n in (listing.stdout or "").split()
                 if re.fullmatch(r"tombstone_\d+", n.strip())]
        if package and names:
            # read only the Cmdline of each, then the heads of the matching ones
            probe = _adb("shell", "su -c 'for f in " + " ".join(f"/data/tombstones/{n}" for n in names)
                         + "; do echo \"$f $(grep -m1 ^Cmdline: $f)\"; done'", serial=serial, timeout=30)
            keep = []
            for line in (probe.stdout or "").splitlines():
                path, _, cmd = line.partition(" ")
                process = cmd.replace("Cmdline:", "").strip()
                if process == package or process.startswith(package + ":"):
                    keep.append(path.rsplit("/", 1)[-1])
            names = [n for n in names if n in keep]
        out = []
        for name in names[:limit]:
            head = _adb("shell", f"su -c 'head -n {_TOMBSTONE_HEAD_LINES} /data/tombstones/{name}'",
                        serial=serial, timeout=30)
            entry = parse_tombstone(head.stdout or "")
            entry["source"] = "tombstones"
            entry["path"] = f"/data/tombstones/{name}"
            out.append(entry)
        return out
