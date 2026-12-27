"""content_query: read a content provider through `adb shell content query`.

`content` always exits 0 and writes an error to stderr; errors are recognised
from that text. It prints one
`Row: N col=value, col=value` line per row, and a value can itself hold ", ",
so rows split on the known column names when a projection is given and on
", name=" otherwise.
"""

from __future__ import annotations

import re
import shlex
import subprocess
from typing import Optional

from android_re_mcp.handlers.device import _adb, _adb_device_failure, _check_adb, _missing_adb, _ui_error

_ROW = re.compile(r"^Row: (\d+) (.*)$")
_NEXT_COLUMN = re.compile(r", (?=[A-Za-z_][A-Za-z0-9_]*=)")
_SHELL_NOTE = ("the query ran as the adb shell user (uid 2000), which holds permissions a "
               "third-party app does not; manifest_parse shows the provider's exported flag "
               "and permissions")


def _split_row(body: str, columns: Optional[list[str]]) -> dict[str, Optional[str]]:
    """Split one row's text into columns; NULL becomes None."""
    pairs: list[tuple[str, str]] = []
    if columns:
        rest = body
        for i, name in enumerate(columns):
            prefix = f"{name}="
            if not rest.startswith(prefix):
                return _split_row(body, None)  # the provider renamed or added a column
            rest = rest[len(prefix):]
            if i + 1 < len(columns):
                cut = rest.find(f", {columns[i + 1]}=")
                if cut < 0:
                    return _split_row(body, None)
                pairs.append((name, rest[:cut]))
                rest = rest[cut + 2:]
            else:
                pairs.append((name, rest))
    else:
        for part in _NEXT_COLUMN.split(body):  # every row starts with column=
            name, _sep, value = part.partition("=")
            pairs.append((name, value))
    return {name: (None if value == "NULL" else value) for name, value in pairs}


def parse_content_query(text: str, columns: Optional[list[str]] = None) -> dict:
    """Parse `content query` output into rows, or an error with its exception line."""
    lines = text.splitlines()
    err_idx = next((i for i, line in enumerate(lines)
                    if line.startswith("Error while accessing provider:")), None)
    if err_idx is not None:
        authority = lines[err_idx].split(":", 1)[1].strip()
        message: list[str] = []
        for line in lines[err_idx + 1:]:  # the exception, up to its stack trace
            if line.startswith("\tat ") or line.lstrip().startswith("at "):
                break
            if line.strip():
                message.append(line.strip())
        return {"error": "\n".join(message) or lines[err_idx], "authority": authority}
    rows: list[dict[str, Optional[str]]] = []
    current: Optional[str] = None

    def flush() -> None:
        if current is not None:
            rows.append(_split_row(current, columns))

    for line in lines:
        match = _ROW.match(line)
        if match:
            flush()
            current = match.group(2)
        elif current is not None:
            current += "\n" + line  # a value with a newline continues on the next line
    flush()
    return {"rows": rows}


class ContentHandler:
    def content_query(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        tool = "content_query"
        serial = args.get("serial")
        uri = args["uri"]
        projection = args.get("projection") or None
        limit = int(args.get("limit") or 50)
        command = ["content", "query", "--uri", uri]
        if projection:
            command += ["--projection", ":".join(projection)]
        if args.get("where"):
            command += ["--where", args["where"]]
        if args.get("sort"):
            command += ["--sort", args["sort"]]
        try:
            proc = _adb("shell", shlex.join(command), serial=serial, timeout=60)
        except subprocess.TimeoutExpired:
            return _ui_error(tool, "content query did not finish in 60 s", reason="timeout")
        failure = _adb_device_failure(tool, proc, serial)
        if failure:
            return failure
        text, err = proc.stdout or "", proc.stderr or ""
        marker = err.find("Error while accessing provider:")
        if marker != -1:
            text = err[marker:]
        elif proc.returncode != 0 and not text.strip():
            return _ui_error(tool, err.strip()[:300] or f"adb exited {proc.returncode}",
                             reason="adb_failed")
        parsed = parse_content_query(text, projection)
        if "error" in parsed:
            error = parsed["error"]
            if "SecurityException" in error:
                reason = "permission_denied"
            elif "Could not find provider" in error:
                reason = "provider_not_found"
            else:
                reason = "query_failed"
            return _ui_error(tool, error[:500], reason=reason, uri=uri)
        rows = parsed["rows"]
        output: dict = {"uri": uri, "rows": rows[:limit], "total": len(rows),
                        "columns": list(rows[0]) if rows else (projection or [])}
        if len(rows) > limit:
            output["truncated"] = True
            output["hint"] = f"{len(rows)} rows; raise limit (max 500) or narrow with where"
        if rows:
            output["note"] = _SHELL_NOTE
        return {"status": "ok", "tool": tool, "output": output}
