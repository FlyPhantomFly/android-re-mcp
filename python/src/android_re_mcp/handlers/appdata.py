"""adb_app_data: snapshot an app's private data and summarize it.

The data folder is streamed off the device as one tar (through `su`, or
`run-as` for a debuggable app), unpacked on the host with only regular files
and folders kept, and summarized: shared preferences, SQLite databases and the
largest files. The archive is app-controlled input, so links, absolute names
and `..` never leave the snapshot folder.
"""

from __future__ import annotations

import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Optional
from xml.etree import ElementTree

from android_re_mcp.handlers.device import (
    _adb,
    _adb_cmd,
    _adb_device_failure,
    _check_adb,
    _missing_adb,
    _ui_error,
)
from android_re_mcp.paths import data_dir, scratch_dir

_DEFAULT_MAX_MB = 256
_PULL_TIMEOUT = 600
_MAX_PREF_FILES = 20
_MAX_PREF_ENTRIES = 50
_MAX_SET_ITEMS = 100
_MAX_TABLES = 30
_SAMPLE_ROWS = 3
_MAX_VALUE = 200
_LARGEST = 15
_SQLITE_MAGIC = b"SQLite format 3\x00"


def _clip(value: object) -> object:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, str) and len(value) > _MAX_VALUE:
        return value[:_MAX_VALUE] + f"… ({len(value)} chars)"
    return value


def extract_snapshot(archive: Path, dest: Path, package: str) -> dict:
    """Unpack regular files and folders under `dest`; report what was left out."""
    skipped: list[dict] = []
    files = 0
    with tarfile.open(archive) as tar:
        for member in tar:
            parts = [p for p in PurePosixPath(member.name).parts if p not in ("", ".")]
            if parts and parts[0] == package:
                parts = parts[1:]
            if not parts:
                continue
            if member.name.startswith("/") or ".." in parts:
                skipped.append({"entry": member.name, "reason": "unsafe_path"})
                continue
            target = dest.joinpath(*parts)
            if not (member.isdir() or member.isfile()):
                kind = "link" if (member.issym() or member.islnk()) else "special_file"
                skipped.append({"entry": "/".join(parts), "reason": kind})
                continue
            try:
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True, mode=0o700)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                source = tar.extractfile(member)
                if source is None:
                    skipped.append({"entry": "/".join(parts), "reason": "unreadable"})
                    continue
                with source, open(target, "wb") as out:
                    shutil.copyfileobj(source, out)
            except (FileExistsError, IsADirectoryError, NotADirectoryError):
                # the same name as a file and as a folder: keep the first
                skipped.append({"entry": "/".join(parts), "reason": "name_clash"})
                continue
            target.chmod(0o600)
            files += 1
    return {"files": files, "skipped": skipped}


def summarize_prefs(folder: Path) -> list[dict]:
    """Each shared_prefs XML file as typed entries (values clipped)."""
    out = []
    for path in sorted(folder.glob("*.xml"))[:_MAX_PREF_FILES]:
        try:
            root = ElementTree.parse(path).getroot()
        except ElementTree.ParseError as exc:
            out.append({"file": path.name, "error": f"not XML: {exc}"})
            continue
        entries = []
        children = list(root)
        for node in children[:_MAX_PREF_ENTRIES]:
            entry: dict = {"name": node.get("name"), "type": node.tag}
            if node.tag == "set":
                value: object = [_clip(c.text or "") for c in list(node)[:_MAX_SET_ITEMS]]
                entry["value"] = value
                if len(node) > _MAX_SET_ITEMS:
                    entry["value_total"] = len(node)
            else:
                if node.tag == "string":
                    value = _clip(node.text or "")
                else:
                    value = node.get("value")
                entry["value"] = value
            entries.append(entry)
        out.append({"file": path.name, "entries": entries,
                    **({"entries_total": len(children)} if len(children) > _MAX_PREF_ENTRIES else {})})
    return out


def summarize_database(path: Path) -> dict:
    """Tables, columns, row counts and a few rows, read from a scratch copy.

    The copy takes the -wal/-shm files along, so a live database's last writes
    show up, and the snapshot itself is never opened for writing.
    """
    work = Path(tempfile.mkdtemp(dir=scratch_dir("appdata")))
    try:
        copy = work / path.name
        for suffix in ("", "-wal", "-shm"):
            side = path.with_name(path.name + suffix)
            if side.is_file():
                shutil.copyfile(side, work / side.name)
        con = sqlite3.connect(copy)
        try:
            names = [r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            tables = []
            for name in names[:_MAX_TABLES]:
                quoted = '"' + name.replace('"', '""') + '"'
                try:
                    columns = [r[1] for r in con.execute(f"PRAGMA table_info({quoted})")]
                    rows = con.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
                    sample = [[_clip(v) for v in row] for row in
                              con.execute(f"SELECT * FROM {quoted} LIMIT {_SAMPLE_ROWS}")]
                except sqlite3.DatabaseError as exc:  # e.g. a virtual table whose module is missing
                    tables.append({"table": name, "error": str(exc)})
                    continue
                tables.append({"table": name, "columns": columns, "rows": rows, "sample": sample})
        finally:
            con.close()
        return {"file": path.name, "tables": tables,
                **({"tables_total": len(names)} if len(names) > _MAX_TABLES else {})}
    except sqlite3.DatabaseError as exc:
        return {"file": path.name, "error": f"not readable as SQLite: {exc}"}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def summarize_snapshot(root: Path) -> dict:
    files = [p for p in root.rglob("*") if p.is_file()]
    databases = []
    for path in sorted(files):
        if path.name.endswith(("-wal", "-shm", "-journal")):
            continue
        with open(path, "rb") as fh:
            if fh.read(16) == _SQLITE_MAGIC:
                databases.append(summarize_database(path))
    largest = sorted(files, key=lambda p: p.stat().st_size, reverse=True)[:_LARGEST]
    return {
        "file_count": len(files),
        "total_bytes": sum(p.stat().st_size for p in files),
        "shared_prefs": summarize_prefs(root / "shared_prefs") if (root / "shared_prefs").is_dir() else [],
        "databases": databases,
        "largest_files": [{"path": str(p.relative_to(root)), "size": p.stat().st_size} for p in largest],
    }


class AppDataHandler:
    def adb_app_data(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        try:
            return self._app_data(args)
        except subprocess.TimeoutExpired as exc:
            return _ui_error("adb_app_data", f"adb did not answer within {exc.timeout:g} s: "
                             f"{' '.join(str(a) for a in exc.cmd[-2:])}", reason="timeout",
                             hint="Check the device with adb_devices; a large folder may need include_cache off")

    def _app_data(self, args: dict) -> dict:
        serial = args.get("serial")
        package = args["package"]
        include_cache = bool(args.get("include_cache"))
        max_mb = int(args.get("max_mb") or _DEFAULT_MAX_MB)

        access = self._access(package, serial)
        if isinstance(access, dict):
            return access
        excludes = "" if include_cache else f" --exclude={package}/cache --exclude={package}/code_cache"
        if access == "su":
            size_cmd = f"su -c 'du -sk /data/data/{package}'"
            tar_cmd = f"su -c 'tar -cf - -C /data/data{excludes} {package}'"
        else:  # run-as starts in the app's data folder
            size_cmd = f"run-as {package} du -sk ."
            tar_cmd = f"run-as {package} tar -cf - -C ..{excludes} {package}"
        size = _adb("shell", size_cmd, serial=serial, timeout=60)
        first = (size.stdout or "").split()
        if first and first[0].isdigit() and int(first[0]) > max_mb * 1024:
            return _ui_error(
                "adb_app_data",
                f"{package}'s data folder is {int(first[0]) // 1024} MB, above max_mb {max_mb}",
                reason="too_large",
                hint="Raise max_mb, or leave include_cache off" if include_cache else "Raise max_mb",
            )

        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = Path(args.get("output_dir") or (data_dir() / "apps"))
        dest = base / package / f"data-{stamp}"
        if dest.exists():
            return _ui_error("adb_app_data", f"{dest} already exists", reason="output_exists")
        work = Path(tempfile.mkdtemp(dir=scratch_dir("appdata")))
        archive = work / "data.tar"
        warnings: list[str] = []
        try:
            # exec-out sends the device's stderr down the same stream: one tar
            # warning (a socket in the data folder) ends the archive early and
            # tarfile reads the rest as its end. shell_v2 keeps stderr apart and
            # returns tar's exit status; without it the warnings are dropped.
            v2 = _has_shell_v2(serial)
            argv = (_adb_cmd("shell", tar_cmd, serial=serial) if v2
                    else _adb_cmd("exec-out", f"{tar_cmd} 2>/dev/null", serial=serial))
            with open(archive, "wb") as out:
                proc = subprocess.run(argv, stdout=out, stderr=subprocess.PIPE,
                                      stdin=subprocess.DEVNULL, timeout=_PULL_TIMEOUT)
            err = proc.stderr.decode("utf-8", "replace")
            warnings = [ln.strip() for ln in err.splitlines()
                        if ln.strip() and ln.strip() != "tar: had errors"]
            # tar exits 1 after a warning and still writes the rest; an empty
            # archive is the failure
            if archive.stat().st_size == 0 or (proc.returncode != 0 and not v2):
                detail = err.strip()[:200]
                return _ui_error("adb_app_data",
                                 f"streaming {package}'s data failed: {detail or f'exited {proc.returncode}'}",
                                 reason="pull_failed")
            staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-", dir=_ensure(dest.parent)))
            try:
                extracted = extract_snapshot(archive, staging, package)
            except tarfile.TarError as exc:
                shutil.rmtree(staging, ignore_errors=True)
                return _ui_error("adb_app_data", f"the device sent an unreadable archive: {exc}",
                                 reason="bad_archive")
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise
            if proc.returncode != 0 and extracted["files"] == 0:
                shutil.rmtree(staging, ignore_errors=True)
                return _ui_error("adb_app_data",
                                 f"streaming {package}'s data failed: {'; '.join(warnings)[:200] or f'exited {proc.returncode}'}",
                                 reason="pull_failed")
            staging.rename(dest)
        finally:
            shutil.rmtree(work, ignore_errors=True)

        output = {"package": package, "access": access, "folder": str(dest),
                  "included_cache": include_cache, **summarize_snapshot(dest),
                  "note": "private app data: the snapshot is owner-only; search it with search_strings"}
        if extracted["skipped"]:
            output["skipped"] = extracted["skipped"][:20]
            output["skipped_total"] = len(extracted["skipped"])
        if warnings:
            # e.g. "unknown file type '140000'" for a socket, which is not copied
            output["device_warnings"] = warnings[:20]
            output["device_warnings_total"] = len(warnings)
        return {"status": "ok", "tool": "adb_app_data", "output": output}

    @staticmethod
    def _access(package: str, serial: Optional[str]) -> "str | dict":
        """'su' with root, else 'run-as' for a debuggable app, else the refusal."""
        root = _adb("shell", "su -c id", serial=serial, timeout=15)
        failure = _adb_device_failure("adb_app_data", root, serial)
        if failure:
            return failure
        if "uid=0" in (root.stdout or ""):
            exists = _adb("shell", f"su -c 'test -d /data/data/{package} && echo yes'",
                          serial=serial, timeout=15)
            if "yes" not in (exists.stdout or ""):
                return _ui_error("adb_app_data", f"{package} has no data folder (is it installed?)",
                                 reason="package_not_found")
            return "su"
        probe = _adb("shell", f"run-as {package} id", serial=serial, timeout=15)
        text = ((probe.stdout or "") + (probe.stderr or "")).strip()
        if probe.returncode == 0 and "uid=" in text:
            return "run-as"
        return _ui_error("adb_app_data",
                         f"no access to {package}'s data: no root, and run-as said: {text[:200]}",
                         reason="no_access",
                         hint="Needs root (su) or a debuggable build of the app")


def _has_shell_v2(serial: Optional[str]) -> bool:
    """Whether adb and the device speak shell protocol v2 (Android 7+)."""
    try:
        proc = _adb("features", serial=serial, timeout=15)
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0 and "shell_v2" in (proc.stdout or "").split()


def _ensure(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path
