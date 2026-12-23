"""adb_app_data: safe unpacking, the summary, and the handler's access paths.

Command output strings are what f982678d printed on 2026-12-22; the prefs files
are device captures (fixtures/appdata/PROVENANCE.md). Archives and databases are
built here with tarfile and sqlite3.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import stat
import sys
import tarfile
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import appdata

FIX = Path(__file__).parent / "fixtures" / "appdata"
PKG = "com.example.app"
ROOT_ID = "uid=0(root) gid=0(root) groups=0(root) context=u:r:ksu:s0\n"
RUNAS_ID = ("uid=10355(u0_a355) gid=10355(u0_a355) groups=10355(u0_a355),1004(input),1007(log),"
            "1011(adb),1015(sdcard_rw),1028(sdcard_r),1078(ext_data_rw),1079(ext_obb_rw),"
            "3001(net_bt_admin),3002(net_bt),3003(inet),3006(net_bw_stats),3009(readproc),"
            "3011(uhid),3012(readtracefs),50355(all_a355) context=u:r:runas_app:s0:c99,c257,c512,c768\n")
NOT_DEBUGGABLE = "run-as: package not debuggable: com.google.android.safetycore\n"
FEATURES = ("shell_v2\ncmd\nstat_v2\nls_v2\nfixed_push_mkdir\napex\nabb\nfixed_push_symlink_timestamp\n"
            "abb_exec\nremount_shell\ntrack_app\nsendrecv_v2\nsendrecv_v2_brotli\nsendrecv_v2_lz4\n"
            "sendrecv_v2_zstd\nsendrecv_v2_dry_run_send\ndevicetracker_proto_format\ndevraw\napp_info\n"
            "server_status\ntrack_mdns\n")
# toybox tar on f982678d, for a unix socket in the data folder (exit 1, archive complete)
SOCKET_WARNING = "tar: unknown file type '140000'\n"


def _add(tar: tarfile.TarFile, name: str, data: bytes = b"", kind: bytes = tarfile.REGTYPE,
         link: str = "") -> None:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = link
    info.size = len(data) if kind == tarfile.REGTYPE else 0
    tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)


def _archive(path: Path, extra=None) -> Path:
    with tarfile.open(path, "w") as tar:
        _add(tar, f"{PKG}/", kind=tarfile.DIRTYPE)
        _add(tar, f"{PKG}/shared_prefs/", kind=tarfile.DIRTYPE)
        _add(tar, f"{PKG}/shared_prefs/omaha.xml", (FIX / "chrome_omaha_prefs.xml").read_bytes())
        _add(tar, f"{PKG}/files/token.txt", b"secret-token")
        for item in extra or ():
            _add(tar, *item)
    return path


def test_only_regular_files_and_folders_leave_the_archive(tmp_path):
    archive = _archive(tmp_path / "a.tar", extra=[
        (f"{PKG}/files/passwd", b"", tarfile.SYMTYPE, "/etc/passwd"),
        (f"{PKG}/files/hard", b"", tarfile.LNKTYPE, f"{PKG}/files/token.txt"),
        (f"{PKG}/files/pipe", b"", tarfile.FIFOTYPE),
        ("../escape.txt", b"x"),
        (f"{PKG}/../../up.txt", b"x"),
        ("/abs.txt", b"x"),
    ])
    dest = tmp_path / "snap"
    dest.mkdir()
    result = appdata.extract_snapshot(archive, dest, PKG)
    found = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
    assert found == ["files/token.txt", "shared_prefs/omaha.xml"]
    assert result["files"] == 2
    assert {s["reason"] for s in result["skipped"]} == {"link", "special_file", "unsafe_path"}
    assert len(result["skipped"]) == 6
    assert not (tmp_path / "escape.txt").exists() and not (tmp_path / "up.txt").exists()
    assert stat.S_IMODE((dest / "files" / "token.txt").stat().st_mode) == 0o600


def test_prefs_entries_keep_their_types():
    omaha, sets = appdata.summarize_prefs(FIX)
    assert sets["file"] == "chrome_set_prefs.xml"
    assert sets["entries"] == [
        {"name": "Chrome.MultiWindowMode.Activities.1", "type": "set", "value": ["0"]},
        {"name": "subscriptions_with_persisted_messages", "type": "set", "value": []}]
    by_name = {e["name"]: e for e in omaha["entries"]}
    assert by_name["installSource"] == {"name": "installSource", "type": "string", "value": "system_image"}
    assert by_name["sendInstallEvent"]["value"] == "false"
    assert by_name["timestampOfInstall"] == {"name": "timestampOfInstall", "type": "long",
                                              "value": "1745209229625"}


def test_database_summary_sees_wal_rows_and_leaves_the_snapshot_alone(tmp_path):
    db = tmp_path / "app.db"
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE users (name TEXT, token TEXT, avatar BLOB)")
    con.executemany("INSERT INTO users VALUES (?, ?, ?)",
                    [("alice", "t" * 500, b"\x89PNG"), ("bob", "short", None)])
    con.commit()  # the rows live only in app.db-wal while this connection is open
    assert (tmp_path / "app.db-wal").stat().st_size > 0
    def digest() -> tuple[str, str]:
        return tuple(hashlib.sha256(p.read_bytes()).hexdigest() for p in (db, tmp_path / "app.db-wal"))

    before = digest()
    summary = appdata.summarize_database(db)
    after = digest()  # before closing: closing this connection checkpoints the WAL itself
    con.close()
    [table] = summary["tables"]
    assert table["table"] == "users" and table["columns"] == ["name", "token", "avatar"]
    assert table["rows"] == 2
    assert table["sample"][0] == ["alice", "t" * 200 + "… (500 chars)", "<4 bytes>"]
    assert after == before


def test_a_file_named_db_that_is_not_sqlite_is_not_a_database(tmp_path):
    root = tmp_path / "snap"
    (root / "databases").mkdir(parents=True)
    (root / "databases" / "fake.db").write_bytes(b"not sqlite")
    assert appdata.summarize_snapshot(root)["databases"] == []


@pytest.fixture()
def fake_adb(monkeypatch, tmp_path):
    """A Python fake adb answering by substring of the joined argv, first match wins.
    An answer starting with @ names a file sent as bytes; a dict answer also gives
    stderr and the exit code."""
    def install(answers: dict):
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
for key, answer in json.load(open({str(table)!r})).items():
    if key in joined:
        rc = 1 if isinstance(answer, str) and answer.startswith("run-as:") else 0
        if isinstance(answer, dict):  # {{"stdout": ..., "stderr": ..., "rc": ...}}
            sys.stderr.write(answer.get("stderr", ""))
            rc = answer.get("rc", 0)
            answer = answer.get("stdout", "")
        if answer.startswith("@"):
            sys.stdout.buffer.write(open(answer[1:], "rb").read())
        else:
            sys.stdout.write(answer)
        sys.exit(rc)
""")
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{adb.parent}:{os.environ['PATH']}")
        monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
        return log
    return install


def _rooted(tmp_path, du="64\t/data/data/com.example.app\n") -> dict:
    return {"features": FEATURES, "su -c id": ROOT_ID, "test -d": "yes\n", "du -sk": du,
            "tar -cf": "@" + str(_archive(tmp_path / "device.tar"))}


def test_rooted_snapshot_lands_in_a_private_dated_folder(fake_adb, tmp_path):
    log = fake_adb(_rooted(tmp_path))
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "ok", result
    out = result["output"]
    folder = Path(out["folder"])
    assert folder.parent == tmp_path / "out" / PKG and folder.name.startswith("data-")
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert (folder / "files" / "token.txt").read_bytes() == b"secret-token"
    assert out["access"] == "su" and out["file_count"] == 2
    assert out["shared_prefs"][0]["file"] == "omaha.xml"
    tar_call = next(line for line in log.read_text().splitlines() if "tar -cf" in line)
    assert tar_call == (f"shell su -c 'tar -cf - -C /data/data --exclude={PKG}/cache "
                        f"--exclude={PKG}/code_cache {PKG}'")
    assert [p.name for p in folder.parent.iterdir()] == [folder.name]  # no staging left


def _merged_stream(tmp_path) -> Path:
    """What exec-out delivered on f982678d: the warning spliced into the archive
    between two members, where tarfile then stops without an error."""
    clean = _archive(tmp_path / "clean.tar", extra=[(f"{PKG}/databases/app.db", b"SQLite format 3\x00")])
    data = clean.read_bytes()
    with tarfile.open(clean) as tar:
        cut = [m.offset for m in tar.getmembers() if m.name.startswith(f"{PKG}/files")][0]
    merged = tmp_path / "merged.tar"
    merged.write_bytes(data[:cut] + SOCKET_WARNING.encode() + data[cut:])
    return merged


def test_a_tar_warning_does_not_cut_the_snapshot_short(fake_adb, tmp_path):
    complete = _archive(tmp_path / "device.tar", extra=[(f"{PKG}/databases/app.db", b"SQLite format 3\x00")])
    fake_adb({"features": FEATURES, "su -c id": ROOT_ID, "test -d": "yes\n", "du -sk": "64\n",
              "shell su -c 'tar -cf": {"stdout": "@" + str(complete),
                                      "stderr": SOCKET_WARNING + "tar: had errors\n", "rc": 1},
              "exec-out": "@" + str(_merged_stream(tmp_path))})
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["file_count"] == 3
    assert (Path(out["folder"]) / "databases" / "app.db").is_file()
    assert out["device_warnings"] == ["tar: unknown file type '140000'"]


def test_without_shell_v2_tar_stderr_stays_out_of_the_stream(fake_adb, tmp_path):
    log = fake_adb({"features": "cmd\n", "su -c id": ROOT_ID, "test -d": "yes\n", "du -sk": "64\n",
                    "exec-out": "@" + str(_archive(tmp_path / "device.tar"))})
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "ok", result
    assert (f"exec-out su -c 'tar -cf - -C /data/data --exclude={PKG}/cache "
            f"--exclude={PKG}/code_cache {PKG}' 2>/dev/null") in log.read_text()


def test_a_tar_that_fails_and_writes_no_file_is_pull_failed(fake_adb, tmp_path):
    with tarfile.open(tmp_path / "empty.tar", "w"):
        pass  # end-of-archive blocks only, as tar writes when nothing could be read
    fake_adb({"features": FEATURES, "su -c id": ROOT_ID, "test -d": "yes\n", "du -sk": "64\n",
              "tar -cf": {"stdout": "@" + str(tmp_path / "empty.tar"),
                          "stderr": "tar: com.example.app: No such file or directory\ntar: had errors\n",
                          "rc": 1}})
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "error" and result["reason"] == "pull_failed", result
    assert "No such file or directory" in result["error"]
    assert not any((tmp_path / "out" / PKG).iterdir())


def test_an_adb_timeout_while_streaming_is_a_timeout_error(fake_adb, tmp_path, monkeypatch):
    fake_adb(_rooted(tmp_path))
    real_run = appdata.subprocess.run

    def run(argv, *a, **kw):
        if "tar -cf" in " ".join(map(str, argv)):
            raise appdata.subprocess.TimeoutExpired(argv, kw.get("timeout"))
        return real_run(argv, *a, **kw)

    monkeypatch.setattr(appdata.subprocess, "run", run)
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "error" and result["reason"] == "timeout", result
    assert "within 600 s" in result["error"]
    assert not any((tmp_path / "out").rglob("*.xml"))  # nothing half-extracted left behind


def test_include_cache_drops_the_excludes(fake_adb, tmp_path):
    log = fake_adb(_rooted(tmp_path))
    appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out"),
                                           "include_cache": True})
    assert f"shell su -c 'tar -cf - -C /data/data {PKG}'" in log.read_text()


def test_a_folder_above_max_mb_is_refused_before_streaming(fake_adb, tmp_path):
    log = fake_adb(_rooted(tmp_path, du="300000\t/data/data/com.example.app\n"))
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out"),
                                                    "max_mb": 256})
    assert result["status"] == "error" and result["reason"] == "too_large", result
    assert "tar -cf" not in log.read_text()


def test_without_root_a_debuggable_app_goes_through_run_as(fake_adb, tmp_path):
    log = fake_adb({"features": FEATURES, "run-as com.example.app id": RUNAS_ID, "du -sk": "11\t.\n",
                    "tar -cf": "@" + str(_archive(tmp_path / "device.tar"))})
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "ok" and result["output"]["access"] == "run-as", result
    assert (f"shell run-as {PKG} tar -cf - -C .. --exclude={PKG}/cache "
            f"--exclude={PKG}/code_cache {PKG}") in log.read_text()


def test_without_root_or_run_as_the_refusal_quotes_run_as(fake_adb, tmp_path):
    fake_adb({"run-as": NOT_DEBUGGABLE})
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "error" and result["reason"] == "no_access", result
    assert "package not debuggable" in result["error"]
    assert not (tmp_path / "out").exists()


def test_a_missing_package_is_package_not_found(fake_adb, tmp_path):
    fake_adb({"su -c id": ROOT_ID})
    result = appdata.AppDataHandler().adb_app_data({"package": PKG, "output_dir": str(tmp_path / "out")})
    assert result["status"] == "error" and result["reason"] == "package_not_found", result


@pytest.mark.parametrize("args", [
    {"package": "bad;pkg"}, {"package": PKG, "max_mb": 0}, {"package": PKG, "max_mb": 5000},
    {"package": PKG, "include_cache": "yes"}, {},
])
def test_the_guard_refuses_bad_arguments(args):
    with pytest.raises(guard.GuardError):
        guard.validate("adb_app_data", args)


def test_a_name_that_is_both_a_file_and_a_folder_is_skipped_not_a_crash(tmp_path):
    # the archive is app-controlled; a FileExistsError escaped and left the staging folder behind
    archive = _archive(tmp_path / "clash.tar", extra=[
        (f"{PKG}/files/token.txt/inner", b"x"),
        (f"{PKG}/cache2/", b"", tarfile.DIRTYPE),
        (f"{PKG}/cache2", b"file now"),
    ])
    dest = tmp_path / "snap"
    dest.mkdir()
    result = appdata.extract_snapshot(archive, dest, PKG)
    assert [s for s in result["skipped"] if s["reason"] == "name_clash"] == [
        {"entry": "files/token.txt/inner", "reason": "name_clash"},
        {"entry": "cache2", "reason": "name_clash"}]
    assert (dest / "files" / "token.txt").read_bytes() == b"secret-token"


def test_one_unreadable_table_does_not_hide_the_others(tmp_path):
    # a virtual table whose module the reader lacks; sqlite itself raises on reading it
    db = tmp_path / "app.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE good (a TEXT)")
    con.execute("INSERT INTO good VALUES ('x')")
    con.execute("PRAGMA writable_schema=ON")
    con.execute("INSERT INTO sqlite_master VALUES "
                "('table', 'bad', 'bad', 0, 'CREATE VIRTUAL TABLE bad USING custom_vtab()')")
    con.commit()
    con.close()
    summary = appdata.summarize_database(db)
    assert summary.get("error") is None, summary
    by_name = {table["table"]: table for table in summary["tables"]}
    assert "no such module: custom_vtab" in by_name["bad"]["error"]
    assert by_name["good"]["rows"] == 1
