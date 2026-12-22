"""adb_app_pull: pull an installed app's APKs, optionally merged.

Hermetic with a scripted adb. The `pm path` and `dumpsys package` text is what
f982678d (Android 16) printed for com.google.android.safetycore on 2026-12-22,
and a missing package printed nothing with exit status 1.
"""

from __future__ import annotations

import hashlib
import os
import stat

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import apkeditor
from android_re_mcp.handlers import device as device_mod

PKG = "com.google.android.safetycore"
DIR = "/data/app/~~4RQVewx4RbktE0WUU_OYyA==/com.google.android.safetycore-B5MdH8vJlWrpZP7_zQBJsg=="
SPLITS = ["base.apk", "split_config.arm64_v8a.apk", "split_config.en.apk",
          "split_config.es.apk", "split_config.xxxhdpi.apk"]
PM_PATH = "".join(f"package:{DIR}/{name}\n" for name in SPLITS)
DUMPSYS = "    versionCode=32090 minSdk=32 targetSdk=37\n    versionName=1.0.1033537642\n"


@pytest.fixture()
def fake_adb(monkeypatch, tmp_path):
    """Install a fake adb. `pull` copies <device dir>/<name> from a host folder,
    unless the name is in `fail`; every argv is logged one per line."""
    device_root = tmp_path / "device"
    device_root.mkdir()
    log = tmp_path / "argv.log"

    def install(pm_path: str = PM_PATH, pm_rc: int = 0, fail: tuple[str, ...] = ()):
        for line in pm_path.splitlines():
            name = line.rsplit("/", 1)[-1]
            (device_root / name).write_bytes(f"apk bytes of {name}".encode())
        (tmp_path / "pm_path.txt").write_text(pm_path)
        (tmp_path / "dumpsys.txt").write_text(DUMPSYS)
        fails = " ".join(fail)
        script = f"""#!/bin/sh
printf '%s\\n' "$*" >> "{log}"
[ "$1" = -s ] && shift 2
case "$1 $2 $3" in
  "shell pm path") cat "{tmp_path / 'pm_path.txt'}"; exit {pm_rc} ;;
  "shell dumpsys package") cat "{tmp_path / 'dumpsys.txt'}"; exit 0 ;;
esac
if [ "$1" = pull ]; then
  name=$(basename "$2")
  for f in {fails}; do
    [ "$f" = "$name" ] && echo "adb: error: failed to copy '$2': Connection reset" >&2 && exit 1
  done
  cp "{device_root}/$name" "$3" || exit 1
  echo "$2: 1 file pulled."
  exit 0
fi
exit 0
"""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        adb = bin_dir / "adb"
        adb.write_text(script)
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        monkeypatch.delenv("ANDROID_RE_MCP_ADB_PATH", raising=False)
        return log

    return install


def _pull(**args):
    return device_mod.DeviceHandler().adb_app_pull({"package": PKG, **args})


def test_pulls_base_and_every_split_into_a_version_folder(fake_adb, tmp_path):
    log = fake_adb()
    result = _pull(output_dir=str(tmp_path / "out"), serial="f982678d")
    assert result["status"] == "ok", result
    out = result["output"]
    folder = tmp_path / "out" / PKG / "32090"
    assert out["folder"] == str(folder)
    assert (out["version_code"], out["version_name"]) == ("32090", "1.0.1033537642")
    assert [f["name"] for f in out["files"]] == SPLITS
    for entry in out["files"]:
        data = (folder / entry["name"]).read_bytes()
        assert entry["sha256"] == hashlib.sha256(data).hexdigest()
        assert entry["size"] == len(data)
        assert entry["remote"] == f"{DIR}/{entry['name']}"
    assert sorted(p.name for p in folder.parent.iterdir()) == ["32090"]  # no staging left
    argv = log.read_text().splitlines()
    assert argv[0] == f"-s f982678d shell pm path {PKG}"
    assert f"-s f982678d pull {DIR}/base.apk " in argv[2]


def test_a_missing_package_is_package_not_found_and_writes_nothing(fake_adb, tmp_path):
    fake_adb(pm_path="", pm_rc=1)
    result = _pull(output_dir=str(tmp_path / "out"))
    assert result["status"] == "error" and result["reason"] == "package_not_found", result
    assert not (tmp_path / "out").exists()


def test_a_failed_pull_leaves_no_folder_behind(fake_adb, tmp_path):
    fake_adb(fail=("split_config.en.apk",))
    result = _pull(output_dir=str(tmp_path / "out"))
    assert result["status"] == "error" and result["reason"] == "pull_failed", result
    assert result["output"] == {"pulled": ["base.apk", "split_config.arm64_v8a.apk"],
                                "failed": "split_config.en.apk"}
    assert "Connection reset" in result["error"]
    assert list((tmp_path / "out" / PKG).iterdir()) == []


def test_an_existing_pull_is_never_overwritten(fake_adb, tmp_path):
    fake_adb()
    folder = tmp_path / "out" / PKG / "32090"
    folder.mkdir(parents=True)
    (folder / "base.apk").write_bytes(b"earlier pull")
    result = _pull(output_dir=str(tmp_path / "out"))
    assert result["status"] == "error" and result["reason"] == "output_exists", result
    assert (folder / "base.apk").read_bytes() == b"earlier pull"


def test_merge_of_a_single_apk_app_is_a_note(fake_adb, tmp_path, monkeypatch):
    fake_adb(pm_path="package:/system_ext/priv-app/Settings/Settings.apk\n")
    monkeypatch.setattr(apkeditor.ApkEditorHandler, "apk_merge_splits",
                        lambda self, a: pytest.fail("nothing to merge"))
    result = _pull(output_dir=str(tmp_path / "out"), merge=True)
    assert result["status"] == "ok", result
    assert result["output"]["merged"] is None
    assert "single APK" in result["output"]["note"]


def test_merge_hands_the_pulled_folder_to_apkeditor(fake_adb, tmp_path, monkeypatch):
    fake_adb()
    seen = {}

    def merge(self, args):
        seen.update(args)
        return {"status": "ok", "tool": "apk_merge_splits", "output": {}}

    monkeypatch.setattr(apkeditor.ApkEditorHandler, "apk_merge_splits", merge)
    result = _pull(output_dir=str(tmp_path / "out"), merge=True)
    folder = tmp_path / "out" / PKG / "32090"
    assert seen == {"input_path": str(folder), "output_apk": str(folder / f"{PKG}-merged.apk")}
    assert result["output"]["merged"]["path"] == str(folder / f"{PKG}-merged.apk")
    assert result["output"]["merged"]["signed"] is False


def test_a_failed_merge_keeps_the_pulled_apks_and_says_so(fake_adb, tmp_path, monkeypatch):
    fake_adb()
    monkeypatch.setattr(apkeditor.ApkEditorHandler, "apk_merge_splits",
                        lambda self, a: {"status": "missing_tool", "error": "APKEditor.jar not found"})
    result = _pull(output_dir=str(tmp_path / "out"), merge=True)
    assert result["status"] == "missing_tool", result
    assert "were pulled" in result["error"] and "APKEditor.jar" in result["error"]
    assert len(result["output"]["files"]) == 5
    assert (tmp_path / "out" / PKG / "32090" / "base.apk").is_file()


@pytest.mark.parametrize("package", ["", "bad;package", "-s evil", "com.example\nid"])
def test_the_guard_refuses_a_malformed_package(package):
    with pytest.raises(guard.GuardError):
        guard.validate("adb_app_pull", {"package": package})
