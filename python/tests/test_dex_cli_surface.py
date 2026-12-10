"""Round-9 L4 (spec B5): the CLI's additive payloads reach the caller.

Behavior already present — this file is test-only. `_run` parses the
CLI's stdout and returns it verbatim as `result`, so `dex_extract`'s
`skipped` array (A1) rides through untouched, and a CLI
`kind:"usage"` error reaches the caller with its message and kind.
The tests drive a fake `java` that prints those exact JSON shapes, so
they are hermetic (no jar, no real JVM).
"""

from __future__ import annotations

import json
import os
import stat

import pytest

from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers.dex import DexHandler


@pytest.fixture
def fake_cli(tmp_path, monkeypatch):
    """tools dir with a jar placeholder + a fake `java` script.

    Returns a setter: set(stdout_json, exit_code) installs the response.
    """
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "dexfile-cli.jar").write_bytes(b"PK\x03\x04")
    monkeypatch.setattr(dex_mod, "tools_dir", lambda: tools)
    fake = tmp_path / "java"
    # prepend, do not replace: the script's shebang and the tools it may
    # call still need the system PATH; tmp comes first so which("java")
    # resolves the fake
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
    state = {"stdout": "{}", "exit": 0}

    def set_response(payload: dict, exit_code: int = 0) -> None:
        state["stdout"] = json.dumps(payload)
        state["exit"] = exit_code
        fake.write_text(
            "#!/bin/sh\n"
            # printf is a shell builtin: works even on a minimal PATH
            f"printf '%s\\n' '{state['stdout'].replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'\n"
            f"exit {state['exit']}\n")
        fake.chmod(stat.S_IRWXU)

    set_response({}, 0)
    return set_response


def test_dex_extract_surfaces_the_cli_skipped_array(fake_cli):
    fake_cli({
        "input": "/x/a.apk",
        "out_dir": "/x/out",
        "dex_files": [{"name": "classes.dex", "path": "/x/out/classes.dex"}],
        "dex_count": 1,
        "skipped": [
            {"name": "../evil.dex", "reason": "escapes_out_dir"},
            {"name": "assets/../../x.dex", "reason": "escapes_out_dir"},
        ],
    }, 0)
    result = DexHandler().dex_extract({"apk_path": "/x/a.apk", "output_dir": "/x/out"})
    assert result["status"] == "ok", result
    assert result["result"]["skipped"] == [
        {"name": "../evil.dex", "reason": "escapes_out_dir"},
        {"name": "assets/../../x.dex", "reason": "escapes_out_dir"},
    ]
    assert result["result"]["dex_count"] == 1


def test_dex_extract_surfaces_the_cli_dupN_warning(fake_cli, tmp_path, monkeypatch):
    """F-13/F-22 alignment: dexfile-cli 0.4.0+ no longer overwrites
    duplicate entry names — it writes each copy under its own `.dupN`
    name and reports a `duplicate_entry` warning. The wrapper must not
    pre-flight-refuse what the CLI handles; it passes the CLI's warning
    through (captured from a real 0.4.0 run on a two-entry archive; 0.5.x
    and 0.6.x print the same shape)."""
    import zipfile

    apk = tmp_path / "dup.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"dex\n035\0first")
        z.writestr("classes.dex", b"dex\n035\0second")

    fake_cli({
        "input": str(apk),
        "out_dir": str(tmp_path / "o"),
        "dex_files": [
            {"name": "classes.dex", "path": str(tmp_path / "o" / "classes.dex")},
            {"name": "classes.dup1.dex", "path": str(tmp_path / "o" / "classes.dup1.dex")},
        ],
        "dex_count": 2,
        "duplicate_entry": {
            "severity": "warning",
            "message": ("the archive carries duplicate entry names; each copy was "
                        "written under its own .dupN name so nothing was overwritten"),
            "entries": [{"entry": "classes.dex", "written_as": "classes.dup1.dex"}],
        },
    }, 0)
    out = DexHandler().dex_extract({"apk_path": str(apk), "output_dir": str(tmp_path / "o")})
    assert out["status"] == "ok", out
    assert out["result"]["dex_count"] == 2
    assert out["result"]["duplicate_entry"]["severity"] == "warning"
    assert out["result"]["duplicate_entry"]["entries"] == [
        {"entry": "classes.dex", "written_as": "classes.dup1.dex"}]


def test_dex_patch_replaces_the_matched_zero_note_when_all_ops_match(fake_cli, tmp_path):
    fake_cli({
        "in": str(tmp_path / "a.dex"), "out": str(tmp_path / "b.dex"),
        "version_from": "DEX035", "version_to": "DEX035",
        "ops": [{"op": "rename", "matched": 1}],
        "note": "matched=0 means the op found nothing — check class/method names",
    }, 0)
    out = DexHandler().dex_patch({
        "dex_path": str(tmp_path / "a.dex"),
        "ops": [{"op": "rename", "target": "class", "class": "a.B", "new_name": "a.C"}],
        "output_path": str(tmp_path / "b.dex"),
    })
    assert out["status"] == "ok", out
    assert out["result"]["note"] == "all requested operations matched"


def test_cli_usage_error_reaches_the_caller(fake_cli):
    fake_cli({"error": "--out expects a value", "kind": "usage"}, 2)
    result = DexHandler().dex_info({"dex_path": "/x/a.dex"})
    assert result["status"] == "error", result
    assert result["kind"] == "usage"
    assert result["error"] == "--out expects a value"


def test_cli_unexpected_error_keeps_its_kind(fake_cli):
    fake_cli({"error": "boom", "kind": "unexpected"}, 1)
    result = DexHandler().dex_validate({"dex_path": "/x/a.dex"})
    assert result["status"] == "error"
    assert result["kind"] == "unexpected"
    assert result["error"] == "boom"
