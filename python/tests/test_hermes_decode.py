"""Regression tests for the F-05 review finding (2026-12-03).

The pip `hermes-dec` package installs `hbc-decompiler`,
`hbc-disassembler` and `hbc-file-parser` (its entry_points.txt) — there is
no binary named `hermes-dec`, so the old `shutil.which("hermes-dec")`
lookup never found anything and every install fell through to hbctool or
the "Neither found" error.

The handler now resolves `hbc-decompiler` through the shared CLI resolver
(what check_tools reports is what runs) and invokes it as
`hbc-decompiler <bundle> <output.js>` — its real CLI shape
(`hbc-decompiler [-h] [-V] input_file [output_file]`).
"""

import shutil
import stat
import sys
from pathlib import Path

import pytest

from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers.device import DeviceHandler


def _bundle_file(tmp_path: Path) -> Path:
    """A file with the real Hermes container magic (not a valid bundle —
    the decoder will fail on it, which is fine: these tests assert which
    decoder was INVOKED and how, not the decompilation)."""
    b = tmp_path / "index.android.bundle"
    b.write_bytes(b"\xc6\x1f\xbc\x03" + b"\x00" * 32)
    return b


@pytest.fixture()
def decoder_bin(tmp_path, monkeypatch):
    """A PATH with a stub `hbc-decompiler` that records its argv."""
    log = tmp_path / "argv.log"
    stub = tmp_path / "stub-bin" / "hbc-decompiler"
    stub.parent.mkdir()
    stub.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" >> {log}
exit 1   # the stub never produces output; invocation shape is what counts
""")
    stub.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", str(stub.parent) + ":/usr/bin:/bin")
    return log


def test_resolver_finds_hbc_decompiler():
    """find_cli resolves the real console script when it is installed."""
    resolved = find_cli("hbc-decompiler")
    if shutil.which("hbc-decompiler") is None and not Path(
            sys.executable).parent.joinpath("hbc-decompiler").is_file():
        pytest.skip("hermes-dec package not installed in this interpreter")
    assert resolved and Path(resolved).is_file()


def test_hermes_decode_invokes_hbc_decompiler_with_real_cli_shape(tmp_path, decoder_bin):
    bundle = _bundle_file(tmp_path)
    out = DeviceHandler().hermes_decode({
        "bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    argv = decoder_bin.read_text().splitlines()
    assert len(argv) == 2, f"expected `<bundle> <output.js>`, got {argv}"
    assert argv[0] == str(bundle)
    assert argv[1].endswith("_decoded.js")
    # a failing decoder is NOT ok
    assert out["status"] != "ok"


def test_hermes_decode_missing_message_names_right_binaries(tmp_path, monkeypatch):
    """No decoders on PATH: the error must name hbc-decompiler/hermes-dec,
    not the nonexistent `hermes-dec` binary."""
    bin_dir = tmp_path / "empty-bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    bundle = _bundle_file(tmp_path)
    out = DeviceHandler().hermes_decode({
        "bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "missing_tool"
    assert "hbc-decompiler" in out["error"]
    assert "hermes-dec" in out["hint"]


def test_hermes_decode_falls_back_to_hbctool(tmp_path, monkeypatch):
    """Without hbc-decompiler but with hbctool, the disasm path runs."""
    log = tmp_path / "argv.log"
    stub = tmp_path / "stub-bin" / "hbctool"
    stub.parent.mkdir()
    stub.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" >> {log}
mkdir -p "$3"
exit 0
""")
    stub.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", str(stub.parent) + ":/usr/bin:/bin")
    bundle = _bundle_file(tmp_path)
    out = DeviceHandler().hermes_decode({
        "bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    argv = log.read_text().splitlines()
    assert out["status"] == "ok" and out["output"]["decoder"] == "hbctool", out
    assert argv[:3] == ["disasm", str(bundle), str(tmp_path / "out" / "hbc_disasm")]
