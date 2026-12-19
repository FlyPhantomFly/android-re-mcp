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

import shlex
import shutil
import stat
import sys
from pathlib import Path

import pytest

from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers import device as device_mod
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
    """No decoders resolvable: the error must name hbc-decompiler/hermes-dec,
    not the nonexistent `hermes-dec` binary. find_cli also looks next to the
    interpreter, so an empty PATH does not simulate "absent" — patch the
    resolver the way the handler sees it."""
    monkeypatch.setattr(device_mod, "find_cli", lambda name: None)
    bundle = _bundle_file(tmp_path)
    out = DeviceHandler().hermes_decode({
        "bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "missing_tool"
    assert "hermes-decomp" in out["error"] and "hbc-decompiler" in out["error"]
    assert "hermes-decomp" in out["hint"] and "hermes-dec" in out["hint"]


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
    assert "hermes-decomp (preferred)" in out["output"]["note"]
    assert argv[:3] == ["disasm", str(bundle), str(tmp_path / "out" / "hbc_disasm")]


def test_both_decoders_found_but_failing_names_the_failures(tmp_path, monkeypatch):
    """F-60: with both decoders installed but the bundle unusable (truncated,
    unsupported version), the handler swallowed both failures (except: pass)
    and answered 'Neither hbc-decompiler nor hbctool found' — a lie about tool
    availability (live: a truncated real Hermes bundle, L6)."""
    log = tmp_path / "argv.log"
    stub = tmp_path / "stub-bin"
    stub.mkdir()
    for name in ("hbc-decompiler", "hbctool"):
        s = stub / name
        s.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" >> {log}
echo 'cannot parse truncated bundle' >&2
exit 1
""")
        s.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", str(stub) + ":/usr/bin:/bin")
    bundle = _bundle_file(tmp_path)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error"
    assert "not found" not in out["error"], out
    assert "hbc-decompiler" in out["error"] and "hbctool" in out["error"]
    assert "cannot parse" in out["error"]


def test_neither_decoder_installed_still_says_so(tmp_path, monkeypatch):
    """With no decoder resolvable at all, the answer stays missing_tool."""
    monkeypatch.setattr(device_mod, "find_cli", lambda name: None)
    bundle = _bundle_file(tmp_path)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "missing_tool"
    assert "No Hermes decoder found" in out["error"]


def _write_stub(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(stat.S_IRWXU)
    return path


def _hermes_decomp_stub(directory: Path, log: Path, *, exit_code: int = 0,
                        write_output: bool = True, note: str = "") -> Path:
    body = f"printf '%s\\n' \"$@\" >> {shlex.quote(str(log))}\n"
    body += 'prev=""\nout=""\nfor a in "$@"; do\n'
    body += '  if [ "$prev" = "-o" ]; then out="$a"; fi\n  prev="$a"\ndone\n'
    if note:
        body += f"echo {shlex.quote(note)} >&2\n"
    if write_output:
        body += 'if [ -n "$out" ]; then printf "function decoded(){}\\n" > "$out"; fi\n'
    body += f"exit {exit_code}\n"
    return _write_stub(directory / "hermes-decomp", body)


def test_hermes_decode_prefers_hermes_decomp(tmp_path, monkeypatch):
    log = tmp_path / "argv.log"
    stub = _hermes_decomp_stub(tmp_path / "stub-bin", log)
    calls = []

    def fake_find(name):
        calls.append(name)
        return str(stub) if name == "hermes-decomp" else None

    monkeypatch.setattr(device_mod, "find_cli", fake_find)
    bundle = _hermes_bundle(tmp_path)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "ok", out
    assert out["output"]["decoder"] == "hermes-decomp"
    assert out["output"]["size_bytes"] > 0
    assert Path(out["output"]["decoded_js"]).read_text() == "function decoded(){}\n"
    assert log.read_text().splitlines() == [
        "decompile", str(bundle), "-o", out["output"]["decoded_js"], "--no-cache",
    ]
    assert calls == ["hermes-decomp"], "success must not probe fallback decoders"


def test_hermes_decode_clean_exit_without_output_file_is_a_failure(tmp_path, monkeypatch):
    stub = _hermes_decomp_stub(tmp_path / "stub-bin", tmp_path / "argv.log",
                               exit_code=0, write_output=False)
    monkeypatch.setattr(device_mod, "find_cli",
                        lambda name: str(stub) if name == "hermes-decomp" else None)
    bundle = _hermes_bundle(tmp_path)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error", out
    assert "hermes-decomp exit 0 but wrote no output file" in out["error"]


def test_hermes_decode_falls_back_when_hermes_decomp_fails(tmp_path, monkeypatch):
    hermes_log = tmp_path / "hermes.log"
    hbc_log = tmp_path / "hbc.log"
    bad = _hermes_decomp_stub(tmp_path / "bin-hermes", hermes_log, exit_code=1,
                              write_output=False, note="v99 boom")
    good = _write_stub(
        tmp_path / "bin-hbc" / "hbc-decompiler",
        f"printf '%s\\n' \"$@\" >> {shlex.quote(str(hbc_log))}\n"
        'printf "function from_hbc(){}\\n" > "$2"\nexit 0\n',
    )
    mapping = {"hermes-decomp": str(bad), "hbc-decompiler": str(good), "hbctool": None}
    monkeypatch.setattr(device_mod, "find_cli", lambda name: mapping.get(name))
    bundle = _hermes_bundle(tmp_path)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "ok", out
    assert out["output"]["decoder"] == "hbc-decompiler"
    assert hbc_log.read_text().splitlines() == [str(bundle), out["output"]["decoded_js"]]
    assert hermes_log.read_text().splitlines()[:1] == ["decompile"]


def test_hermes_decomp_gets_the_long_full_bundle_timeout(tmp_path, monkeypatch):
    stub = _hermes_decomp_stub(tmp_path / "stub-bin", tmp_path / "argv.log")
    seen: list[tuple[str, int | None]] = []
    real_run = device_mod.subprocess.run

    def spy(cmd, **kwargs):
        seen.append((cmd[0], kwargs.get("timeout")))
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(device_mod.subprocess, "run", spy)
    monkeypatch.setattr(device_mod, "find_cli",
                        lambda name: str(stub) if name == "hermes-decomp" else None)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(_hermes_bundle(tmp_path)), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "ok", out
    assert seen == [(str(stub), device_mod._HERMES_DECOMP_TIMEOUT)]
    assert device_mod._HERMES_DECOMP_TIMEOUT > 120


def test_hermes_decode_function_selector(tmp_path, monkeypatch):
    log = tmp_path / "argv.log"
    stub = _hermes_decomp_stub(tmp_path / "stub-bin", log)
    monkeypatch.setattr(device_mod, "find_cli",
                        lambda name: str(stub) if name == "hermes-decomp" else None)
    bundle = _hermes_bundle(tmp_path)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out"), "function": 370})
    assert out["status"] == "ok", out
    assert out["output"]["decoder"] == "hermes-decomp"
    assert out["output"]["function"] == 370
    assert out["output"]["decoded_js"].endswith("_f370_decoded.js")
    assert log.read_text().splitlines() == [
        "decompile", str(bundle), "--function", "370", "-o", out["output"]["decoded_js"], "--no-cache",
    ]


def test_hermes_decode_modules_selector(tmp_path, monkeypatch):
    log = tmp_path / "argv.log"
    stub = _hermes_decomp_stub(tmp_path / "stub-bin", log)
    monkeypatch.setattr(device_mod, "find_cli",
                        lambda name: str(stub) if name == "hermes-decomp" else None)
    bundle = _hermes_bundle(tmp_path)
    modules = "100-150,200,5"
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out"), "modules": modules})
    assert out["status"] == "ok", out
    assert out["output"]["decoder"] == "hermes-decomp"
    assert out["output"]["modules"] == modules
    assert out["output"]["decoded_js"].endswith("_modules_decoded.js")
    assert log.read_text().splitlines() == [
        "decompile", str(bundle), "--modules", modules, "-o", out["output"]["decoded_js"], "--no-cache",
    ]


@pytest.mark.parametrize("selector, fragment", [
    ({"function": -1}, "function"),
    ({"function": "abc"}, "function"),
    ({"modules": ""}, "modules"),
    ({"modules": "1, 2"}, "modules"),
    ({"function": 1, "modules": "1"}, "mutually exclusive"),
])
def test_hermes_decode_bad_selectors_refused_before_decoder(tmp_path, monkeypatch, selector, fragment):
    log = tmp_path / "argv.log"
    stub = _hermes_decomp_stub(tmp_path / "stub-bin", log)
    monkeypatch.setattr(device_mod, "find_cli",
                        lambda name: str(stub) if name == "hermes-decomp" else None)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(_hermes_bundle(tmp_path)), "output_dir": str(tmp_path / "out"), **selector})
    assert out["status"] == "error", out
    assert fragment in out["error"]
    assert not log.exists(), "the decoder must not run for an invalid selector"


def test_hermes_decode_selector_requires_hermes_decomp_and_never_falls_back(tmp_path, monkeypatch):
    fallback_log = tmp_path / "fallback.log"
    fallback = _write_stub(tmp_path / "fallback-bin" / "hbc-decompiler",
                           f"echo ran > {shlex.quote(str(fallback_log))}\nexit 1\n")
    mapping = {"hermes-decomp": None, "hbc-decompiler": str(fallback), "hbctool": None}
    monkeypatch.setattr(device_mod, "find_cli", lambda name: mapping.get(name))
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(_hermes_bundle(tmp_path)), "output_dir": str(tmp_path / "out"),
         "function": 1})
    assert out["status"] == "missing_tool", out
    assert "hermes-decomp is required" in out["error"]
    assert not fallback_log.exists(), "whole-bundle fallback must not run for a selector"


def test_hermes_decode_selector_failure_does_not_fall_back(tmp_path, monkeypatch):
    fallback_log = tmp_path / "fallback.log"
    bad = _hermes_decomp_stub(tmp_path / "bin-hermes", tmp_path / "hermes.log",
                              exit_code=1, write_output=False, note="bad selector")
    fallback = _write_stub(tmp_path / "fallback-bin" / "hbc-decompiler",
                           f"echo ran > {shlex.quote(str(fallback_log))}\nexit 1\n")
    mapping = {"hermes-decomp": str(bad), "hbc-decompiler": str(fallback), "hbctool": None}
    monkeypatch.setattr(device_mod, "find_cli", lambda name: mapping.get(name))
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(_hermes_bundle(tmp_path)), "output_dir": str(tmp_path / "out"),
         "modules": "1"})
    assert out["status"] == "error", out
    assert "could not decode the selected modules" in out["error"]
    assert "bad selector" in out["error"]
    assert not fallback_log.exists(), "whole-bundle fallback must not run after selector failure"


def test_all_three_decoders_failing_reports_each_failure(tmp_path, monkeypatch):
    hermes = _hermes_decomp_stub(tmp_path / "bin-hermes", tmp_path / "hermes.log",
                                 exit_code=1, write_output=False, note="v99 boom")
    hbc = _stub_decoder(tmp_path / "bin-fallback", "hbc-decompiler")
    hbctool = _stub_decoder(tmp_path / "bin-fallback", "hbctool")
    mapping = {"hermes-decomp": str(hermes), "hbc-decompiler": str(hbc), "hbctool": str(hbctool)}
    monkeypatch.setattr(device_mod, "find_cli", lambda name: mapping.get(name))
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(_hermes_bundle(tmp_path, 94)), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error"
    for name in ("hermes-decomp", "hbc-decompiler", "hbctool"):
        assert name in out["error"], out["error"]
    assert out["hermes_bytecode_version"] == 94
    assert "pip install" not in out["hint"], out["hint"]


# ── F-66: a plain-JS bundle is not Hermes, and the failure hint is true ─────

HERMES_MAGIC = bytes.fromhex("c6 1f bc 03 c1 03 19 1f")  # 0x1F1903C103BC1FC6, little-endian in the file


def _hermes_bundle(tmp_path: Path, version: int = 94) -> Path:
    b = tmp_path / "index.android.bundle"
    b.write_bytes(HERMES_MAGIC + version.to_bytes(4, "little") + b"\x00" * 64)
    return b


def _stub_decoder(directory: Path, name: str) -> Path:
    directory.mkdir(exist_ok=True)
    s = directory / name
    s.write_text("#!/bin/sh\necho 'cannot parse bundle' >&2\nexit 1\n")
    s.chmod(stat.S_IRWXU)
    return s


@pytest.mark.parametrize("head, want", [
    (HERMES_MAGIC + (96).to_bytes(4, "little") + b"\x00" * 8, ("hermes", 96)),
    (HERMES_MAGIC, ("hermes", None)),
    (bytes.fromhex("c3c3e7ff") + b"\x00" * 16, ("metro-hbc", None)),
    (b"var __BUNDLE_START_TIME__=this.nativePerformanceNow?nativePerformanceNow():Date.now();", ("text", None)),
    (("a" * 2047 + "é").encode()[:2048], ("text", None)),   # a character cut by the 2048-byte slice
    (b"\xc6\x1f\xbc\x03" + b"\x00" * 32, ("unknown", None)),  # the old fixture: a NUL, not text
    (b"\xff\xfe\xfd" * 100, ("unknown", None)),               # no NUL but not UTF-8
    (b"", ("unknown", None)),
])
def test_bundle_kind_reads_the_magic(head, want):
    assert DeviceHandler._bundle_kind(head) == want


def test_a_plain_javascript_bundle_is_not_sent_to_the_decoders(tmp_path, decoder_bin):
    bundle = tmp_path / "index.android.bundle"
    bundle.write_text("var a=1;\n" * 200)
    out = DeviceHandler().hermes_decode({"bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error"
    assert "not Hermes bytecode" in out["error"] and "plain text" in out["error"]
    assert "pip install" not in out["hint"], out
    assert not decoder_bin.exists(), "no decoder should have been started"
    assert not (tmp_path / "out").exists()


def test_failing_decoders_that_are_installed_are_not_told_to_install_themselves(tmp_path, monkeypatch):
    stub_dir = tmp_path / "stub-bin"
    stubs = {n: str(_stub_decoder(stub_dir, n)) for n in ("hbc-decompiler", "hbctool")}
    monkeypatch.setattr(device_mod, "find_cli", lambda name: stubs.get(name))
    out = DeviceHandler().hermes_decode({"bundle_path": str(_hermes_bundle(tmp_path, 94)),
                                         "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error" and "cannot parse bundle" in out["error"]
    assert "pip install" not in out["hint"], out["hint"]
    assert out["hermes_bytecode_version"] == 94
    assert "hermes_bytecode_version" in out["hint"]


def test_the_hint_names_only_the_decoder_that_is_missing(tmp_path, monkeypatch):
    stubs = {"hbc-decompiler": str(_stub_decoder(tmp_path / "stub-bin", "hbc-decompiler"))}
    monkeypatch.setattr(device_mod, "find_cli", lambda name: stubs.get(name))
    out = DeviceHandler().hermes_decode({"bundle_path": str(_hermes_bundle(tmp_path)),
                                         "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error"
    assert "pip install hbctool" in out["hint"] and "pip install hermes-dec" not in out["hint"], out["hint"]


def test_hermes_decode_stale_output_from_earlier_run_is_not_a_decode(tmp_path, monkeypatch):
    """A <stem>_decoded.js left by an earlier run must not turn a clean exit that wrote nothing into ok."""
    stub = _hermes_decomp_stub(tmp_path / "stub-bin", tmp_path / "argv.log",
                               exit_code=0, write_output=False)
    monkeypatch.setattr(device_mod, "find_cli",
                        lambda name: str(stub) if name == "hermes-decomp" else None)
    bundle = _hermes_bundle(tmp_path)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    stale = out_dir / f"{bundle.stem}_decoded.js"
    stale.write_text("// from an earlier run\n")
    out = DeviceHandler().hermes_decode({"bundle_path": str(bundle), "output_dir": str(out_dir)})
    assert out["status"] == "error", out
    assert "hermes-decomp exit 0 but wrote no output file" in out["error"]
    assert stale.read_text() == "// from an earlier run\n"


def test_hbc_decompiler_does_not_claim_a_file_hermes_decomp_left(tmp_path, monkeypatch):
    """hermes-decomp fails after writing part of the output; hbc-decompiler then exits 0 writing nothing: not ok."""
    bad = _hermes_decomp_stub(tmp_path / "bad-bin", tmp_path / "hermes.log", exit_code=1)
    lazy = _write_stub(tmp_path / "hbc-bin" / "hbc-decompiler", "exit 0\n")
    mapping = {"hermes-decomp": str(bad), "hbc-decompiler": str(lazy), "hbctool": None}
    monkeypatch.setattr(device_mod, "find_cli", lambda name: mapping.get(name))
    bundle = _hermes_bundle(tmp_path)
    out = DeviceHandler().hermes_decode(
        {"bundle_path": str(bundle), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error", out
    assert "hbc-decompiler exit 0" in out["error"]
