"""dex_repair, dex_coverage, dex_recover and dex_xrefs reflections (dexfile-cli 0.9.0+).

The version gate, the output paths and the answer shaping run without a jar, on answers the
0.10.0 jar printed for the recovery_* fixtures; the rest runs the pinned jar on those fixtures.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers.dex import DexHandler, jar_version
from android_re_mcp.paths import tools_dir as _tools_dir_fn
from jar_gate import jar_gated

FIXTURES = Path(__file__).parent / "fixtures"
_REAL_TOOLS_DIR = _tools_dir_fn()  # captured before the isolated HOME fixture
_HAS_0_9 = jar_version(_REAL_TOOLS_DIR / "dexfile-cli.jar") >= dex_mod.RECOVERY and shutil.which("java")
needs_0_9 = jar_gated(_HAS_0_9, "needs a dexfile-cli build of 0.9.0 or newer")

# what dexfile-cli 0.10.0 printed (build_recovery_fixtures.sh's inputs)
_REPAIR_UNREADABLE = json.loads(
    '{"input":"stale.dex","output":"stale.repaired.dex","version":"DEX035","before":{"file_size":784,'
    '"header_size":112,"checksum":"6f8f55d2","signature":"47aa81fd5b383033e9be593787992d550f22f179",'
    '"endian_tag":"12345678"},"after":{"file_size":784,"header_size":112,"checksum":"4669568d",'
    '"signature":"f9bfbbd6d2370dcdfb2466df52b33a2140752706","endian_tag":"12345678"},'
    '"changed":["checksum","signature"],"reads_back":false,"read_error":"flat DEX035 magic found but no '
    'API interpretation reads it (tried [34, 28, 21, 19, 1]); last error at api 1: Failed to read '
    'class_defs item 0: Implementation is null \\u2014 a method that should have code has none; coverage '
    'lists them","warnings":["only the header fields were checked: the payload, map_off and data_size are '
    'as they were, and a dump that is cut short stays cut short"]}')
_COVERAGE_CAPPED = json.loads(
    '{"input":"stripped.dex","dexes_scanned":1,"methods":4,"native":0,"abstract":0,"present":2,"missing":2,'
    '"zeroed":0,"malformed":0,"concrete":4,"recovery_rate":0.5,"without_code":[{"class":"fixture.Reflect",'
    '"method":"sum","descriptor":"(II)I","method_index":2,"state":"missing"}],"without_code_total":2,'
    '"truncated":true}')
_RECOVER_CAPPED = json.loads(
    '{"base":"s3r.dex","restored":"s1r.dex","version":"DEX035","without_code_before":3,"recovered":2,'
    '"still_without_code":1,"recovered_methods":[{"class":"fixture.Reflect","method":"load",'
    '"descriptor":"()Ljava/lang/Class;","state":"missing"}],"unrecovered_methods":[{"class":"fixture.Reflect",'
    '"method":"sum","descriptor":"(II)I","state":"missing","reason":"missing in the restored dex too"}],'
    '"truncated":true,"written":true,"output":"r2.dex","coverage":{"methods":4,"native":0,"abstract":0,'
    '"present":3,"missing":1,"zeroed":0,"malformed":0,"concrete":4,"recovery_rate":0.75},"warning":"1 methods '
    'still have no code: ART refuses to load a dex with such a method, and the other commands refuse to read '
    'it. Run recover again on this output with another dump"}')


def _jar(directory, version):
    directory.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(directory / "dexfile-cli.jar", "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        z.writestr(dex_mod._VERSION_FILE, f"version={version}\ndexfile=v1.8.0\n")
    return directory


@pytest.fixture
def jar(tmp_path, monkeypatch):
    """Install a stand-in jar of a version; record each argv and answer with *answer*."""
    calls = []

    def install(version, answer=None):
        monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(_jar(tmp_path / "tools", version)))
        monkeypatch.setattr(dex_mod, "find_cli", lambda name: "/usr/bin/java")
        monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: "C.UTF-8")

        def run(argv, **kwargs):
            calls.append(argv[3:])
            return subprocess.CompletedProcess(argv, 0, json.dumps(answer or {}), "")
        monkeypatch.setattr(dex_mod.subprocess, "run", run)
        return calls
    return install


@pytest.fixture
def dexes(tmp_path):
    a, b = tmp_path / "a.dex", tmp_path / "b.dex"
    a.write_bytes(b"dex\n035\0")
    b.write_bytes(b"dex\n035\0b")
    return str(a), str(b)


@pytest.mark.parametrize("tool, args", [
    ("dex_repair", {}), ("dex_coverage", {}), ("dex_xrefs", {"reflections": True}),
    ("dex_recover", {"restored_path": "B"}),
])
def test_a_0_8_jar_is_named_and_not_run(jar, dexes, tool, args):
    calls = jar("0.8.4")
    args = {k: (dexes[1] if v == "B" else v) for k, v in args.items()}
    result = getattr(DexHandler(), tool)({"dex_path": dexes[0], **args})
    assert result["status"] == "missing_tool"
    assert "0.9.0" in result["error"] and "0.8.4" in result["error"]
    assert calls == []


def test_repair_writes_beside_the_input_by_default(jar, dexes):
    calls = jar("0.10.0", {"reads_back": True, "changed": ["checksum"]})
    result = DexHandler().dex_repair({"dex_path": dexes[0]})
    assert result["status"] == "ok"
    assert calls[0] == ["repair", dexes[0], "--out", str(Path(dexes[0]).with_name("a.repaired.dex"))]
    assert "next_step" not in result["result"]


def test_repair_never_writes_over_its_input(jar, dexes):
    calls = jar("0.10.0")
    result = DexHandler().dex_repair({"dex_path": dexes[0], "output_path": dexes[0]})
    assert result["status"] == "error" and "is an input" in result["error"]
    assert calls == []


def test_a_repaired_dex_that_still_does_not_read_points_at_coverage_and_recover(jar, dexes):
    jar("0.10.0", _REPAIR_UNREADABLE)
    out = DexHandler().dex_repair({"dex_path": dexes[0]})["result"]
    assert out["reads_back"] is False
    assert "dex_coverage" in out["next_step"] and "dex_recover" in out["next_step"]


def test_coverage_says_how_many_rows_the_limit_left_out(jar, dexes):
    calls = jar("0.10.0", _COVERAGE_CAPPED)
    out = DexHandler().dex_coverage({"dex_path": dexes[0], "limit": 1})["result"]
    assert calls[0][:2] == ["coverage", dexes[0]] and calls[0][-2:] == ["--limit", "1"]
    assert out["hint"].startswith("1 more omitted")


def test_coverage_takes_one_input(jar, dexes):
    jar("0.10.0")
    result = DexHandler().dex_coverage({"dex_path": dexes[0], "apk_path": dexes[1]})
    assert result["status"] == "error" and "one of them" in result["error"]


def test_recover_argv_and_default_output(jar, dexes):
    calls = jar("0.10.0", {"recovered": 0, "still_without_code": 0, "truncated": False})
    DexHandler().dex_recover({"dex_path": dexes[0], "restored_path": dexes[1], "api": 28})
    assert calls[0] == ["recover", dexes[0], dexes[1], "--out", str(Path(dexes[0]).with_name("a.recovered.dex")),
                        "--api", "28", "--limit", "100"]


@pytest.mark.parametrize("which", ["dex_path", "restored_path"])
def test_recover_never_writes_over_an_input(jar, dexes, which):
    calls = jar("0.10.0")
    target = dexes[0] if which == "dex_path" else dexes[1]
    result = DexHandler().dex_recover({"dex_path": dexes[0], "restored_path": dexes[1], "output_path": target})
    assert result["status"] == "error" and "is an input" in result["error"]
    assert calls == []


def test_recover_refuses_the_same_file_twice_and_a_missing_input(jar, dexes):
    calls = jar("0.10.0")
    same = DexHandler().dex_recover({"dex_path": dexes[0], "restored_path": dexes[0]})
    missing = DexHandler().dex_recover({"dex_path": dexes[0]})
    assert same["status"] == "error" and "same file" in same["error"]
    assert missing["status"] == "error" and "restored_path" in missing["error"]
    assert calls == []


def test_recover_names_both_counts_when_the_lists_are_capped(jar, dexes):
    jar("0.10.0", _RECOVER_CAPPED)
    out = DexHandler().dex_recover({"dex_path": dexes[0], "restored_path": dexes[1], "limit": 1})["result"]
    assert "2 recovered" in out["hint"] and "1 still without code" in out["hint"]
    assert out["warning"].startswith("1 methods still have no code")


def test_reflections_is_its_own_mode(jar, dexes):
    calls = jar("0.10.0", {"total": 0, "shown": 0, "truncated": False, "calls": [], "targets": []})
    bad = DexHandler().dex_xrefs({"dex_path": dexes[0], "reflections": True, "class_name": "a.B"})
    good = DexHandler().dex_xrefs({"dex_path": dexes[0], "reflections": True, "limit": 5})
    assert bad["status"] == "error" and "reflections does not go with" in bad["error"]
    assert good["status"] == "ok"
    assert calls == [["xrefs", dexes[0], "--limit", "5", "--reflections"]]


def test_restored_path_is_a_guarded_path():
    with pytest.raises(guard.GuardError):
        guard.validate("dex_recover", {"dex_path": "/tmp/a.dex", "restored_path": str(Path.home() / ".ssh" / "id_rsa")})


@pytest.mark.parametrize("tool", ["dex_repair", "dex_recover"])
def test_the_written_file_must_be_a_dex(tool, tmp_path):
    with pytest.raises(guard.GuardError):
        guard.validate(tool, {"dex_path": str(tmp_path / "a.dex"), "restored_path": str(tmp_path / "b.dex"),
                              "output_path": str(tmp_path / "out.sh")})


# ── the pinned jar on the recovery_* fixtures ─────────────────────────────


@pytest.fixture
def real_tools(monkeypatch, tmp_path):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", str(_REAL_TOOLS_DIR))
    for name in ("recovery_full.dex", "recovery_stripped.dex", "recovery_badsum.dex"):
        shutil.copy(FIXTURES / name, tmp_path / name)
    return tmp_path


@needs_0_9
def test_repair_mends_a_stale_checksum_and_nothing_else(real_tools):
    bad = str(real_tools / "recovery_badsum.dex")
    report = DexHandler().dex_validate({"dex_path": bad})["result"]
    assert report["ok"] is True and report["header"]["ok"] is False
    assert [m["field"] for m in report["header"]["mismatches"]] == ["checksum"]
    out = DexHandler().dex_repair({"dex_path": bad})["result"]
    assert out["changed"] == ["checksum"] and out["reads_back"] is True
    assert (real_tools / "recovery_badsum.repaired.dex").read_bytes() == (FIXTURES / "recovery_full.dex").read_bytes()


@needs_0_9
def test_coverage_and_recover_on_a_stripped_dump(real_tools):
    stripped, full = str(real_tools / "recovery_stripped.dex"), str(real_tools / "recovery_full.dex")
    cov = DexHandler().dex_coverage({"dex_path": stripped})["result"]
    assert (cov["present"], cov["missing"], cov["recovery_rate"]) == (2, 2, 0.5)
    assert sorted(m["method"] for m in cov["without_code"]) == ["sum", "twice"]
    rec = DexHandler().dex_recover({"dex_path": stripped, "restored_path": full})["result"]
    assert rec["recovered"] == 2 and rec["still_without_code"] == 0
    assert (real_tools / "recovery_stripped.recovered.dex").read_bytes() == (FIXTURES / "recovery_full.dex").read_bytes()


@needs_0_9
def test_reflections_names_the_class_loaded_by_name(real_tools):
    out = DexHandler().dex_xrefs({"dex_path": str(real_tools / "recovery_full.dex"), "reflections": True})["result"]
    assert out["targets"] == ["fixture.Hidden"]
    assert out["calls"][0]["method"] == "load()Ljava/lang/Class;"
