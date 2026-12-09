"""dex_extract does not answer ok when nothing it wrote is a dex (pass-6 F-95).

dexfile-cli 0.4.0 copies a bare input that is not a dex to `<name>.dex` and exits 0, so a
garbage or empty file came back as one extracted dex with `info.version: unreadable`; 0.5.0+
refuses it with `not_a_dex` (rc 3), and the guard stays harmless for older installs.
"""

from __future__ import annotations

from jar_gate import jar_gated

from android_re_mcp.handlers.dex import DexHandler
from test_dex_tools import JAR_AVAILABLE, REAL_TOOLS_DIR

REAL_JAR = jar_gated(JAR_AVAILABLE, "dexfile-cli.jar / java not available")


def _fake(monkeypatch, files):
    monkeypatch.setattr(DexHandler, "_run", staticmethod(
        lambda tool, cli_args: {"status": "ok", "tool": tool, "result": {"dex_files": files}}))


def test_only_unreadable_output_is_an_error_and_the_copy_is_removed(tmp_path, monkeypatch):
    src = tmp_path / "garbage.apk"
    src.write_bytes(b"x" * 64)
    copy = tmp_path / "out" / "garbage.apk.dex"
    copy.parent.mkdir()
    copy.write_bytes(src.read_bytes())
    _fake(monkeypatch, [{"name": copy.name, "path": str(copy),
                         "info": {"version": "unreadable", "error": "no readable dex magic found"}}])
    out = DexHandler().dex_extract({"apk_path": str(src), "output_dir": str(copy.parent)})
    assert out["status"] == "error" and out["kind"] == "not_a_dex"
    assert "no readable dex magic" in out["error"]
    assert not copy.exists() and src.exists()


def test_the_input_itself_is_never_removed(tmp_path, monkeypatch):
    src = tmp_path / "weird.dex"
    src.write_bytes(b"x" * 64)
    _fake(monkeypatch, [{"name": src.name, "path": str(src), "info": {"version": "unreadable"}}])
    out = DexHandler().dex_extract({"dex_path": str(src), "output_dir": str(tmp_path)})
    assert out["status"] == "error" and src.exists()


def test_one_readable_dex_keeps_the_result_ok(tmp_path, monkeypatch):
    files = [{"name": "classes.dex", "path": str(tmp_path / "classes.dex"), "info": {"version": "DEX035"}},
             {"name": "classes2.dex", "path": str(tmp_path / "classes2.dex"), "info": {"version": "unreadable"}}]
    _fake(monkeypatch, files)
    assert DexHandler().dex_extract({"apk_path": str(tmp_path / "a.apk")})["status"] == "ok"


def test_an_apk_without_dex_stays_ok(tmp_path, monkeypatch):
    _fake(monkeypatch, [])
    assert DexHandler().dex_extract({"apk_path": str(tmp_path / "a.apk")})["status"] == "ok"


@REAL_JAR
def test_the_pinned_jar_on_a_file_that_is_not_a_dex(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)
    src = tmp_path / "garbage.bin"
    src.write_bytes(b"not a dex at all" * 8)
    out = DexHandler().dex_extract({"dex_path": str(src), "output_dir": str(tmp_path / "out")})
    assert out["status"] == "error" and out["kind"] == "not_a_dex"
    assert not any((tmp_path / "out").glob("*.dex"))
