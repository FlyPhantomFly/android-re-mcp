"""dex_extract skips a corrupt 041 container entry and never overwrites a file it wrote.

With dexfile-cli 0.6.1 a truncated container entry failed the whole extract (invalid_dex) after earlier entries were
already written, and an entry named like a container part (`classes.dex.part0.dex`) or spelled `sub/../classes.dex`
overwrote the file it landed on with no warning. 0.6.2 skips the container with reason `invalid_dex` and gives a
colliding entry its own `.dupN` name. The container is built by the pinned jar itself (`dex_convert` to 041).
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from jar_gate import jar_gated

from android_re_mcp.handlers.dex import DexHandler
from test_dex_tools import JAR_AVAILABLE, REAL_TOOLS_DIR

REAL_JAR = jar_gated(JAR_AVAILABLE, "dexfile-cli.jar / java not available")
FLAT = Path(__file__).parent / "fixtures" / "jni_fixture.dex"


def _container(tmp_path: Path) -> bytes:
    out = tmp_path / "container.dex"
    r = DexHandler().dex_convert({"in_path": str(FLAT), "target_version": "041", "output_path": str(out)})
    assert r["status"] == "ok", r
    return out.read_bytes()


def _apk(path: Path, *entries: tuple[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return path


@REAL_JAR
def test_a_corrupt_container_entry_is_skipped_and_the_rest_extracted(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)
    container = _container(tmp_path)
    flat = FLAT.read_bytes()
    apk = _apk(tmp_path / "trunc.apk", ("classes.dex", flat), ("classes2.dex", container[: len(container) // 2]))
    out = tmp_path / "out"
    r = DexHandler().dex_extract({"apk_path": str(apk), "output_dir": str(out)})
    assert r["status"] == "ok", r
    assert r["result"]["dex_count"] == 1
    assert (out / "classes.dex").read_bytes() == flat
    assert [(s["name"], s["reason"]) for s in r["result"]["skipped"]] == [("classes2.dex", "invalid_dex")]


@REAL_JAR
def test_colliding_entries_never_overwrite_a_written_dex(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOLS_DIR", REAL_TOOLS_DIR)
    flat = FLAT.read_bytes()
    apk = _apk(tmp_path / "collide.apk",
               ("classes.dex", _container(tmp_path)),
               ("classes.dex.part0.dex", flat),
               ("x/../classes.dex.part0.dex", flat))
    out = tmp_path / "out"
    r = DexHandler().dex_extract({"apk_path": str(apk), "output_dir": str(out)})
    assert r["status"] == "ok", r
    paths = [Path(f["path"]) for f in r["result"]["dex_files"]]
    assert len(paths) == 3 and len(set(paths)) == 3, r
    assert sorted(p.name for p in out.iterdir()) == sorted(p.name for p in paths)
    written = {d["entry"]: d["written_as"] for d in r["result"]["duplicate_entry"]["entries"]}
    assert set(written) == {"classes.dex.part0.dex", "x/../classes.dex.part0.dex"}, r
    for name in written.values():
        assert (out / name).read_bytes() == flat
