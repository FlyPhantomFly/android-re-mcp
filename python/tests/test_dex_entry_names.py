"""C6: the dex tools that write zip entries cannot be talked into writing
outside their sandbox.

Reproduced before the fix:
- dex_read_class_outline wrote a hostile APK's "classes/../../escape.dex"
  entry OUTSIDE the intended per-APK scratch subdir (a deeper ".." run
  resolves to a host-controlled path — 6 levels from the scratch dir
  reach the filesystem root);
- dex_swap accepted entry_name "../slipped.dex" and APPENDED it as a
  new zip entry in the output APK (a landmine for any extractor), and
  any entry (e.g. AndroidManifest.xml) could be overwritten with dex
  bytes via an explicit entry name.

The rule is the same one zip_update writes with
(ApkOpsHandler._entry_name_problem); dex_swap additionally requires a
.dex suffix because the tool swaps a dex entry.
"""

from __future__ import annotations

import zipfile

import pytest

from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers.dex import DexHandler

FAKE_DEX = b"dex\n035\x00" + b"\x00" * 60


@pytest.fixture
def jar_tools(tmp_path, monkeypatch):
    """tools_dir with a scratch jar marker; the outline/swap code paths
    under test here do not invoke the jar (refusals happen first)."""
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "dexfile-cli.jar").write_bytes(b"PK\x03\x04")
    monkeypatch.setattr(dex_mod, "tools_dir", lambda: tools)
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setattr(dex_mod, "data_dir", lambda: data)
    return tmp_path


def test_outline_skips_escape_entries(jar_tools):
    evil = jar_tools / "evil.apk"
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("classes/../../escape.dex", "X" * 200)
        z.writestr("classes.dex", FAKE_DEX)
    h = DexHandler()
    h.dex_read_class_outline({"apk_path": str(evil), "class_name": "com.example.X"})
    # the real classes.dex IS searched (the jar marker is not a real jar, so
    # the run errors at the CLI level) — but the escape entry must not land
    assert not (jar_tools / "data" / "outline").exists() or not any(
        p.name == "escape.dex" for p in (jar_tools / "data").rglob("escape.dex")
    ), "the escape entry must not be extracted"
    assert not (jar_tools / "escape.dex").exists(), "no write outside data"


def test_swap_refuses_dotdot_entry_name(jar_tools):
    apk = jar_tools / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"old")
    dex = jar_tools / "p.dex"
    dex.write_bytes(FAKE_DEX)
    h = DexHandler()
    r = h.dex_swap({"apk_path": str(apk), "dex_path": str(dex), "entry_name": "../slipped.dex"})
    assert r["status"] == "error"
    assert "refused" in (r["error"] or "")
    with zipfile.ZipFile(apk) as z:
        assert z.namelist() == ["classes.dex"], "the APK must be untouched"


def test_swap_refuses_non_dex_entry_name(jar_tools):
    apk = jar_tools / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"old")
    dex = jar_tools / "p.dex"
    dex.write_bytes(FAKE_DEX)
    h = DexHandler()
    r = h.dex_swap({"apk_path": str(apk), "dex_path": str(dex),
                    "entry_name": "AndroidManifest.xml"})
    assert r["status"] == "error"
    assert ".dex" in (r["error"] or "")


def test_swap_refuses_hostile_matched_entry(jar_tools):
    """The auto-match can pick a hostile name — 'classes/../evil.dex'
    matches the classes*.dex filter; the swap must refuse instead of
    writing that name."""
    apk = jar_tools / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes/../evil.dex", b"old")
    dex = jar_tools / "p.dex"
    dex.write_bytes(FAKE_DEX)
    h = DexHandler()
    r = h.dex_swap({"apk_path": str(apk), "dex_path": str(dex)})
    assert r["status"] == "error"
    assert "matched entry name is refused" in (r["error"] or "")
    with zipfile.ZipFile(apk) as z:
        assert z.namelist() == ["classes/../evil.dex"], "the APK must be untouched"


def test_swap_accepts_plain_second_dex_name(jar_tools):
    """Appending a plain 'classes2.dex' stays legal (multi-dex apps)."""
    apk = jar_tools / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", b"old")
    dex = jar_tools / "p.dex"
    dex.write_bytes(FAKE_DEX)
    out = jar_tools / "out.apk"
    h = DexHandler()
    r = h.dex_swap({"apk_path": str(apk), "dex_path": str(dex),
                    "entry_name": "classes2.dex", "output_apk": str(out)})
    assert r["status"] == "ok", r
    with zipfile.ZipFile(out) as z:
        assert sorted(z.namelist()) == ["classes.dex", "classes2.dex"]
        assert z.read("classes2.dex") == FAKE_DEX
