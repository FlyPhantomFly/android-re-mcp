"""zip_extract reads entries that only carry the zip encryption flag (pass-5 F-85).

F-74 taught every analysis read to ignore bit 0, as Android does, but zip_extract stayed on plain zipfile: on a
fake-encrypted copy of a real APK (Aegis 3.4.1) it extracted nothing, "1 entries failed", although zip_extract is the
tool to pull classes.dex out of a packed APK. The Java tools (apktool, dexfile-cli) refuse such an APK outright with
"invalid CEN header (encrypted entry)"; their error now carries a hint that names zip_test and zip_extract.
"""

import struct
import zipfile
from pathlib import Path

from android_re_mcp.clitools import ZIP_FLAG_HINT, zip_flag_hint
from android_re_mcp.handlers import dex as dex_mod
from android_re_mcp.handlers.apkops import ApkOpsHandler
from android_re_mcp.handlers.dex import DexHandler

FIXTURE = Path(__file__).parent / "fixtures" / "notesdemo.apk"


def _flag(data: bytes, only: str | None = None) -> bytes:
    out = bytearray(data)
    with zipfile.ZipFile(FIXTURE) as zf:
        names = [i.filename for i in zf.infolist()]
    for sig, at, name_at in ((b"PK\x01\x02", 8, 46), (b"PK\x03\x04", 6, 30)):
        i = out.find(sig)
        while i >= 0:
            name_len = struct.unpack_from("<H", out, i + (28 if sig == b"PK\x01\x02" else 26))[0]
            name = bytes(out[i + name_at:i + name_at + name_len]).decode("utf-8", "replace")
            if only is None or name == only:
                struct.pack_into("<H", out, i + at, struct.unpack_from("<H", out, i + at)[0] | 1)
            i = out.find(sig, i + 4)
    assert names
    return bytes(out)


def _extract(apk: Path, entries, out_dir: Path, **extra):
    return ApkOpsHandler().zip_extract({"apk_path": str(apk), "entries": entries, "output_dir": str(out_dir), **extra})


def test_a_flagged_entry_extracts_as_the_plain_data(tmp_path):
    flagged = tmp_path / "flagged.apk"
    flagged.write_bytes(_flag(FIXTURE.read_bytes()))
    out = _extract(flagged, ["classes.dex", "AndroidManifest.xml"], tmp_path / "out")["output"]
    assert out["extracted"] == 2, out
    assert all(r["encryption_flag"] for r in out["results"])
    with zipfile.ZipFile(FIXTURE) as zf:
        assert (tmp_path / "out" / "classes.dex").read_bytes() == zf.read("classes.dex")


def test_an_entry_that_does_not_read_as_plain_is_reported_and_the_batch_goes_on(tmp_path):
    # a deflated entry whose data is not deflate (what a really encrypted one looks like), next to a good one
    apk = tmp_path / "enc.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("assets/secret.bin", b"A" * 4096)
        zf.writestr("assets/plain.txt", b"hello")
    data = bytearray(_flag(apk.read_bytes()))
    with zipfile.ZipFile(apk) as zf:
        info = zf.getinfo("assets/secret.bin")
    name_len, extra_len = struct.unpack_from("<HH", data, info.header_offset + 26)
    start = info.header_offset + 30 + name_len + extra_len
    data[start:start + info.compress_size] = bytes((b * 7 + 13) & 0xFF for b in range(info.compress_size))
    apk.write_bytes(bytes(data))
    out = _extract(apk, ["assets/secret.bin", "assets/plain.txt"], tmp_path / "out")["output"]
    bad, good = out["results"]
    assert bad["ok"] is False and "encryption flag" in bad["error"]
    assert not (tmp_path / "out" / "assets" / "secret.bin").exists(), "no half-written file is left"
    assert good["ok"] is True and (tmp_path / "out" / "assets" / "plain.txt").read_bytes() == b"hello"


def test_a_file_the_tool_never_started_writing_is_not_removed(tmp_path):
    apk = tmp_path / "badhdr.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/a.txt", b"new")
    data = bytearray(apk.read_bytes())
    data[0:4] = b"XX\x03\x04"  # the local header no longer reads: z.open fails before the target is opened
    apk.write_bytes(bytes(data))
    target = tmp_path / "out" / "assets" / "a.txt"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"keep me")
    out = _extract(apk, ["assets/a.txt"], tmp_path / "out", overwrite=True)["output"]
    assert out["results"][0]["ok"] is False
    assert target.read_bytes() == b"keep me"


def test_the_java_refusal_gets_the_hint():
    assert zip_flag_hint("java.util.zip.ZipException: invalid CEN header (encrypted entry)") == ZIP_FLAG_HINT
    assert zip_flag_hint("some other failure") is None
    assert "zip_extract" in ZIP_FLAG_HINT and "zip_test" in ZIP_FLAG_HINT


def test_dex_extract_on_a_flagged_apk_carries_the_hint(monkeypatch):
    class Refused:
        returncode = 2
        stdout = '{"ok": false, "kind": "usage", "error": "cannot read zip \'/x/a.apk\': invalid CEN header (encrypted entry)"}'
        stderr = ""

    monkeypatch.setattr(dex_mod.subprocess, "run", lambda *a, **k: Refused())
    monkeypatch.setattr(DexHandler, "_require", staticmethod(lambda tool: ("/fake/dexfile-cli.jar", "/fake/java")))
    monkeypatch.setattr(DexHandler, "_detect_utf8_locale", lambda self: None)
    out = DexHandler()._run("dex_extract", ["extract", "/x/a.apk"])
    assert out["status"] == "error" and out["hint"] == ZIP_FLAG_HINT
