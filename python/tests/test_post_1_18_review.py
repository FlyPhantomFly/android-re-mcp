"""Regressions found by the full review after 1.18.0."""

from __future__ import annotations

import json
import struct
import subprocess
import types
import zipfile
from pathlib import Path

import pytest

from android_re_mcp.handlers import apkdiff, framework_strings, patcher, signing, sweep, uitree
from android_re_mcp.handlers import native as native_mod
from android_re_mcp.handlers import static as static_mod
from android_re_mcp.handlers.apkops import ApkOpsHandler
from android_re_mcp.handlers.mapping import parse_mapping
from android_re_mcp.handlers.sosec import _elf_sections, _va_of_offset

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("payload", [10, 3_000_000])
def test_zip_test_counts_bytes_after_the_archive(tmp_path, payload):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("a.bin", b"\x01" * payload)
    assert ApkOpsHandler().zip_test({"zip_path": str(path)})["output"]["trailing_bytes"] == 0
    with open(path, "ab") as fh:
        fh.write(b"X" * 777)
    assert ApkOpsHandler().zip_test({"zip_path": str(path)})["output"]["trailing_bytes"] == 777


def test_indented_mapping_comments_are_not_malformed_lines():
    """R8 indents the comments that belong to a member."""
    path = FIXTURES / "r8_member_comments.txt"
    assert "\n      # {" in path.read_text()
    parsed = parse_mapping(path)
    assert (parsed.malformed_count, parsed.malformed) == (0, [])
    assert "com.example.Main" in [c.original for c in parsed.classes]


def _elf_with_bss_over_comment() -> bytes:
    """ELF64 whose .bss (NOBITS) claims the file offsets that .comment really occupies."""
    names = b"\x00.bss\x00.comment\x00.shstrtab\x00"
    comment = b"GCC: (Debian) 14"
    strtab_off = 0x40 + len(comment)
    shoff = (strtab_off + len(names) + 7) & ~7
    ehdr = bytearray(0x40)
    ehdr[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", ehdr, 0x10, 3, 183, 1)
    struct.pack_into("<Q", ehdr, 0x28, shoff)
    struct.pack_into("<HHH", ehdr, 0x3A, 0x40, 4, 3)
    head = "<IIQQQQIIQQ"
    table = bytes(0x40)
    table += struct.pack(head, 1, 8, 0x3, 0x4000, 0x40, 0x1000, 0, 0, 8, 0)
    table += struct.pack(head, 6, 1, 0x30, 0, 0x40, len(comment), 0, 0, 1, 1)
    table += struct.pack(head, 15, 3, 0, 0, strtab_off, len(names), 0, 0, 1, 0)
    body = bytes(ehdr) + comment + names
    return body + bytes(shoff - len(body)) + table


def test_bytes_outside_loaded_sections_get_no_bss_address():
    data = _elf_with_bss_over_comment()
    assert ".comment" in [s["name"] for s in _elf_sections(data)]
    assert _va_of_offset(data, data.index(b"GCC:")) is None


def test_disasm_resolves_an_at_plt_target(monkeypatch, tmp_path):
    """`puts@plt` is documented; radare2 names that stub sym.imp.puts."""
    seen = []

    def fake_run(cmd, **_kwargs):
        seen.append(cmd[cmd.index("-c") + 1])
        return subprocess.CompletedProcess(cmd, 0, "0x00001030 ff25ca2f0000 jmp qword [reloc.puts]\n", "")

    monkeypatch.setattr(native_mod, "_check", lambda _name: True)
    monkeypatch.setattr(native_mod, "find_cli", lambda name: name)
    monkeypatch.setattr(native_mod.subprocess, "run", fake_run)
    so = tmp_path / "lib.so"
    so.write_bytes(b"\x7fELF")
    out = native_mod.NativeHandler().native_disasm({"so_path": str(so), "target": "puts@plt"})
    assert out["status"] == "ok", out
    assert "@ sym.imp.puts;" in seen[0] and "@plt" not in seen[0]


def test_top_findings_counts_matches_and_not_linkfinder_or_package():
    report = json.loads((FIXTURES / "apkleaks_notesdemo.json").read_text())
    assert [r["name"] for r in report["results"]] == ["LinkFinder"]
    assert static_mod._top_findings({"secrets": {"findings": report}}) == []
    report["results"].append({"name": "Google_API_Key", "matches": ["one", "two", "three"]})
    assert static_mod._top_findings({"secrets": {"findings": report}}) == ["3 hardcoded secret(s)"]


def test_no_apkid_output_is_unknown_not_unprotected():
    assert static_mod._derive_framework({}) is None
    assert static_mod._derive_protection_tier({}) == "unknown"
    assert static_mod._derive_protection_tier({"files": []}) == "none"


def test_manifest_flags_given_as_bool_resources_are_resolved():
    pytest.importorskip("androguard")
    apk = str(FIXTURES / "manifest_resource_flags.apk")
    parsed = static_mod.StaticHandler().manifest_parse({"apk_path": apk})["output"]
    assert (parsed["debuggable"], parsed["allow_backup"]) == (True, False)
    assert parsed["exported_components"] == ["com.example.ref.A"]
    extras = sweep._manifest_extras(apk)["output"]
    assert (extras["attrs"]["debuggable"], extras["attrs"]["allowBackup"]) == (True, False)
    assert [c["name"] for c in extras["components"] if c["exported"]] == ["com.example.ref.A"]
    facts = apkdiff._manifest_facts(apk)
    assert (facts["debuggable"], facts["allow_backup"]) == (True, False)
    assert facts["exported_components"] == ["com.example.ref.A (activity)"]


def test_a_reference_that_does_not_resolve_is_unknown():
    apk = types.SimpleNamespace(get_android_resources=lambda: None)
    assert static_mod.manifest_flag(apk, "@7F010001") is None
    assert static_mod.manifest_flag(apk, None) is None
    assert static_mod.manifest_flag(apk, "true") is True


def test_a_preview_codename_is_above_every_released_sdk():
    assert static_mod.sdk_level("Baklava", 0) > 36
    assert static_mod.sdk_level(None, 24) == 24
    assert static_mod.sdk_level("34") == 34


def test_missing_programs_are_missing_tool(monkeypatch, tmp_path):
    monkeypatch.setattr(ApkOpsHandler, "_find_aapt2", staticmethod(lambda: None))
    apk = FIXTURES / "notesdemo.apk"
    assert ApkOpsHandler().resource_table_list({"apk_path": str(apk)})["status"] == "missing_tool"

    jar = tmp_path / "signer.jar"
    jar.write_bytes(b"")
    monkeypatch.setattr(signing, "signing_config_error", lambda: None)
    monkeypatch.setattr(signing, "_load_config", lambda: {"jar_path": str(jar)})

    def no_java(*_args, **_kwargs):
        raise FileNotFoundError(2, "No such file or directory", "java")

    monkeypatch.setattr(signing.subprocess, "run", no_java)
    out = signing.SigningHandler().apk_sign({"apk_path": str(apk)})
    assert out["status"] == "missing_tool" and "java" in out["error"]


def test_smali_that_is_not_utf8_is_a_clean_error(tmp_path):
    smali = tmp_path / "smali" / "com" / "x" / "A.smali"
    smali.parent.mkdir(parents=True)
    smali.write_bytes(b".class public Lcom/x/A;\n# caf\xe9\n")
    out = patcher.PatcherHandler().smali_patch(
        {"smali_dir": str(tmp_path), "class_name": "com.x.A", "search": "public", "replace": "final"})
    assert out["status"] == "error" and "UTF-8" in out["error"]


def test_a_full_class_name_does_not_match_another_package():
    node = types.SimpleNamespace(cls="com.shop.widget.Button", short_class="Button")
    assert uitree.node_matches(node, class_name="Button")
    assert uitree.node_matches(node, class_name="com.shop.widget.Button")
    assert not uitree.node_matches(node, class_name="android.widget.Button")


def test_a_decoded_file_cut_at_the_cap_is_marked_truncated(monkeypatch, tmp_path):
    monkeypatch.setattr(framework_strings, "_MAX_SOURCE_BYTES", 64)
    (tmp_path / "big.txt").write_text("x" * 100)
    out = framework_strings.FrameworkStringsHandler().framework_strings(
        {"apk_path": str(FIXTURES / "manifest_resource_flags.apk"), "decoded_dir": str(tmp_path)})["output"]
    entry = next(s for s in out["sources"] if s["source"] == "decoded:big.txt")
    assert entry["truncated"] is True and entry["bytes_scanned"] == 64


def test_proxypin_argument_check_takes_a_list_of_types():
    # JSON Schema allows "type": ["string", "null"], and ProxyPin's schema comes from the live app.
    from android_re_mcp.handlers.proxypin import _validate_arguments

    schema = {"properties": {"q": {"type": ["string", "null"]}}}
    assert _validate_arguments(schema, {"q": "x"}) is None
    assert _validate_arguments(schema, {"q": None}) is None
    assert _validate_arguments(schema, {"q": 3}) == "'q' must be string or null"


def _shell_job(half: int) -> dict:
    import threading

    return {"head": bytearray(), "tail": bytearray(), "half": half, "total": 0, "lock": threading.Lock()}


def _read_all(handler, job) -> str:
    text, offset = "", 0
    for _ in range(20):  # a cursor that stops moving would loop for ever
        chunk, start, consumed = handler._shell_serve(job, offset, 100, final=True)
        if not consumed:
            break
        text, offset = text + chunk, start + consumed
    assert offset == job["total"], f"the cursor stuck at {offset} of {job['total']}"
    return text


def test_shell_output_pages_past_a_character_split_at_the_head_end():
    # The head keeps the first `half` bytes; here the 2-byte "é" straddles its end.
    from android_re_mcp.handlers.device import DeviceHandler

    handler = DeviceHandler()
    whole = _shell_job(8)
    handler._shell_append(whole, ("a" * 7 + "é" + "bcd").encode())
    assert _read_all(handler, whole) == "aaaaaaaébcd"  # nothing dropped: the character comes back whole
    gap = _shell_job(8)
    handler._shell_append(gap, ("a" * 7 + "é" + "x" * 20).encode())
    assert _read_all(handler, gap) == "aaaaaaa\ufffd" + "x" * 8  # the dropped middle cut it


def test_secret_scan_of_a_file_apkleaks_cannot_open_is_an_error(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"garbage")
    monkeypatch.setattr(static_mod, "_find_cli", lambda name: name)
    # what real apkleaks 2.6.3 prints after its banner for that file, with exit status 0
    said = ("\x1b[0m\n\x1b[93mFile is not a zip file\n\x1b[0m\x1b[93m\n"
            "** Done with nothing. \u00af\\_(\u30c4)_/\u00af\n\x1b[0m")
    monkeypatch.setattr(static_mod.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, said, ""))
    out = static_mod.StaticHandler().apk_scan_secrets({"apk_path": str(apk)})
    assert out["status"] == "error", out
    assert out["error"] == "apkleaks could not read the APK: File is not a zip file"
