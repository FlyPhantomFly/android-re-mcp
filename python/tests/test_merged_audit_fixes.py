"""Fixes merged from the parallel audit: zip version tampering, signer digests, any-port tools."""
import hashlib
import shutil
import subprocess
import zipfile

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import apkops, apkscan, dex, dynamic, flutter, patcher, static


def _tampered_version(path):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("a.txt", "hi")
    data = bytearray(path.read_bytes())
    data[data.find(b"PK\x01\x02") + 6] = 99  # "version needed to extract" 9.9
    path.write_bytes(data)
    return path


def test_tampered_zip_version_is_a_bad_zip_not_a_crash(tmp_path):
    apk = _tampered_version(tmp_path / "a.apk")
    with pytest.raises(zipfile.BadZipFile):
        apkscan.open_apk(apk)
    guard.refuse_bundle(str(apk), "apk_path")


@pytest.mark.parametrize("tool", ["adb_switch_transport", "traffic_diagnose"])
def test_tools_that_check_their_own_port_take_a_low_one(tool, monkeypatch):
    monkeypatch.setenv("ANDROID_RE_MCP_TOOL_GROUPS", "device-extra")
    args = {"port": 443, "to": "wifi"}
    assert guard.validate(tool, args)["port"] == 443


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not installed")
def test_signer_digest_and_serial_describe_the_certificate(tmp_path):
    def run(*args):
        return subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path).stdout

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k.pem", "-out", "c.pem",
        "-subj", "/CN=t", "-days", "1", "-set_serial", "4096")
    der = run("x509", "-in", "c.pem", "-outform", "DER")
    block = run("crl2pkcs7", "-nocrl", "-certfile", "c.pem", "-outform", "DER")
    out = apkops.ApkOpsHandler._openssl_cert_details(shutil.which("openssl"), block)
    assert hashlib.sha256(der).hexdigest() in out.values(), out
    assert out["serial_hex"] == "1000", out


# ── the parallel audit's unverified suspects ─────────────────────────────


@pytest.mark.parametrize("abi, other", [("armeabi-v7a", "arm64"), ("x86", "x86_64")])
def test_gadget_lookup_does_not_take_the_longer_abi(tmp_path, monkeypatch, abi, other):
    arch = {"armeabi-v7a": "arm", "x86": "x86"}[abi]
    (tmp_path / f"frida-gadget-17.0.0-android-{other}.so").write_bytes(b"x")
    monkeypatch.setattr(patcher, "_gadgets_dir", lambda: tmp_path)
    assert patcher.PatcherHandler()._find_gadget("", abi) is None
    (tmp_path / f"frida-gadget-17.0.0-android-{arch}.so").write_bytes(b"x")
    assert patcher.PatcherHandler()._find_gadget("", abi).name.endswith(f"android-{arch}.so")


def test_server_push_does_not_take_the_longer_abi(tmp_path, monkeypatch):
    (tmp_path / "frida-server-17.0.0-android-arm64").write_bytes(b"x")
    monkeypatch.setattr(dynamic, "_tools_dir", lambda: tmp_path)
    monkeypatch.setattr(dynamic, "find_adb", lambda: "adb")
    monkeypatch.setattr(dynamic, "find_cli", lambda name: "frida")
    monkeypatch.setattr(dynamic.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "17.0.0\n", ""))
    out = dynamic.DynamicHandler().frida_server_push({"abi": "arm"})
    assert out["status"] == "missing_tool", out


def test_broken_json_from_the_jar_is_an_error(tmp_path, monkeypatch):
    handler = dex.DexHandler()
    monkeypatch.setattr(handler, "_require", lambda tool: ("x.jar", "java"))
    monkeypatch.setattr(dex.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, '{"classes": [', ""))
    out = handler._run("dex_info", ["info", "a.dex"])
    assert out["status"] == "error", out


def test_resource_xref_finds_an_unpadded_framework_id(tmp_path):
    (tmp_path / "A.smali").write_text("    const v0, 0x1080000\n    const v1, 0x10800001\n")
    out = apkops.ApkOpsHandler().resource_xref({"resource_id": "0x01080000", "smali_dir": str(tmp_path)})
    assert out["output"]["total"] == 1, out


def test_overwriting_the_input_by_output_path_keeps_a_backup(tmp_path):
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("classes.dex", "old")
    original = apk.read_bytes()
    new = tmp_path / "classes.dex"
    new.write_bytes(b"dex\n035\x00new")
    out = dex.DexHandler().dex_swap({"apk_path": str(apk), "dex_path": str(new), "output_apk": str(apk)})
    assert out["status"] == "ok", out
    assert (tmp_path / "a.apk.bak").read_bytes() == original
    (tmp_path / "a.apk.bak").unlink()
    swapped = apk.read_bytes()
    out = apkops.ApkOpsHandler().zip_update(
        {"zip_path": str(apk), "output_apk": str(apk), "ops": [{"op": "add", "entry_path": "x", "content": "x"}]})
    assert out["status"] == "ok", out
    assert (tmp_path / "a.apk.bak").read_bytes() == swapped


def test_an_unreadable_libflutter_is_not_reported_as_missing(tmp_path):
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("lib/arm64-v8a/libflutter.so", b"A" * 64)
    data = bytearray(apk.read_bytes())
    data[data.find(b"A" * 64)] ^= 1  # bad CRC
    apk.write_bytes(data)
    out = flutter.FlutterHandler().flutter_version({"apk_path": str(apk)})
    assert out["status"] == "error" and "corrupt" in out["error"], out


def test_a_non_string_abi_is_refused():
    with pytest.raises(guard.GuardError):
        guard.validate("il2cpp_dump", {"abi": ["arm64"]})


def test_secret_scan_of_a_clean_apk_is_not_an_error(tmp_path, monkeypatch):
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK")
    monkeypatch.setattr(static, "_find_cli", lambda name: name)
    # what real apkleaks 2.6.3 prints after its banner for a readable APK with no matches (it also
    # removes -o): a zip holding only assets/a.txt
    said = ("\x1b[0m\nINFO  - loading ...\nWARN  - No classes to decompile; decoding resources only\n"
            "INFO  - processing ...\nINFO  - progress: 0 of 1 (0%)\n" + " " * 61 + "\nINFO  - done\n"
            "\x1b[94m** Decompiling APK...\n\x1b[0m\x1b[94m\n** Scanning against ''\n\x1b[0m\x1b[93m\n"
            "** Done with nothing. \u00af\\_(\u30c4)_/\u00af\n\x1b[0m")
    monkeypatch.setattr(static.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, said, ""))
    out = static.StaticHandler().apk_scan_secrets({"apk_path": str(apk)})
    assert out["status"] == "ok" and out["output"]["findings"]["results"] == [], out
