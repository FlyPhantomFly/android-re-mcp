"""Fixes merged from the parallel audit: zip version tampering, signer digests, any-port tools."""
import hashlib
import shutil
import subprocess
import zipfile

import pytest

from android_re_mcp import guard
from android_re_mcp.handlers import apkops, apkscan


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
