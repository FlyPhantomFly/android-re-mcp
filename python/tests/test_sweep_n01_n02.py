"""Sweep findings (2026-12-03 fix run): same bug classes the review found.

- N-01: rasp_identify gated apkid through find_cli but still invoked the
  bare name — under the restricted-PATH MCP-client launch the gate said
  "available" and the subprocess failed with FileNotFoundError (F-06
  class left in one call site).
- N-02: _openssl_cert_details ignored openssl's exit code — a failed
  openssl produced an all-None cert detail dict reading as fact.
"""

import stat

import pytest

from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers import rasp as rasp_mod
from android_re_mcp.handlers.apkops import ApkOpsHandler


def test_rasp_identify_invokes_the_resolved_apkid_path(tmp_path, monkeypatch):
    """The apkid gate and the invocation must agree (F-06 parity)."""
    log = tmp_path / "argv.log"
    stub = tmp_path / "stub-bin" / "apkid"
    stub.parent.mkdir()
    stub.write_text(f"""#!/bin/sh
printf '%s\\n' "$@" >> {log}
exit 0
""")
    stub.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", str(stub.parent))

    # a real zip with a manifest (the RASP handler opens it before apkid)
    import zipfile
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", '<manifest package="com.example.app"/>')

    rasp_mod.RaspHandler().rasp_identify({"apk_path": str(apk)})
    # the stub's "$@" holds only the user args (the executable path is $0),
    # so the observable is that the resolved-path invocation RAN at all:
    # with the old bare-name invocation under this restricted PATH the
    # subprocess died with FileNotFoundError and nothing was logged
    argv = log.read_text().splitlines()
    assert argv == [str(apk)], \
        f"apkid was not invoked through the resolved path: {argv}"


def test_openssl_failure_names_the_error(tmp_path):
    """A failing openssl is an error dict, not silent None fields."""
    h = ApkOpsHandler()
    openssl = find_cli("openssl") or shutil_which()
    if not openssl:
        pytest.skip("openssl not installed")
    result = h._openssl_cert_details(openssl, b"this is not a PKCS7 blob")
    assert "error" in result, result


def shutil_which():
    import shutil
    return shutil.which("openssl")
