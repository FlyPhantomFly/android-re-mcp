"""mitm_install_ca: staging the mitmproxy CA into the KernelSU system-CA
module is verified jar-free — adb, openssl and the boot wait are faked, so
no device, mitmdump or openssl run is needed.

Covers every catalog argument (pem_path, module_dir, serial, reboot), the
honest refusals, and the guard wiring for the new keys.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest

from android_re_mcp.guard import GuardError, validate
from android_re_mcp.handlers import device as device_mod
from android_re_mcp.handlers import network as network_mod
from android_re_mcp.handlers.network import NetworkHandler

CERT_PEM = b"-----BEGIN CERTIFICATE-----\nfake-body\n-----END CERTIFICATE-----\n"
CERT_SHA = hashlib.sha256(CERT_PEM).hexdigest()
CERT_HASH = "c8750f0d"
CERT_FILE = f"{CERT_HASH}.0"
MODULE = "/data/adb/modules/mitm-ca-system"
SCRATCH_PREFIX = "/data/local/tmp/mitm_install_ca."


class FakeDevice:
    """Dispatches on the adb argv, records every call, answers the su probes."""

    def __init__(self, *, staged=False, activated=False, module_present=True, live_sha=CERT_SHA):
        self.live_sha = live_sha
        self.calls: list[list[str]] = []
        self.staged = staged
        self.activated = activated
        self.module_present = module_present
        self.reboot_polls = 0
        self.scratch = None
        self.boot_id = "boot-1"

    def __call__(self, *args, serial=None, timeout=None):
        self.calls.append(list(args))
        head = args[0] if args else ""
        joined = " ".join(args)
        if head == "push":
            self.scratch = args[2]
            return SimpleNamespace(returncode=0, stdout="pushed", stderr="")
        if head == "reboot":
            # the module merges the store at boot — the cert becomes live
            self.activated = True
            self.boot_id = "boot-2"
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if head == "wait-for-device":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if head == "shell":
            if "cat /proc/sys/kernel/random/boot_id" in joined:
                return SimpleNamespace(returncode=0, stdout=self.boot_id + "\n", stderr="")
            if "module.prop" in joined:
                if self.module_present:
                    return SimpleNamespace(returncode=0, stdout="module.prop\n", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="No such file or directory")
            if f"sha256sum {MODULE}/certs/{CERT_FILE}" in joined:
                if self.staged:
                    out = f"{CERT_SHA}  {MODULE}/certs/{CERT_FILE}\n"
                    return SimpleNamespace(returncode=0, stdout=out, stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="No such file or directory")
            if f"sha256sum /apex/com.android.conscrypt/cacerts/{CERT_FILE}" in joined:
                if self.activated:
                    return SimpleNamespace(returncode=0, stdout=f"{self.live_sha}  /apex/.../{CERT_FILE}\n", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="No such file or directory")
            if f"sha256sum /system/etc/security/cacerts/{CERT_FILE}" in joined:
                if getattr(self, "activated_system", False):
                    return SimpleNamespace(returncode=0, stdout=f"{self.live_sha}  /system/etc/.../{CERT_FILE}\n", stderr="")
                return SimpleNamespace(returncode=1, stdout="", stderr="No such file or directory")
            if "getprop sys.boot_completed" in joined:
                self.reboot_polls += 1
                return SimpleNamespace(returncode=0, stdout="1\n", stderr="")
            if "cp " in joined and SCRATCH_PREFIX in joined:
                self.staged = True
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if "rm -f " in joined and SCRATCH_PREFIX in joined:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if "rm -f " in joined and f"{MODULE}/certs/" in joined:
                self.staged = False
                return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError(f"unexpected adb call: {joined}")


@pytest.fixture
def env(monkeypatch, tmp_path, isolated_env):
    monkeypatch.setattr(network_mod, "_check_tool", lambda name: True)
    monkeypatch.setattr(device_mod, "_check_adb", lambda: True)
    monkeypatch.setattr(network_mod.time, "sleep", lambda seconds: None)
    pem = tmp_path / "ca.pem"
    pem.write_bytes(CERT_PEM)
    return pem


@pytest.fixture
def fake_device(monkeypatch):
    def install(**kwargs):
        dev = FakeDevice(**kwargs)
        monkeypatch.setattr(device_mod, "_adb", dev)
        return dev

    return install


@pytest.fixture
def fake_openssl(monkeypatch):
    calls: list[list[str]] = []

    def run(cmd, **kwargs):
        calls.append(list(cmd))
        joined = " ".join(cmd)
        if "-subject_hash_old" in joined:
            return SimpleNamespace(returncode=0, stdout=f"{CERT_HASH}\n", stderr="")
        if "-subject" in joined:
            return SimpleNamespace(returncode=0, stdout="subject=CN=mitmproxy, O=mitmproxy\n", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="unexpected openssl call")

    monkeypatch.setattr(network_mod.subprocess, "run", run)
    return calls


# ── happy path ────────────────────────────────────────────────────────────


def test_stages_the_cert_and_verifies_the_copy(env, fake_device, fake_openssl):
    dev = fake_device()
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env), "serial": "emulator-5554"})
    assert out["status"] == "ok"
    o = out["output"]
    assert o["staged"] == f"{MODULE}/certs/{CERT_FILE}"
    assert o["sha256"] == CERT_SHA
    assert o["subject"] == "subject=CN=mitmproxy, O=mitmproxy"
    assert o["already_staged"] is False
    assert o["activated_in_apex_store"] is False
    assert o["reboot_required"] is True

    joined = [" ".join(c) for c in dev.calls]
    assert any(c.startswith(f"push {env}") and SCRATCH_PREFIX in c for c in joined), \
        "the PEM source reaches adb push"
    stage = [c for c in joined if "cp " in c and SCRATCH_PREFIX in c]
    assert stage, "the su staging command must run"
    for fragment in ("chown root:root", "chmod 644", f"{MODULE}/certs/{CERT_FILE}"):
        assert fragment in stage[0]
    assert any("rm -f " in c and SCRATCH_PREFIX in c for c in joined), \
        "scratch cleanup is a separate command, run even on failure"
    assert any("sha256sum" in c for c in joined), "the device copy must be sha256-verified"
    assert not any(c[0] == "reboot" for c in dev.calls), "no reboot without the argument"


def test_a_stale_ca_under_the_same_name_is_not_active(env, fake_device, fake_openssl):
    fake_device(activated=True, live_sha="0" * 64)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env)})
    assert out["status"] == "ok", out
    assert out["output"]["activated_in_apex_store"] is False
    assert out["output"]["reboot_required"] is True


# ── honest refusals ───────────────────────────────────────────────────────


def test_missing_default_pem_is_an_honest_error(env, fake_device, fake_openssl):
    dev = fake_device()
    out = NetworkHandler().mitm_install_ca({})
    assert out["status"] == "error"
    assert "mitm_start" in out["error"]
    assert dev.calls == [] and fake_openssl == []


def test_refuses_private_key_material(env, fake_device, fake_openssl, isolated_env):
    dev = fake_device()
    key = isolated_env / ".mitmproxy" / "mitmproxy-ca.pem"
    key.parent.mkdir(parents=True)
    key.write_bytes(CERT_PEM)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(key)})
    assert out["status"] == "error"
    assert "protected location" in out["error"]
    assert dev.calls == [] and fake_openssl == []


def test_missing_module_is_an_honest_error(env, fake_device, fake_openssl):
    dev = fake_device(module_present=False)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env)})
    assert out["status"] == "error"
    assert "FlyPhantomFly/mitm-ca-system" in out["error"]
    assert not any(c[0] == "push" for c in dev.calls)


def test_unparseable_pem_is_honest(env, fake_device, fake_openssl, monkeypatch):
    fake_device()
    monkeypatch.setattr(
        network_mod.subprocess, "run",
        lambda cmd, **k: SimpleNamespace(returncode=1, stdout="", stderr="no PEM"),
    )
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env)})
    assert out["status"] == "error"
    assert "not a parseable PEM" in out["error"]


def test_staged_copy_that_does_not_match_is_an_error(env, fake_device, monkeypatch):
    dev = fake_device()
    wrong = "0" * 64

    def run(cmd, **kwargs):
        if "-subject_hash_old" in " ".join(cmd):
            return SimpleNamespace(returncode=0, stdout=f"{CERT_HASH}\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="subject=CN=mitmproxy, O=mitmproxy\n", stderr="")

    monkeypatch.setattr(network_mod.subprocess, "run", run)

    # stage succeeds, then the on-device sha256sum reports a different cert
    def adb(*args, serial=None, timeout=None):
        joined = " ".join(args)
        if "sha256sum" in joined and CERT_FILE in joined and dev.staged:
            return SimpleNamespace(returncode=0, stdout=f"{wrong}  {MODULE}/certs/{CERT_FILE}\n", stderr="")
        return dev(*args, serial=serial, timeout=timeout)

    monkeypatch.setattr(device_mod, "_adb", adb)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env)})
    assert out["status"] == "error"
    assert "does not match the host PEM" in out["error"]


# ── idempotence ───────────────────────────────────────────────────────────


def test_already_staged_and_active_needs_no_push(env, fake_device, fake_openssl):
    dev = fake_device(staged=True, activated=True)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env)})
    assert out["status"] == "ok"
    o = out["output"]
    assert o["already_staged"] is True
    assert o["reboot_required"] is False
    assert o["activated_in_apex_store"] is True
    assert not any(c[0] == "push" for c in dev.calls)


# ── reboot path ───────────────────────────────────────────────────────────


def test_reboot_waits_for_boot_and_verifies(env, fake_device, fake_openssl):
    dev = fake_device()
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env), "reboot": True})
    assert out["status"] == "ok"
    o = out["output"]
    assert o["rebooted"] is True
    assert o["activated_in_apex_store"] is True
    assert o["reboot_required"] is False
    assert any(c[0] == "reboot" for c in dev.calls)
    assert any(c[0] == "wait-for-device" for c in dev.calls)
    assert dev.reboot_polls >= 1


def test_reboot_boot_poll_survives_a_hung_adb_shell(env, fake_device, fake_openssl, monkeypatch):
    """A hung `adb shell getprop` raises TimeoutExpired; the careful error
    messages used to be escaped by the raw exception."""
    import subprocess as _sp

    dev = fake_device()

    def adb(*args, serial=None, timeout=None):
        if args and args[0] == "shell" and "getprop sys.boot_completed" in " ".join(args):
            raise _sp.TimeoutExpired(cmd=["adb", "shell"], timeout=timeout or 30)
        return dev(*args, serial=serial, timeout=timeout)

    monkeypatch.setattr(device_mod, "_adb", adb)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env), "reboot": True})
    assert out["status"] == "error", out
    assert "did not finish booting" in out["error"], out
    assert out["output"]["reboot_required"] is True


def test_reboot_boot_poll_survives_a_hung_boot_id_read(env, fake_device, fake_openssl, monkeypatch):
    """The boot_id read after a successful getprop could hang too; it used
    to escape as a raw TimeoutExpired."""
    import subprocess as _sp

    dev = fake_device()

    def adb(*args, serial=None, timeout=None):
        joined = " ".join(args)
        if dev.boot_id == "boot-2" and "cat /proc/sys/kernel/random/boot_id" in joined:
            raise _sp.TimeoutExpired(cmd=["adb", "shell"], timeout=timeout or 30)
        return dev(*args, serial=serial, timeout=timeout)

    monkeypatch.setattr(device_mod, "_adb", adb)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env), "reboot": True})
    assert out["status"] == "error", out
    assert "did not finish booting" in out["error"], out
    assert out["output"]["reboot_required"] is True


def test_reboot_survives_a_hung_boot_id_read_before_the_reboot(env, fake_device, fake_openssl, monkeypatch):
    """Without the old boot_id the poll still waits for boot_completed."""
    import subprocess as _sp

    dev = fake_device()

    def adb(*args, serial=None, timeout=None):
        joined = " ".join(args)
        if dev.boot_id == "boot-1" and "cat /proc/sys/kernel/random/boot_id" in joined:
            raise _sp.TimeoutExpired(cmd=["adb", "shell"], timeout=timeout or 30)
        return dev(*args, serial=serial, timeout=timeout)

    monkeypatch.setattr(device_mod, "_adb", adb)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env), "reboot": True})
    assert out["status"] == "ok", out
    assert out["output"]["rebooted"] is True


def test_combined_certificate_and_private_key_is_refused(env, fake_device, fake_openssl):
    combined = env.with_name("combined.pem")
    combined.write_bytes(CERT_PEM + b"-----BEGIN PRIVATE KEY-----\nsecret\n"
                                      b"-----END PRIVATE KEY-----\n")
    dev = fake_device()
    out = NetworkHandler().mitm_install_ca({"pem_path": str(combined)})
    assert out["status"] == "error"
    assert "PRIVATE KEY" in out["error"]
    assert not any(c[0] == "push" for c in dev.calls), "no key material may be pushed"


def test_direct_call_repeats_the_module_dir_shape_rule(env, fake_device, fake_openssl):
    """The handler must be safe when called outside guard.validate."""
    out = NetworkHandler().mitm_install_ca(
        {"pem_path": str(env), "module_dir": "/x'; id; '"})
    assert out["status"] == "error"
    assert "module_dir must be an absolute device path" in out["error"]


def test_module_dir_dotdot_is_refused(env, fake_device, fake_openssl):
    out = NetworkHandler().mitm_install_ca(
        {"pem_path": str(env), "module_dir": "/data/adb/modules/../evil"})
    assert out["status"] == "error"
    assert "no .. segments" in out["error"]


def test_empty_sha256sum_output_is_a_mismatch_not_an_indexerror(env, fake_device,
                                                                 fake_openssl, monkeypatch):
    dev = fake_device()

    def empty_verify(*args, serial=None, timeout=None):  # noqa: ANN001
        joined = " ".join(args)
        if "sha256sum" in joined:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return dev(*args, serial=serial, timeout=timeout)

    monkeypatch.setattr(device_mod, "_adb", empty_verify)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(env)})
    assert out["status"] == "error"
    assert "does not match" in out["error"]


def test_non_regular_pem_is_refused(env, fake_device, fake_openssl):
    import os

    fifo = env.with_name("fifo.pem")
    os.mkfifo(fifo)
    out = NetworkHandler().mitm_install_ca({"pem_path": str(fifo)})
    assert out["status"] == "error"
    assert "not a regular file" in out["error"]


def test_scratch_pem_is_unique_and_removed(env, fake_device, fake_openssl):
    dev = fake_device()
    NetworkHandler().mitm_install_ca({"pem_path": str(env)})
    pushes = [c for c in dev.calls if c[0] == "push"]
    assert pushes and pushes[0][2].startswith(SCRATCH_PREFIX)
    joined = [" ".join(c) for c in dev.calls]
    assert any("rm -f " in c and pushes[0][2] in c for c in joined), \
        "the unique scratch PEM is removed"


# ── guard wiring for the new arguments ────────────────────────────────────


def test_guard_refuses_private_key_pem_path(isolated_env):
    key = isolated_env / ".mitmproxy" / "mitmproxy-ca.pem"
    key.parent.mkdir(parents=True)
    key.write_bytes(CERT_PEM)
    with pytest.raises(GuardError):
        validate("mitm_install_ca", {"pem_path": str(key)})


def test_guard_refuses_a_relative_module_dir():
    with pytest.raises(GuardError):
        validate("mitm_install_ca", {"module_dir": "modules/mitm-ca-system relative"})
    with pytest.raises(GuardError, match=r"\.\."):
        validate("mitm_install_ca", {"module_dir": "/data/adb/modules/../x"})


def test_guard_passes_a_normal_call(tmp_path):
    pem = tmp_path / "ca.pem"
    pem.write_bytes(CERT_PEM)
    args = validate("mitm_install_ca", {
        "pem_path": str(pem),
        "module_dir": MODULE,
        "serial": "emulator-5554",
        "reboot": False,
    })
    assert args["serial"] == "emulator-5554" and args["reboot"] is False
