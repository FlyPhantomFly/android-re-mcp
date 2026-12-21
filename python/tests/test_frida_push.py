"""Round-7 Task 10: frida_server_push ABI map, version tokens, hluda, serial.

1.10.0 mapped armeabi-v7a to a 64-bit server, matched versions by
substring (16.1.1 matched 16.1.11), pushed a stock server with
hluda: true, pushed a raw .xz, and ignored serial on every adb call —
all five reproduced before this fix. Jar-free: fake adb + fake frida
executables recording their argv.
"""

from __future__ import annotations

import lzma
import stat
from pathlib import Path

import pytest

import android_re_mcp.handlers.dynamic as dynamic_mod
from android_re_mcp.handlers.dynamic import DynamicHandler


@pytest.fixture()
def push_env(tmp_path, monkeypatch):
    """Fake adb + fake frida on PATH; a watched tools dir."""
    tools = tmp_path / "tools"
    tools.mkdir()
    argv_log = tmp_path / "argv.log"
    fake_adb = tmp_path / "adb"
    fake_adb.write_text(
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> "
        + str(argv_log) + "; done\nprintf '%s\\n' __END__ >> "
        + str(argv_log) + "\nexit 0\n")
    fake_adb.chmod(stat.S_IRWXU)
    fake_frida = tmp_path / "frida"
    fake_frida.write_text("#!/bin/sh\necho 16.1.11\n")
    fake_frida.chmod(stat.S_IRWXU)
    monkeypatch.setenv("PATH", str(tmp_path) + ":" + os_path())
    monkeypatch.setattr(dynamic_mod, "_tools_dir", lambda: tools)
    argv_log.write_text("")
    return {"tools": tools, "argv_log": argv_log}


def os_path():
    import os
    return os.environ["PATH"]


def pushed_paths(argv_log: Path) -> list[str]:
    return [line for line in argv_log.read_text().splitlines()
            if "frida-server" in line or "hluda-server" in line]


def adb_argvs(argv_log: Path) -> list[str]:
    return [line for line in argv_log.read_text().splitlines() if line != "__END__"]


def test_armeabi_v7a_maps_to_32_bit_server(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm").write_bytes(b"\x7fELF32")
    out = DynamicHandler().frida_server_push({"abi": "armeabi-v7a"})
    assert out["status"] == "ok"
    assert out["output"]["abi"] == "android-arm", "a 64-bit server was pushed"
    assert any(p.endswith("android-arm") for p in pushed_paths(env["argv_log"]))


def test_arm64_v8a_maps_to_arm64(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm64").write_bytes(b"\x7fELF64")
    out = DynamicHandler().frida_server_push({"abi": "arm64-v8a"})
    assert out["status"] == "ok"
    assert out["output"]["abi"] == "android-arm64"


def test_default_push_is_stealth_named_and_on_31337(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm64").write_bytes(b"\x7fELF")
    out = DynamicHandler().frida_server_push({"abi": "arm64"})
    assert out["status"] == "ok"
    assert out["output"]["remote_path"] == "/data/local/tmp/msgsvc"
    assert "31337" in out["output"]["start_command"]
    assert any("msgsvc" in line for line in adb_argvs(env["argv_log"]))


def test_hluda_without_a_local_binary_is_honest_about_17x(push_env):
    env = push_env
    (env["tools"].parent / "frida").write_text("#!/bin/sh\necho 17.27.1\n")
    out = DynamicHandler().frida_server_push({"abi": "arm64", "hluda": True})
    assert out["status"] == "missing_tool"
    assert "16.1.11" in out["hint"] and "source-only" in out["hint"]
    assert "hluwa/strongR" not in out["hint"]


def test_unknown_abi_is_refused_not_defaulted(push_env):
    out = DynamicHandler().frida_server_push({"abi": "mips"})
    assert out["status"] == "error"
    assert "unknown abi" in out["error"]


def test_version_matches_on_dot_separated_tokens(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm64").write_bytes(b"\x7fELF")
    out = DynamicHandler().frida_server_push({"abi": "arm64"})  # frida reports 16.1.1? no: fixture says 16.1.11
    assert out["status"] == "ok"

    fake_frida = env["tools"].parent / "frida"
    fake_frida.write_text("#!/bin/sh\necho 16.1.1\n")  # now 16.1.1: 16.1.11 must NOT match
    out = DynamicHandler().frida_server_push({"abi": "arm64"})
    assert out["status"] == "missing_tool", "the 16.1.11 binary matched the 16.1.1 request"


def test_hluda_flag_selects_the_hluda_file(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm64").write_bytes(b"\x7fELF-stock")
    (env["tools"] / "hluda-server-16.1.11-android-arm64").write_bytes(b"\x7fELF-hluda")
    out = DynamicHandler().frida_server_push({"abi": "arm64", "hluda": True})
    assert out["status"] == "ok"
    pushed = pushed_paths(env["argv_log"])
    assert any("hluda-server" in p for p in pushed), f"a stock server was pushed: {pushed}"
    assert not any(p.endswith("/frida-server-16.1.11-android-arm64") for p in pushed)


def test_xz_file_is_decompressed_before_push(push_env):
    env = push_env
    with lzma.open(env["tools"] / "frida-server-16.1.11-android-arm64.xz", "wb") as f:
        f.write(b"\x7fELF-extracted")
    out = DynamicHandler().frida_server_push({"abi": "arm64"})
    assert out["status"] == "ok"
    pushed = pushed_paths(env["argv_log"])
    assert pushed and not pushed[0].endswith(".xz"), "the compressed file was pushed"
    assert out["output"]["decompressed"]


def test_corrupt_xz_refused_with_clear_message(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm64.xz").write_bytes(b"not-lzma")
    out = DynamicHandler().frida_server_push({"abi": "arm64"})
    assert out["status"] == "error"
    assert "decompress" in out["error"]


def test_serial_reaches_every_adb_call(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm64").write_bytes(b"\x7fELF")
    out = DynamicHandler().frida_server_push({"abi": "arm64", "serial": "emulator-5554"})
    assert out["status"] == "ok"
    argv = adb_argvs(env["argv_log"])
    assert argv[:2] == ["-s", "emulator-5554"], f"serial ignored: {argv}"
    assert "shell" in argv, "the chmod call is missing"


# ── F-11: the start command binds 127.0.0.1, not all interfaces ───────────

def test_start_command_binds_loopback_only(push_env):
    env = push_env
    (env["tools"] / "frida-server-16.1.11-android-arm64").write_bytes(b"\x7fELF")
    out = DynamicHandler().frida_server_push({"abi": "arm64"})
    assert out["status"] == "ok"
    cmd = out["output"]["start_command"]
    assert "-l 127.0.0.1:31337" in cmd
    assert "0.0.0.0" not in cmd, "an all-interfaces frida-server bind was suggested"
    assert out["output"]["adb_forward"] == "adb forward tcp:31337 tcp:31337"
    assert out["output"]["host_endpoint"] == "127.0.0.1:31337"


def test_hluda_start_command_binds_loopback_only(push_env):
    env = push_env
    (env["tools"] / "hluda-server-16.1.11-android-arm64").write_bytes(b"\x7fELF")
    out = DynamicHandler().frida_server_push({"abi": "arm64", "hluda": True})
    assert out["status"] == "ok"
    cmd = out["output"]["start_command"]
    assert "-l 127.0.0.1:27043" in cmd
    assert "0.0.0.0" not in cmd


def test_the_returned_commands_name_the_device(push_env):
    (push_env["tools"] / "frida-server-16.1.11-android-arm64").write_bytes(b"\x7fELF64")
    out = DynamicHandler().frida_server_push({"abi": "arm64", "serial": "dev1"})["output"]
    assert out["start_command"].startswith("adb -s dev1 shell ")
    assert out["adb_forward"].startswith("adb -s dev1 forward ")
