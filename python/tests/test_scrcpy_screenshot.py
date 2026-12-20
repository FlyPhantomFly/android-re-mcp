"""Hermetic tests for scrcpy_screenshot (WP4): signature search, IHDR
validation, display selection, atomic write.

A fake adb answers `exec-out screencap` with caller-chosen stdout bytes;
no device needed.
"""

from __future__ import annotations

import os
import stat
import struct
import zlib

import pytest

from android_re_mcp.handlers import device as device_mod


def make_png(width: int = 4, height: int = 3) -> bytes:
    """A minimal valid PNG (1x1-ish IHDR + tiny IDAT)."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">II5B", width, height, 8, 2, 0, 0, 0)
    chunk = b"IHDR" + ihdr
    ihdr_chunk = struct.pack(">I", len(ihdr)) + chunk + struct.pack(
        ">I", zlib.crc32(chunk) & 0xFFFFFFFF
    )
    idat_data = zlib.compress(b"\x00" * (width * 3) * height)
    body = b"IDAT" + idat_data
    idat_chunk = struct.pack(">I", len(idat_data)) + body + struct.pack(
        ">I", zlib.crc32(body) & 0xFFFFFFFF
    )
    return signature + ihdr_chunk + idat_chunk


@pytest.fixture()
def fake_adb_capture(monkeypatch, tmp_path):
    """Install a fake adb answering `screencap` with given stdout bytes."""

    def install(stdout: bytes = b"", extra_commands: dict[str, bytes] | None = None,
                warn_prefix: bytes = b"") -> str:
        bin_dir = tmp_path / f"bin-{len(list(tmp_path.iterdir()))}"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        extra = extra_commands or {}
        script = "#!/bin/sh\n"
        script += f'printf \'%s\\n\' "$*" >> {tmp_path}/argv.log\n'
        for pattern in extra:
            safe = pattern.replace('"', '\\"')
            script += (
                f'if printf \'%s\' "$*" | grep -qF "{safe}"; then '
                f"cat {bin_dir}/extra-{abs(hash(pattern)) % 99999}.bin; exit 0; fi\n"
            )
        # Binary stdout comes from files written with write_bytes; the shell
        # script (ASCII) just cats them.
        for pattern, payload in extra.items():
            (bin_dir / f"extra-{abs(hash(pattern)) % 99999}.bin").write_bytes(payload)
        (bin_dir / "payload.bin").write_bytes(warn_prefix + stdout)
        script += f"cat {bin_dir}/payload.bin\n"
        script += "exit 0\n"
        adb.write_text(script)
        adb.chmod(adb.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
        return str(bin_dir / "adb")

    return install


def test_screenshot_slices_a_warning_prefixed_png(fake_adb_capture, tmp_path):
    png = make_png()
    fake_adb_capture(png, warn_prefix=b"[Warning] Multiple displays were found ...\n")
    out_path = tmp_path / "shot.png"
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(out_path)},
    )
    assert result["status"] == "ok", result
    assert out_path.read_bytes() == png
    assert result["output"]["size_bytes"] == len(png)


def test_screenshot_garbage_is_a_structured_error(fake_adb_capture, tmp_path):
    fake_adb_capture(b"not a png at all")
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(tmp_path / "x.png")},
    )
    assert result["status"] == "error"
    assert "not a valid PNG" in result["error"]


def test_screenshot_bad_ihdr_is_rejected(fake_adb_capture, tmp_path):
    png = bytearray(make_png())
    png[16:20] = (0).to_bytes(4, "big")  # width 0
    fake_adb_capture(bytes(png))
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(tmp_path / "x.png")},
    )
    assert result["status"] == "error"
    assert "invalid header" in result["error"]


def test_screenshot_writes_atomically_with_owner_only_partial(
    fake_adb_capture, tmp_path,
):
    """No partial file survives a successful write; the target is complete."""
    png = make_png()
    fake_adb_capture(png)
    out_path = tmp_path / "sub" / "shot.png"
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(out_path)},
    )
    assert result["status"] == "ok"
    assert out_path.read_bytes() == png
    siblings = list(out_path.parent.iterdir())
    assert siblings == [out_path], f"partial files left behind: {siblings}"
    if os.name != "nt":
        assert (out_path.stat().st_mode & 0o777) == 0o600


def test_display_id_is_passed_to_screencap(fake_adb_capture, tmp_path):
    png = make_png()
    fake_adb_capture(png)
    out_path = tmp_path / "shot.png"
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(out_path), "display_id": 2},
    )
    assert result["status"] == "ok", result
    assert result["output"]["display_note"] == "capturing display 2 (-d)"
    argv = (tmp_path / "argv.log").read_text()
    assert "screencap -d 2 -p" in argv


def test_display_id_refuses_out_of_range(fake_adb_capture, tmp_path):
    fake_adb_capture(b"")
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(tmp_path / "x.png"), "display_id": 1001},
    )
    assert result["status"] == "error"


def test_multi_display_auto_selects_the_first_on_display(
    fake_adb_capture, tmp_path,
):
    """>1 display: parse get-displays, capture `-d <id>`, and note it."""
    png = make_png()
    get_displays = (
        b"Display id 0, state ON, uniqueId \"local:0\", layerStack 0\n"
        b"Display id 46, state OFF, uniqueId \"virtual:com.example\", layerStack 1\n"
        b"Display id 2, state ON, uniqueId \"local:2\", layerStack 0\n"
    )
    surface_flinger = b"Display 4664623497584073986, ... , Display 0\nDisplay 4616189618054758400, ...\n"
    fake_adb_capture(
        png,
        extra_commands={
            "get-displays": get_displays,
            "SurfaceFlinger": surface_flinger,
        },
    )
    out_path = tmp_path / "shot.png"
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(out_path)},
    )
    assert result["status"] == "ok", result
    assert result["output"]["display_note"] == "auto-selected display 0 (-d)"
    argv = (tmp_path / "argv.log").read_text()
    # display 0 is the first ON local display; the virtual OFF display is skipped
    assert "screencap -d 0 -p" in argv


def test_single_display_skips_auto_selection(fake_adb_capture, tmp_path):
    png = make_png()
    surface_flinger = b"Display 4616189618054758400, ...\n"
    fake_adb_capture(png, extra_commands={"SurfaceFlinger": surface_flinger})
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(tmp_path / "shot.png")},
    )
    assert result["status"] == "ok", result
    argv = (tmp_path / "argv.log").read_text()
    assert "screencap -p" in argv and "screencap -d" not in argv


def test_get_displays_parse_failure_degrades_to_plain_capture(
    fake_adb_capture, tmp_path,
):
    png = make_png()
    surface_flinger = b"Display 1\nDisplay 2\n"
    fake_adb_capture(png, extra_commands={
        "SurfaceFlinger": surface_flinger,
        "get-displays": b"garbage output",
    })
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(tmp_path / "shot.png")},
    )
    assert result["status"] == "ok", result
    assert "auto-selection skipped" in result["output"]["display_note"]
    argv = (tmp_path / "argv.log").read_text()
    assert "screencap -p" in argv


def test_dumpsys_display_fallback_when_get_displays_unavailable(
    fake_adb_capture, tmp_path,
):
    png = make_png()
    dumpsys_display = (
        b"DisplayViewport{type=INTERNAL, isActive=true, uniqueId='local:1', ...}\n"
        b"Display Id=1\nDisplay State=ON\n"
    )
    fake_adb_capture(png, extra_commands={
        "SurfaceFlinger": b"Display 1\nDisplay 2\n",
        "get-displays": b"Error: unknown command",
        "dumpsys display": dumpsys_display,
    })
    result = device_mod.DeviceHandler().scrcpy_screenshot(
        {"output_path": str(tmp_path / "shot.png")},
    )
    assert result["status"] == "ok", result
    argv = (tmp_path / "argv.log").read_text()
    assert "screencap -d 1 -p" in argv
