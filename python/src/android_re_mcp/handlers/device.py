"""
handlers/device.py — ADB device control + UI mirroring handlers.

Tools: adb_devices, adb_shell, adb_install, adb_pull, adb_push,
       adb_logcat_start, adb_logcat_read, adb_logcat_stop,
       adb_ui_dump, hermes_decode, scrcpy_start, scrcpy_screenshot
"""

from __future__ import annotations

import logging
import queue
import re
import subprocess
import threading
import time
import zipfile
from pathlib import Path
from typing import Optional
from xml.etree import ElementTree

logger = logging.getLogger(__name__)

from android_re_mcp.handlers.apkscan import _read_entry, entry_cap_mb
from android_re_mcp.handlers.caps import output_cap
from android_re_mcp.guard import HBC_MODULES_PATTERN
from android_re_mcp.handlers.signing import is_fresh, snapshot_dir
from android_re_mcp.clitools import find_cli
from android_re_mcp.paths import scratch_dir

_TIMEOUT = 120
# Full-bundle decompile of large HBC bundles (e.g. IRS v99, 50k functions) takes >7 min;
# give hermes-decomp a longer budget than the hbc-decompiler/hbctool fallbacks.
_HERMES_DECOMP_TIMEOUT = 900
_MODULES_RE = re.compile(HBC_MODULES_PATTERN)


def _parse_int_arg(value, name: str, lo: int, hi: int) -> tuple[Optional[int], Optional[str]]:
    """Coerce a handler argument to an int in [lo, hi], or explain the refusal."""
    if value is None:
        return None, f"'{name}' is required"
    if isinstance(value, bool):
        return None, f"'{name}' must be an integer"
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and re.fullmatch(r"[+-]?\d+", value.strip()):
        number = int(value.strip())
    else:
        return None, f"'{name}' must be an integer"
    if not lo <= number <= hi:
        return None, f"'{name}' must be between {lo} and {hi}"
    return number, None


def _check_adb() -> bool:
    return find_cli("adb") is not None


def _missing_adb() -> dict:
    return {
        "status": "missing_tool",
        "tool": "adb",
        "reason": "missing_tool",
        "error": "adb not found on PATH. Install Android SDK platform-tools. "
                 "(reason=missing_tool)",
    }


def _adb(*args: str, serial: Optional[str] = None, timeout: int = _TIMEOUT) -> subprocess.CompletedProcess:
    cmd = [find_cli("adb") or "adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          timeout=timeout, stdin=subprocess.DEVNULL)


class DeviceHandler:
    """Stateful ADB device handler.

    logcat_thread and logcat_queue are instance-level so we can safely
    start / stop / read without global state.
    """

    # Single-worker executor: concurrent device calls queue rather than
    # racing on the logcat reader (see server._run_tool).
    _SERIALIZE = True

    def __init__(self) -> None:
        self._logcat_proc: Optional[subprocess.Popen] = None
        self._logcat_queue: queue.Queue[str] = queue.Queue(maxsize=50_000)
        self._logcat_thread: Optional[threading.Thread] = None
        self._logcat_running = False

    # ── adb_devices ────────────────────────────────────────────────────────

    def adb_devices(self, args: dict) -> dict:  # noqa: ARG002
        if not _check_adb():
            return _missing_adb()
        try:
            proc = _adb("devices", "-l")
            lines = proc.stdout.strip().splitlines()
            devices = []
            for line in lines[1:]:  # skip header
                parts = line.split()
                if len(parts) >= 2 and parts[1] != "offline":
                    info = {"serial": parts[0], "state": parts[1]}
                    # Parse extra key=value tokens
                    for token in parts[2:]:
                        if "=" in token:
                            k, v = token.split("=", 1)
                            info[k] = v
                    devices.append(info)
            return {
                "status": "ok",
                "tool": "adb",
                "output": {"devices": devices, "count": len(devices)},
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_shell ──────────────────────────────────────────────────────────

    def adb_shell(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        command = args.get("command", "")
        serial = args.get("serial")
        if not command or not command.strip():
            return {"status": "error", "tool": "adb",
                    "error": "command is empty — adb shell with no command opens an interactive shell"}
        try:
            # one argument: adb joins its shell arguments with spaces on the
            # device, so splitting here loses the command's own quoting
            proc = _adb("shell", command, serial=serial)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "adb",
                "output": {"stdout": proc.stdout, "stderr": proc.stderr},
                "raw": proc.stdout,
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "adb", "error": "Timeout after 120s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_install ────────────────────────────────────────────────────────

    def adb_install(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        apk_path = args.get("apk_path", "")
        serial = args.get("serial")
        try:
            proc = _adb("install", "-r", "-t", apk_path, serial=serial, timeout=180)
            success = "Success" in proc.stdout
            return {
                "status": "ok" if success else "error",
                "tool": "adb",
                "output": {"apk_path": apk_path, "installed": success},
                "raw": proc.stdout,
                "error": proc.stderr if not success else None,
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "adb", "error": "Timeout after 180s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_pull ───────────────────────────────────────────────────────────

    def adb_pull(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        remote = args.get("remote", "")
        local = args.get("local", "")
        serial = args.get("serial")
        if remote.startswith("-") and len(remote) > 1:
            return {"status": "error", "tool": "adb",
                    "error": f"remote '{remote}' starts with '-' — adb would parse it as "
                             "its own flag; use a device path"}
        try:
            proc = _adb("pull", remote, local, serial=serial)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "adb",
                "output": {"remote": remote, "local": local},
                "raw": proc.stdout,
                "error": proc.stderr if proc.returncode != 0 else None,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_push ───────────────────────────────────────────────────────────

    def adb_push(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        local = args.get("local", "")
        remote = args.get("remote", "")
        serial = args.get("serial")
        if remote.startswith("-") and len(remote) > 1:
            return {"status": "error", "tool": "adb",
                    "error": f"remote '{remote}' starts with '-' — adb would parse it as "
                             "its own flag; use a device path"}
        try:
            proc = _adb("push", local, remote, serial=serial)
            return {
                "status": "ok" if proc.returncode == 0 else "error",
                "tool": "adb",
                "output": {"local": local, "remote": remote},
                "raw": proc.stdout,
                "error": proc.stderr if proc.returncode != 0 else None,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_logcat_start ───────────────────────────────────────────────────

    def adb_logcat_start(self, args: dict) -> dict:
        if not _check_adb():
            return _missing_adb()
        if self._logcat_running:
            return {"status": "ok", "tool": "adb", "output": {"message": "logcat already running"}}

        filter_str = args.get("filter", "*:V")
        serial = args.get("serial")

        cmd = [find_cli("adb") or "adb"]
        if serial:
            cmd += ["-s", serial]
        cmd += ["logcat", *filter_str.split()]

        try:
            # stderr rides the same pipe as stdout: adb's own diagnostics ("device
            # offline", "no devices/emulators found") then reach the caller as log
            # lines, and an unread stderr pipe can never fill up and stall adb.
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",  # one invalid UTF-8 byte must not kill the reader
                stdin=subprocess.DEVNULL,
            )
            time.sleep(0.5)  # a bad serial or no device makes adb exit at once
            if proc.poll() is not None:
                tail = ""
                try:
                    tail = (proc.stdout.read() or "").strip()[-300:]  # type: ignore[union-attr]
                except Exception:  # noqa: BLE001
                    pass
                return {"status": "error", "tool": "adb",
                        "error": f"adb logcat exited during startup (rc {proc.returncode}): {tail}"}

            self._logcat_proc = proc
            self._logcat_running = True
            self._logcat_queue = queue.Queue(maxsize=50_000)

            def _reader():
                try:
                    for line in proc.stdout:  # type: ignore[union-attr]
                        if self._logcat_proc is not proc:
                            return  # stopped, or replaced by a newer capture
                        if not self._logcat_queue.full():
                            self._logcat_queue.put(line.rstrip("\n"))
                except Exception:  # noqa: BLE001 — a decode/pipe failure ends this capture
                    pass
                finally:
                    # EOF (adb went away) OR a reader failure: clear the flag so
                    # the next start does not answer "already running" forever.
                    if self._logcat_proc is proc:
                        self._logcat_running = False

            self._logcat_thread = threading.Thread(target=_reader, daemon=True)
            self._logcat_thread.start()

            return {
                "status": "ok",
                "tool": "adb",
                "output": {"logcat_started": True, "filter": filter_str},
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb", "error": str(exc)}

    # ── adb_logcat_read ────────────────────────────────────────────────────

    def adb_logcat_read(self, args: dict) -> dict:
        lines_wanted = int(args.get("lines", 100))
        # E-PY-15: clamp oversized reads to the server-wide output cap
        # (ANDROID_RE_MCP_MAX_OUTPUT_LINES, default 200); the buffer holds
        # the rest and the report says how much is still queued.
        cap = output_cap()
        clamped = bool(cap and lines_wanted > cap)
        if clamped:
            lines_wanted = cap
        lines: list[str] = []
        while len(lines) < lines_wanted:
            try:
                lines.append(self._logcat_queue.get_nowait())
            except queue.Empty:
                break
        out: dict = {"lines": lines, "count": len(lines)}
        if clamped:
            out["truncated"] = True
            out["buffered"] = self._logcat_queue.qsize()
            out["hint"] = (
                f"Request exceeded the {cap}-line output cap and was truncated "
                f"to {cap}. Narrow the capture with the adb_logcat_start filter, "
                "or raise ANDROID_RE_MCP_MAX_OUTPUT_LINES."
            )
        return {
            "status": "ok",
            "tool": "adb",
            "output": out,
        }

    # ── adb_logcat_stop ────────────────────────────────────────────────────

    def adb_logcat_stop(self, args: dict) -> dict:  # noqa: ARG002
        self._logcat_running = False
        if self._logcat_proc:
            try:
                self._logcat_proc.terminate()
                self._logcat_proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                try:
                    self._logcat_proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            self._logcat_proc = None

        # Drain remaining buffer
        remaining: list[str] = []
        while True:
            try:
                remaining.append(self._logcat_queue.get_nowait())
            except queue.Empty:
                break

        out: dict = {"logcat_stopped": True, "remaining_lines": remaining}
        # E-PY-15: cap the final buffer too — lines beyond the cap are
        # dropped (unrecoverable once capture stops), so the report counts
        # them honestly instead of flooding the model context.
        cap = output_cap()
        if cap and len(remaining) > cap:
            dropped = len(remaining) - cap
            out["remaining_lines"] = remaining[:cap]
            out["remaining_count"] = len(remaining)
            out["dropped"] = dropped
            out["truncated"] = True
            out["hint"] = (
                f"Final buffer exceeded the {cap}-line output cap; {dropped} lines "
                "dropped (unrecoverable after stop). Call adb_logcat_read before "
                "stopping next time."
            )
        return {
            "status": "ok",
            "tool": "adb",
            "output": out,
        }

    # ── hermes_decode ─────────────────────────────────────────────────────

    def hermes_decode(self, args: dict) -> dict:
        """Decode a Hermes bytecode bundle (.hbc) from a React Native APK.

        React Native apps ship with a pre-compiled Hermes bytecode file
        (typically assets/index.android.bundle or similar). This tool
        extracts and decompiles it.

        Strategy:
          1. Extract the .bundle file from the APK
          2. Run hermes-decomp (the Rust HBC 40-99 CLI) to produce readable JS
          3. Fall back to hbc-decompiler (the pip `hermes-dec` package's
             console script)
          4. Fall back to hbctool disassembly

        Args:
            apk_path:     path to the APK
            bundle_path:  explicit path to a .bundle/.hbc file (alternative to apk_path)
            output_dir:   where to write the decompiled JS (optional)
            function:     target one Hermes function ID (hermes-decomp only; exclusive with modules)
            modules:      target Metro module IDs/ranges like "100-150,200" (hermes-decomp only; exclusive with function)
        """
        apk_path = args.get("apk_path", "")
        bundle_path_arg = args.get("bundle_path", "")
        output_dir = args.get("output_dir", "")
        function = args.get("function")
        modules = args.get("modules")

        function_id: Optional[int] = None
        if function is not None:
            function_id, error = _parse_int_arg(function, "function", 0, 4294967295)
            if error:
                return {"status": "error", "tool": "hermes_decode", "error": error}
        if modules is not None:
            if not isinstance(modules, str) or not _MODULES_RE.fullmatch(modules):
                return {
                    "status": "error", "tool": "hermes_decode",
                    "error": "'modules' must be comma-separated Metro module IDs/ranges like '100-150,200'",
                }
        if function_id is not None and modules is not None:
            return {
                "status": "error", "tool": "hermes_decode",
                "error": "'function' and 'modules' are mutually exclusive",
            }
        selector = function_id is not None or modules is not None

        bundle_file: Optional[Path] = None

        # 1. Locate the bundle file
        if bundle_path_arg and Path(bundle_path_arg).exists():
            bundle_file = Path(bundle_path_arg)
        elif apk_path and Path(apk_path).exists():
            bundle_file = self._extract_hermes_bundle(Path(apk_path))
            if bundle_file is None:
                return {
                    "status": "error",
                    "tool": "hermes_decode",
                    "error": (
                        "No Hermes .bundle file found in APK. "
                        "Is this a React Native + Hermes app?"
                    ),
                    "hint": (
                        "Run apk_identify() first to confirm React Native framework. "
                        "The bundle is usually in assets/index.android.bundle."
                    ),
                }
        else:
            return {"status": "error", "tool": "hermes_decode",
                    "error": "Provide apk_path or bundle_path"}

        try:
            with open(bundle_file, "rb") as fh:
                head = fh.read(2048)
        except OSError:
            head = b""
        kind, bytecode_version = self._bundle_kind(head)
        if kind == "text":
            # React Native without Hermes (JSC) ships its JavaScript as is: nothing to decode
            return {
                "status": "error",
                "tool": "hermes_decode",
                "error": f"'{bundle_file.name}' is not Hermes bytecode: it is plain text, so this app ships its JavaScript uncompiled",
                "hint": "A plain JavaScript bundle needs no decoding: read it as text (a JS formatter helps if it is minified).",
                "bundle_found_at": str(bundle_file),
            }

        out_dir = Path(output_dir) if output_dir else bundle_file.parent / "hermes_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        suffix = f"_f{function_id}" if function_id is not None else ("_modules" if modules is not None else "")
        out_js = out_dir / f"{bundle_file.stem}{suffix}_decoded.js"

        # F-60: a found-but-failing decoder is not a missing decoder. Each
        # attempt is recorded so a bundle no decoder can read answers with
        # the actual failures instead of the "Neither found" lie.
        failures: list[str] = []

        # 2. Prefer the Rust hermes-decomp CLI (HBC 40-99, MIT). --no-cache
        #    keeps it from writing a <bundle>.hdcache next to the input.
        hermes_decomp = find_cli("hermes-decomp")
        if selector and not hermes_decomp:
            return {
                "status": "missing_tool",
                "tool": "hermes_decode",
                "error": "hermes-decomp is required for 'function' or 'modules' selection, but it is not on PATH",
                "hint": ("Install hermes-decomp from https://github.com/SymbioticSec/hermes-decomp "
                         "(v99 fix: https://github.com/FlyPhantomFly/hermes-decomp); the "
                         "hbc-decompiler and hbctool fallbacks only decode whole bundles."),
                "bundle_found_at": str(bundle_file),
            }
        if hermes_decomp:
            try:
                command = [hermes_decomp, "decompile", str(bundle_file)]
                if function_id is not None:
                    command += ["--function", str(function_id)]
                elif modules is not None:
                    command += ["--modules", modules]
                command += ["-o", str(out_js), "--no-cache"]
                # only a file this run writes counts: an earlier run's output must not pass
                before = snapshot_dir(out_dir)
                proc = subprocess.run(
                    command,
                    capture_output=True, text=True, errors="replace", timeout=_HERMES_DECOMP_TIMEOUT,
                    stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0 and out_js.exists() and is_fresh(out_js, before):
                    result = self._hermes_success(bundle_file, out_js, out_dir, "hermes-decomp", proc)
                    if function_id is not None:
                        result["output"]["function"] = function_id
                    elif modules is not None:
                        result["output"]["modules"] = modules
                    return result
                if proc.returncode != 0:
                    tail = (proc.stderr or "").strip()[-300:]
                    failures.append(f"hermes-decomp exit {proc.returncode}"
                                    + (f": {tail}" if tail else " (no stderr)"))
                else:
                    failures.append("hermes-decomp exit 0 but wrote no output file")
            except Exception as exc:  # noqa: BLE001  # timeout / spawn failure
                failures.append(f"hermes-decomp {type(exc).__name__}: {exc}")

        if selector:
            result = {
                "status": "error",
                "tool": "hermes_decode",
                "error": ("hermes-decomp could not decode the selected "
                          + ("function" if function_id is not None else "modules")
                          + " — " + "; ".join(failures)),
                "hint": ("hermes-decomp is required for 'function'/'modules' selection; check the "
                         "selector and the bundle (the fallback decoders cannot target functions or modules)."),
                "bundle_found_at": str(bundle_file),
            }
            if bytecode_version is not None:
                result["hermes_bytecode_version"] = bytecode_version
            return result

        # 3. Try hbc-decompiler (the pip `hermes-dec` package's console script;
        #    that package installs hbc-decompiler, hbc-disassembler and
        #    hbc-file-parser — no binary named `hermes-dec`, so resolving that
        #    name never found anything)
        hbc_decompiler = find_cli("hbc-decompiler")
        if hbc_decompiler:
            try:
                before = snapshot_dir(out_dir)
                proc = subprocess.run(
                    [hbc_decompiler, str(bundle_file), str(out_js)],
                    capture_output=True, text=True, errors="replace", timeout=120,
                           stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0 and out_js.exists() and is_fresh(out_js, before):
                    return self._hermes_success(bundle_file, out_js, out_dir, "hbc-decompiler", proc)
                # hbc-decompiler writes the decompiled JS to its output
                # argument; a run whose file is missing fails even on a
                # clean exit (1.10.0 treated ANY non-empty stdout as a
                # decode — the stdout is diagnostics, not a decode)
                tail = (proc.stderr or "").strip()[-300:]
                if proc.returncode == 0:
                    failures.append("hbc-decompiler exit 0 but wrote no output file")
                else:
                    failures.append(f"hbc-decompiler exit {proc.returncode}"
                                    + (f": {tail}" if tail else " (no stderr)"))
            except Exception as exc:  # noqa: BLE001  # timeout / spawn failure
                failures.append(f"hbc-decompiler {type(exc).__name__}: {exc}")

        # 4. Try hbctool (pip hbctool; npm installs a same-named tool)
        hbctool_cli = find_cli("hbctool")
        if hbctool_cli:
            try:
                proc = subprocess.run(
                    [hbctool_cli, "disasm", str(bundle_file), str(out_dir / "hbc_disasm")],
                    capture_output=True, text=True, errors="replace", timeout=120,
                           stdin=subprocess.DEVNULL,
                )
                if proc.returncode == 0:
                    return {
                        "status": "ok",
                        "tool": "hermes_decode",
                        "output": {
                            "bundle_file": str(bundle_file),
                            "output_dir": str(out_dir / "hbc_disasm"),
                            "decoder": "hbctool",
                            "note": "hbctool produces assembly-level output. For JS-level, install hermes-dec (hbc-decompiler).",
                        },
                    }
                tail = (proc.stderr or "").strip()[-300:]
                failures.append(f"hbctool exit {proc.returncode}"
                                + (f": {tail}" if tail else " (no stderr)"))
            except Exception as exc:  # noqa: BLE001  # timeout / spawn failure
                failures.append(f"hbctool {type(exc).__name__}: {exc}")

        if failures:
            # F-66: the decoders that ran are installed, so "pip install" for them is the wrong advice
            hint = ("The decoder that ran failed on this bundle: it may be truncated or damaged, or use a "
                    "Hermes bytecode version the decoder does not support"
                    + (" (see hermes_bytecode_version)." if bytecode_version is not None else "."))
            absent: list[str] = []
            if not hermes_decomp:
                absent.append(
                    "hermes-decomp    # preferred — Rust HBC 40-99 decompiler; build from "
                    "https://github.com/SymbioticSec/hermes-decomp "
                    "(v99 fix: https://github.com/FlyPhantomFly/hermes-decomp)")
            absent.extend(
                f"pip install {pkg}    # {what}" for found, pkg, what in (
                    (hbc_decompiler, "hermes-dec", "installs hbc-decompiler, outputs readable JS"),
                    (hbctool_cli, "hbctool", "outputs HBC assembly")) if not found)
            if absent:
                hint += " Not installed, and worth trying as well:\n" + "\n".join(absent)
            result = {
                "status": "error",
                "tool": "hermes_decode",
                "error": ("The Hermes bundle was found but no decoder could "
                          "read it — " + "; ".join(failures)),
                "hint": hint,
                "bundle_found_at": str(bundle_file),
            }
            if bytecode_version is not None:
                result["hermes_bytecode_version"] = bytecode_version
            return result

        return {
            "status": "missing_tool",
            "tool": "hermes_decode",
            "error": "No Hermes decoder found: hermes-decomp, hbc-decompiler (pip hermes-dec) and hbctool are not installed",
            "hint": (
                "hermes-decomp    # preferred — Rust HBC 40-99 decompiler, outputs readable JS; "
                "build from https://github.com/SymbioticSec/hermes-decomp "
                "(v99 fix: https://github.com/FlyPhantomFly/hermes-decomp)\n"
                "pip install hermes-dec    # installs hbc-decompiler, outputs readable JS\n"
                "pip install hbctool       # alternative — outputs HBC assembly"
            ),
            "bundle_found_at": str(bundle_file),
        }

    # React Native's JSBundleType.cpp: a Hermes bytecode file starts with this 8-byte magic (little-endian
    # in the file), and a Metro HBC bundle with its own 4-byte one
    _HERMES_MAGIC = bytes.fromhex("c6 1f bc 03 c1 03 19 1f")  # 0x1F1903C103BC1FC6
    _METRO_HBC_MAGIC = bytes.fromhex("c3 c3 e7 ff")  # 0xFFE7C3C3

    @classmethod
    def _bundle_kind(cls, head: bytes) -> tuple[str, Optional[int]]:
        """``(kind, bytecode_version)`` from the first bytes of a bundle.

        kind is "hermes" (bytecode, version read from the header), "metro-hbc", "text" (no NUL in the
        first bytes and they decode as UTF-8: a plain JavaScript bundle) or "unknown".
        """
        if head.startswith(cls._HERMES_MAGIC):
            version = int.from_bytes(head[8:12], "little") if len(head) >= 12 else None
            return "hermes", version
        if head.startswith(cls._METRO_HBC_MAGIC):
            return "metro-hbc", None
        sample = head[:2048]
        if sample and b"\x00" not in sample:
            try:
                sample.decode("utf-8")
            except UnicodeDecodeError as exc:
                if exc.start < len(sample) - 3:  # a character cut by the slice is fine, anything else is not text
                    return "unknown", None
            return "text", None
        return "unknown", None

    def _extract_hermes_bundle(self, apk_path: Path) -> Optional[Path]:
        """Extract the Hermes .bundle file from an APK into a private scratch folder."""
        bundle_candidates = [
            "assets/index.android.bundle",
            "assets/index.bundle",
        ]
        try:
            with zipfile.ZipFile(str(apk_path)) as zf:
                names = zf.namelist()
                # Explicit candidates first
                for candidate in bundle_candidates:
                    if candidate in names:
                        data = _read_entry(zf, zf.getinfo(candidate), entry_cap_mb())
                        if data is None:
                            continue
                        dst = scratch_dir("hermes") / Path(candidate).name
                        dst.write_bytes(data)
                        return dst
                # Fallback: any .bundle or .hbc in assets
                for name in names:
                    if name.startswith("assets/") and (
                        name.endswith(".bundle") or name.endswith(".hbc")
                    ):
                        data = _read_entry(zf, zf.getinfo(name), entry_cap_mb())
                        if data is None:
                            continue
                        dst = scratch_dir("hermes") / Path(name).name
                        dst.write_bytes(data)
                        return dst
        except Exception:  # noqa: BLE001
            pass
        return None

    def _hermes_success(self, bundle: Path, out_js: Path, out_dir: Path,
                        decoder: str, proc: subprocess.CompletedProcess) -> dict:
        size = out_js.stat().st_size if out_js.exists() else 0
        return {
            "status": "ok",
            "tool": "hermes_decode",
            "output": {
                "bundle_file": str(bundle),
                "decoded_js": str(out_js),
                "output_dir": str(out_dir),
                "size_bytes": size,
                "decoder": decoder,
                "note": (
                    "Decoded JS is minified/obfuscated. "
                    "Use search_strings() or find_urls() on the output file for recon."
                ),
            },
        }

    # ── scrcpy_start ──────────────────────────────────────────────────────

    def scrcpy_start(self, args: dict) -> dict:
        """Start scrcpy to mirror the device screen on the host.

        scrcpy (https://github.com/Genymobile/scrcpy) provides real-time
        screen mirroring with optional recording. Useful for UI testing,
        verifying SSL bypass visually, and reproducing security flows.

        Args:
            serial:       device serial (optional, auto-selects if only one device)
            bitrate:      video bitrate in Mbps (default 4)
            max_fps:      max framerate (default 30)
            record_file:  path to record a .mp4 (optional)
            no_display:   if true, run headless (record only)
        """
        if not find_cli("scrcpy"):
            return {
                "status": "missing_tool",
                "tool": "scrcpy",
                "error": "scrcpy not found",
                "hint": (
                    "Windows: choco install scrcpy  OR  scoop install scrcpy\n"
                    "macOS:   brew install scrcpy\n"
                    "Linux:   sudo apt install scrcpy  OR  snap install scrcpy"
                ),
            }

        serial = args.get("serial", "")
        bitrate = int(args.get("bitrate", 4))
        max_fps = int(args.get("max_fps", 30))
        record_file = args.get("record_file", "")
        no_display = bool(args.get("no_display", False))

        cmd = [find_cli("scrcpy") or "scrcpy", f"--video-bit-rate={bitrate}M", f"--max-fps={max_fps}"]
        if serial:
            cmd += ["--serial", serial]
        if record_file:
            cmd += ["--record", record_file]
        if no_display:
            cmd += ["--no-display"]

        try:
            # Launch scrcpy as a detached background process
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                stdin=subprocess.DEVNULL,
            )
            return {
                "status": "ok",
                "tool": "scrcpy",
                "output": {
                    "launched": True,
                    "pid": proc.pid,
                    "serial": serial or "(auto)",
                    "bitrate_mbps": bitrate,
                    "max_fps": max_fps,
                    "record_file": record_file or None,
                    "note": "scrcpy is running in the background; terminate the returned PID when done.",
                },
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "scrcpy", "error": str(exc)}

    # ── scrcpy_screenshot ─────────────────────────────────────────────────

    def scrcpy_screenshot(self, args: dict) -> dict:
        """Capture a screenshot from the device via adb screencap.

        Does NOT require scrcpy — uses `adb exec-out screencap -p`.
        Returns the path of the saved PNG file.

        Args:
            output_path:  local path to save PNG (optional, defaults to a private scratch folder)
            serial:       device serial (optional)
        """
        if not _check_adb():
            return _missing_adb()

        output_path = args.get("output_path",
                               str(scratch_dir("screenshots") / f"screenshot_{int(time.time())}.png"))
        serial = args.get("serial", "")

        cmd = [find_cli("adb") or "adb"]
        if serial:
            cmd += ["-s", serial]
        cmd += ["exec-out", "screencap", "-p"]

        try:
            result = subprocess.run(cmd, capture_output=True, timeout=15, stdin=subprocess.DEVNULL)
            if result.returncode != 0:
                return {
                    "status": "error",
                    "tool": "scrcpy_screenshot",
                    "error": result.stderr.decode("utf-8", errors="ignore"),
                }

            # adb exec-out screencap -p returns raw PNG bytes
            png_bytes = result.stdout
            if not png_bytes or png_bytes[:4] != b"\x89PNG":
                # On Windows, adb may add \r to line endings; strip them
                png_bytes = png_bytes.replace(b"\r\n", b"\n")

            if not png_bytes or png_bytes[:4] != b"\x89PNG":
                return {
                    "status": "error",
                    "tool": "scrcpy_screenshot",
                    "error": "Received data is not a valid PNG. Try scrcpy_start() + manual screenshot instead.",
                    "hint": "Some devices need: adb shell screencap /sdcard/sc.png && adb pull /sdcard/sc.png",
                }

            Path(output_path).write_bytes(png_bytes)
            return {
                "status": "ok",
                "tool": "scrcpy_screenshot",
                "output": {
                    "screenshot_path": output_path,
                    "size_bytes": len(png_bytes),
                    "note": "Open the PNG to review the current UI state of the device.",
                },
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "scrcpy_screenshot", "error": "adb screencap timed out"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "scrcpy_screenshot", "error": str(exc)}

    # ── adb_ui_dump (E-PY-8) ───────────────────────────────────────────────

    def adb_ui_dump(self, args: dict) -> dict:
        """Dump the current UI as a structured element list (read-only).

        Uses `adb exec-out uiautomator dump /dev/tty` (XML straight to
        stdout); when the device's uiautomator refuses /dev/tty, falls
        back to the two-step dump-to-file + cat. Device-side writes are
        limited to the dump file under /sdcard in the fallback path.
        """
        if not _check_adb():
            return _missing_adb()
        serial = args.get("serial")
        try:
            proc = _adb("exec-out", "uiautomator", "dump", "/dev/tty", serial=serial)
            xml_text = proc.stdout or ""
            if not xml_text.lstrip().startswith("<?xml"):
                # Older/strict devices: dump to the default file and cat it.
                first = _adb("shell", "uiautomator", "dump", serial=serial)
                second = _adb("shell", "cat", "/sdcard/window_dump.xml", serial=serial)
                xml_text = second.stdout or ""
                if not xml_text.lstrip().startswith("<?xml"):
                    return {
                        "status": "error",
                        "tool": "adb_ui_dump",
                        "error": (
                            "uiautomator dump produced no XML"
                            + (f" (adb: {first.stderr.strip() or first.stdout.strip()})"
                               if (first.stderr or first.stdout).strip() else "")
                        ),
                    }
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "adb_ui_dump", "error": "Timeout after 120s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "adb_ui_dump", "error": str(exc)}

        try:
            root = ElementTree.fromstring(xml_text)
        except ElementTree.ParseError as exc:
            return {
                "status": "error",
                "tool": "adb_ui_dump",
                "error": f"UI XML parse error: {exc}",
                "raw": xml_text[:2000],
            }

        hierarchy = root if root.tag == "hierarchy" else (root.find("hierarchy") or root)
        package = None
        rotation = hierarchy.get("rotation")

        elements: list[dict] = []

        def walk(node) -> None:
            nonlocal package
            if node.tag != "node":
                return
            attrs = node.attrib
            pkg = attrs.get("package")
            if pkg and package is None:
                package = pkg
            interesting = (
                attrs.get("text")
                or attrs.get("content-desc")
                or attrs.get("clickable") == "true"
                or attrs.get("scrollable") == "true"
                or attrs.get("checked") == "true"
            )
            if interesting:
                cls = (attrs.get("class") or "").split(".")[-1]
                element = {
                    "class": cls,
                    "bounds": attrs.get("bounds", ""),
                }
                for src, dst in (
                    ("text", "text"), ("content-desc", "desc"), ("resource-id", "id"),
                    ("clickable", "clickable"), ("scrollable", "scrollable"),
                    ("checked", "checked"), ("enabled", "enabled"),
                ):
                    value = attrs.get(src)
                    if value not in (None, "", "false"):
                        element[dst] = value
                elements.append(element)
            for child in node:
                walk(child)

        for child in hierarchy:
            walk(child)

        lines = ["=== Android UI Dump ==="]
        if package:
            lines.append(f"package: {package}" + (f" (rotation {rotation})" if rotation else ""))
        lines.append(f"elements: {len(elements)}")
        shown = elements[:80]
        if shown:
            lines.append("")
            lines.append("--- Elements (text / desc / clickable) ---")
            for el in shown:
                what = f"{el.get('class', 'Node')}  "
                label = el.get("text") or el.get("desc") or ""
                if label:
                    what += f'"{label}"  '
                if el.get("id"):
                    what += f"id={el['id']}  "
                what += f"bounds={el.get('bounds', '')}"
                flags = [k for k in ("clickable", "scrollable", "checked") if el.get(k) == "true"]
                if flags:
                    what += f"  [{','.join(flags)}]"
                lines.append(f"  {what}")
            if len(elements) > len(shown):
                lines.append(f"  … +{len(elements) - len(shown)} more")

        return {
            "status": "ok",
            "tool": "adb_ui_dump",
            "output": {
                "package": package,
                "rotation": rotation,
                "element_count": len(elements),
                "elements": elements,
                "report": "\n".join(lines),
            },
        }


class HermesHandler:
    """Dedicated serialized handler boundary for ``hermes_decode``.

    ``hermes_decode`` extracts the bundle to a shared scratch path and writes
    into the output directory, so concurrent decompile jobs should not race
    each other.  Exposing it through its own handler instance gives it a
    dedicated single-worker executor in ``server._run_tool`` instead of
    sharing ``DeviceHandler``'s queue with adb/logcat/UI calls; long
    decompiles stay mutually exclusive but never head-of-line block device
    tools.
    """

    _SERIALIZE = True

    def __init__(self, device: DeviceHandler) -> None:
        self._device = device

    def hermes_decode(self, args: dict) -> dict:
        return self._device.hermes_decode(args)
