"""
handlers/flutter.py — Flutter/Dart-specific reverse engineering handler.

Gaps covered:
  #2  flutter_version   — detect Dart/Flutter snapshot version from libflutter.so
      blutter_extract   — run Blutter on libapp.so to recover Dart symbols
      dart_snapshot_info — identify snapshot kind and engine commitish
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_TIMEOUT = 120
_TIMEOUT_LONG = 600   # Blutter can be very slow on large apps
from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers.apkscan import (
    open_apk,
    _read_entry,
    entry_cap_mb,
    read_entry_ex,
    read_file_capped,
    skip_reason_text,
)
from android_re_mcp.paths import scratch_dir, tools_dir


def _tree_snapshot(root: Path) -> dict[str, tuple[int, int]]:
    """(mtime_ns, size) of every file under *root*, keyed by its posix path: the baseline for
    "did this run write anything" (a stale ``asm/`` from an earlier run must not count)."""
    snap: dict[str, tuple[int, int]] = {}
    for base, _dirs, names in os.walk(root):
        for name in names:
            path = Path(base) / name
            try:
                st = path.stat()
            except OSError:
                continue
            snap[path.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size)
    return snap


def _so_path_error(tool: str, so_path: str) -> Optional[dict]:
    """pass-6 F-96: a so_path that is a directory raised IsADirectoryError, and a missing one was
    silently replaced by apk_path; an explicit so_path that is not a file is an error."""
    if so_path and not Path(so_path).is_file():
        return {"status": "error", "tool": tool, "error": f"so_path '{so_path}' not found or not a file"}
    return None


def blutter_candidates() -> list[Path]:
    """Where blutter_extract looks for a Blutter clone's blutter.py, in order (check_tools reports the same list)."""
    return [
        _tools_dir() / "blutter" / "blutter.py",
        Path("/opt/blutter/blutter.py"),
        Path.home() / "blutter" / "blutter.py",
    ]


def _sweep_stale_staged_inputs(max_age_s: int = 3600) -> int:
    """Remove per-call blutter staging dirs older than *max_age_s*.

    A crashed call used to leave its staged libapp/libflutter copies under
    scratch/flutter forever; this bounds the tree."""
    import time as _time

    root = scratch_dir("flutter")
    now = _time.time()
    removed = 0
    try:
        for child in root.iterdir():
            if not child.is_dir():
                continue
            try:
                if now - child.stat().st_mtime > max_age_s:
                    shutil.rmtree(child, ignore_errors=True)
                    removed += 1
            except OSError:
                continue
    except OSError:
        return removed
    return removed

def _tools_dir() -> Path:
    """Late-bound tools dir (frozen at import time in 1.10.0)."""
    return tools_dir()


def _check(name: str) -> bool:
    return find_cli(name) is not None


def _missing(tool: str, hint: str = "") -> dict:
    return {
        "status": "missing_tool",
        "tool": tool,
        "error": f"'{tool}' not found",
        "hint": hint,
    }


# ---------------------------------------------------------------------------
# Dart / Flutter version fingerprints
# ---------------------------------------------------------------------------

# Maps full 40-hex engine commits → the Flutter SDK release that shipped them.
# Each value is that tag's bin/internal/engine.version in flutter/flutter
# (git show <tag>:bin/internal/engine.version). The table is a sample of stable
# releases, not a complete list: an engine commit that is not here is reported
# as unknown together with the commit, never guessed from a prefix. Since the
# 3.29 engine merge the release artifacts also stamp a content-aware hash that
# is in no tag (live: 3.47.9's artifact carries both 89c39edf…, its
# engine.version, and 8df24be…, its content-hash stamp — evidence/A2), so rows
# are keyed on the engine.version string, which the binaries still carry.
_ENGINE_TO_SDK: dict[str, str] = {
    "04817c99c9fd4956f27505204f7e344335810aed": "3.19.0",
    "f40e976bedff57e69e1b3d89a7c2a3c617a03dad": "3.16.9",
    "74d16627b940bb15e50891f82cad6c3e3465bd6d": "3.16.0",
    "0545f8705df301877d787107bac1a6e9fc9ee1ad": "3.13.9",
    "cdbeda788a293fa29665dc3fa3d6e63bd221cb0d": "3.10.6",
    "1a65d409c7a1438a34d21b60bf30a6fd5db59314": "3.7.12",
    "3316dd8728419ad3534e3f6112aa6291f587078a": "3.3.10",
    "57d3bac3dd5cb5b0e464ab70e7bc8a0d8cf083ab": "2.10.5",
    "890a5fca2e34db413be624fc83aeea8e61d42ce6": "2.8.1",
    "235db911ba279722f5e685f38b0ed30fa7e8570a": "3.22.3",
    "a18df97ca57a249df5d8d68cd0820600223ce262": "3.24.5",
    "82bd5b7209295a5b7ff8cae0df96e7870171e3a5": "3.27.4",
    "cf56914b326edb0ccb123ffdc60f00060bd513fa": "3.29.3",
    "ef0cd000916d64fa0c5d09cc809fa7ad244a5767": "3.32.8",
    "035316565ad77281a75305515e4682e6c4c6f7ca": "3.35.7",
    "cafcda5721a78a7884db92f13c5e89f7643d52dd": "3.38.10",
    "42d3d75a56efe1a2e9902f52dc8006099c45d937": "3.41.9",
    "5a2a6a42cce67f965cf540fcecf616faca624aa1": "3.44.9",
    "89c39edfdfae2949f6806e4a315c0c08522238b7": "3.47.9",
    "243fd893673d44defeb76ee3f6d310a5f386b419": "3.50.2",
}

# Every Dart snapshot header starts with the int32 Snapshot::kMagicValue
# 0xdcdcf5f5 (dart-lang/sdk runtime/vm/snapshot.h), stored little-endian, in
# every Dart version. It says "this is a Dart snapshot", not which version or
# whether it is AOT or JIT — the old table's other magics and version ranges
# were not from the SDK.
_SNAPSHOT_MAGIC: dict[bytes, str] = {
    bytes.fromhex("f5f5dcdc"): "Dart snapshot header (magic 0xdcdcf5f5)",
}

# lib/<abi>/libflutter.so, exactly; "libflutter.so.bak" or "liblibflutter.so" are not it.
_LIBFLUTTER_ENTRY = re.compile(r"^lib/[^/]+/libflutter\.so$")

# A 40-hex run is not proof of Flutter: Unreal, Unity/il2cpp and LLVM libraries carry
# build IDs, decimals and test patterns that fit the same shape (pass-4 F-76). And a
# library of a Flutter app is not necessarily the engine: libapp.so (the Dart AOT
# snapshot) and Dart FFI plugins carry Dart strings and 40-hex runs of their own, none
# of them the engine commit (pass-5 F-83). Only the engine is asked for engine facts.
_ENGINE_MARKERS = (
    b"io/flutter/embedding/engine/FlutterJNI",   # the engine's JNI registration (Flutter 1.x and later)
    b"io/flutter/view/FlutterNativeView",         # pre-embedding-v2 engines
)
_SNAPSHOT_SYMBOLS = (
    b"_kDartIsolateSnapshotData", b"_kDartVmSnapshotData",   # the names older engines dlsym()
    b"_kDartSnapshotText", b"_kDartSnapshotData", b"_kDartSnapshotBuildId",  # newer libapp.so exports
)

# The Dart VM inside libflutter.so carries its version line, for example
# `3.5.4 (stable) (Wed Oct 16 16:18:51 2024 +0000) on "android_arm64"` (pass-5 F-82).
_DART_VERSION_LINE = re.compile(
    rb"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?) \((stable|beta|dev|main|master)\) "
    rb"\(([^()\x00]{4,64})\) on \"(?:android|ios|linux|macos|windows|fuchsia)_[a-z0-9_]+\""
)


class FlutterHandler:
    """Flutter/Dart reverse engineering handler."""

    # =========================================================================
    # flutter_version
    # =========================================================================

    def flutter_version(self, args: dict) -> dict:
        """Detect Flutter/Dart engine version from libflutter.so inside an APK.

        Searches for the engine commit hash embedded in the binary and
        cross-references it against the known SDK version map.
        """
        apk_path = args.get("apk_path", "")
        so_path = args.get("so_path", "")
        abi = args.get("abi", "arm64-v8a")

        libflutter_data: Optional[bytes] = None
        source = ""
        problem = _so_path_error("flutter_version", so_path)
        if problem:
            return problem

        if so_path:
            libflutter_data = read_file_capped(so_path)
            source = so_path
        elif apk_path and Path(apk_path).exists():
            libflutter_data, source = self._extract_libflutter(apk_path, abi)
        else:
            return {"status": "error", "tool": "flutter_version",
                    "error": "Provide apk_path or so_path pointing to libflutter.so"}

        if libflutter_data is None:
            return {
                "status": "error",
                "tool": "flutter_version",
                "error": source or "libflutter.so not found in APK — is this actually a Flutter app?",
                "hint": "Run apk_identify to confirm framework first.",
            }

        result = self._analyze_libflutter(libflutter_data, trusted_name=Path(source).name.lower() == "libflutter.so")
        result["source"] = source
        return {"status": "ok", "tool": "flutter_version", "output": result}

    def _extract_libflutter(self, apk_path: str, abi: str) -> tuple[Optional[bytes], str]:
        try:
            unread = ""
            with open_apk(apk_path) as zf:
                target = f"lib/{abi}/libflutter.so"
                cap = entry_cap_mb()
                if target in zf.namelist():
                    data = _read_entry(zf, zf.getinfo(target), cap)
                    if data is not None:
                        return data, target
                # Try other ABIs
                for name in zf.namelist():
                    if _LIBFLUTTER_ENTRY.match(name):
                        data, why = read_entry_ex(zf, zf.getinfo(name), cap)
                        if data is not None:
                            return data, name
                        unread = f"{name} is {skip_reason_text(why, cap)}"
        except Exception as exc:  # noqa: BLE001
            logger.warning("APK extract failed: %s", exc)
            return None, f"the APK could not be read: {exc}"
        return None, unread

    def _analyze_libflutter(self, data: bytes, trusted_name: bool = False) -> dict:
        """Extract version information from libflutter binary.

        ``trusted_name`` is true when the input is named libflutter.so (the
        documented input). Any other file must carry an engine marker (the
        FlutterJNI registration or the Dart VM's version line) before engine
        facts are read from it: a 40-hex run alone is not evidence (pass-4 F-76),
        and libapp.so or a Dart FFI plugin is not the engine (pass-5 F-83).
        """
        result: dict = {
            "engine_commit": None,
            "flutter_sdk_version": None,
            "dart_version_string": None,
            "is_flutter": False,
        }

        version_line = _DART_VERSION_LINE.search(data)
        is_engine = trusted_name or version_line is not None or any(m in data for m in _ENGINE_MARKERS)
        if not is_engine:
            if any(symbol in data for symbol in _SNAPSHOT_SYMBOLS):  # the engine dlsym()s these, so libapp.so keeps them
                result["is_flutter"] = True
                result["library_kind"] = "dart_aot_snapshot"
                result["note"] = ("this is the app's Dart AOT snapshot (libapp.so), not the engine: the engine "
                                  "commit and the Dart version are in libflutter.so; dart_snapshot_info "
                                  "reports this file's snapshot magic and layout")
            elif b"Dart_" in data:
                result["library_kind"] = "dart_ffi_library"
                result["note"] = ("links the Dart C API (Dart_* symbols) but is not the Flutter engine: a native "
                                  "plugin of a Dart or Flutter app; point so_path at libflutter.so")
            else:
                result["note"] = (
                    "not a Flutter library: no Dart/Flutter marker and the file is not named "
                    "libflutter.so; no engine commit or SDK version reported"
                )
            return result

        result["is_flutter"] = True
        result["library_kind"] = "flutter_engine"

        # 1. Search for engine commit hash pattern: 40-char hex string
        #    Embedded as "engineVersion":<hash> or standalone in .rodata
        #    A 40-hex run inside a longer hex string (a SHA-256 digest, say) is not
        #    a commit; a known engine commit beats an earlier unrelated hash.
        commit_pattern = re.compile(rb"(?<![0-9a-f])([0-9a-f]{40})(?![0-9a-f])", re.IGNORECASE)
        commits = list(dict.fromkeys(c.decode("ascii").lower() for c in commit_pattern.findall(data)))
        if commits:
            commit = next((c for c in commits if c in _ENGINE_TO_SDK), commits[0])
            result["engine_commit"] = commit
            result["flutter_sdk_version"] = _ENGINE_TO_SDK.get(commit, f"unknown (commit: {commit[:7]})")
            if commit not in _ENGINE_TO_SDK and len(commits) > 1:
                # No candidate is a release in the table, and the first run is not necessarily the engine
                # commit: since 3.29 a release build carries a content-hash stamp that is in no tag just
                # before its engine.version. Hand back every run so the caller can look each one up.
                result["engine_commit_candidates"] = commits[:8]

        # 2. The Dart version line gives the Dart SDK version, its channel and its build date. The old
        #    scans for "Dart VM version:" (the `dart --version` banner, never in a binary), a NUL-framed
        #    "stable"/"dev" (it matched ICU's language-code table: "dev") and the first dotted number
        #    (it matched "127.0.0.1") gave nothing or nonsense on the real engines tried (pass-5 F-82).
        if version_line:
            result["dart_version_string"] = version_line.group(1).decode("ascii")
            result["channel"] = version_line.group(2).decode("ascii")
            result["dart_build_date"] = version_line.group(3).decode("ascii", errors="replace")

        # 3. Check for snapshot magic in the binary (libapp.so might be embedded)
        for magic, desc in _SNAPSHOT_MAGIC.items():
            if magic in data:
                result["snapshot_magic"] = desc
                break

        return result

    # =========================================================================
    # dart_snapshot_info
    # =========================================================================

    def dart_snapshot_info(self, args: dict) -> dict:
        """Identify Dart snapshot kind and structure from libapp.so.

        Useful before running Blutter — determines AOT vs JIT vs AppJIT
        and warns if the header has been wiped (Zimperium zShield pattern).
        """
        so_path = args.get("so_path", "")
        apk_path = args.get("apk_path", "")
        abi = args.get("abi", "arm64-v8a")

        data: Optional[bytes] = None
        problem = _so_path_error("dart_snapshot_info", so_path)
        if problem:
            return problem

        if so_path:
            data = read_file_capped(so_path)
        elif apk_path:
            try:
                with open_apk(apk_path) as zf:
                    target = f"lib/{abi}/libapp.so"
                    if target in zf.namelist():
                        data, why = read_entry_ex(zf, zf.getinfo(target), entry_cap_mb())
                        if data is None:
                            error = (f"libapp.so is above the {entry_cap_mb()} MB "
                                     "entry cap (raise ANDROID_RE_MCP_MAX_ENTRY_MB)"
                                     if why == "over_cap" else f"libapp.so is {skip_reason_text(why)}")
                            return {"status": "error", "tool": "dart_snapshot_info", "error": error}
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "tool": "dart_snapshot_info", "error": str(exc)}
        else:
            return {"status": "error", "tool": "dart_snapshot_info",
                    "error": "Provide so_path or apk_path"}

        if data is None:
            return {"status": "error", "tool": "dart_snapshot_info",
                    "error": "libapp.so not found"}

        is_elf = data[:4] == b"\x7fELF"
        header_wiped = data[:4] == b"\x00\x00\x00\x00"

        snapshot_kind = "unknown"
        magic_found = None
        magic_offset = None
        # F-61: the snapshot header is not necessarily inside the first 512
        # bytes. On Dart 3.13 the merged _kDartSnapshotData starts at file
        # offset 0x2c0 in a real gen_snapshot libapp.so (after the ELF and
        # dynamic headers), so scan the whole file and report where it is.
        for magic, desc in _SNAPSHOT_MAGIC.items():
            hit = data.find(magic)
            if hit != -1:
                snapshot_kind = "Dart snapshot (AOT or JIT not determined)"
                magic_found = desc
                magic_offset = hit
                break

        # Dart AOT ELF: gen_snapshot emits _kDart* symbols; their name strings
        # appear in .dynstr on current layouts and as section names on older
        # ones, so a byte search covers both.
        aot_markers = [b"_kDartVmSnapshotData", b"_kDartIsolateSnapshotData",
                       b"_kDartBSSData", b"_kDartVmSnapshotInstructions",
                       b"_kDartSnapshotData", b"_kDartSnapshotText"]
        aot_sections = [m.decode("ascii") for m in aot_markers if m in data]

        if not is_elf and not header_wiped and magic_found is None and not aot_sections:
            # pass-6 F-104: a file with no ELF header, no snapshot magic and no _kDart* name came back ok
            # with snapshot_kind "unknown", which reads as "a Dart snapshot of some kind". An ELF with no
            # markers keeps the "unknown" answer, and a zeroed header keeps its zShield warning.
            return {
                "status": "error",
                "tool": "dart_snapshot_info",
                "error": "nothing in this file looks like a Dart snapshot (no ELF header, no snapshot magic, "
                         "no _kDart* symbol names); an encrypted libapp.so also looks like this, so dump it "
                         "at runtime if the app is Flutter",
                "is_elf": is_elf,
                "size_bytes": len(data),
            }

        return {
            "status": "ok",
            "tool": "dart_snapshot_info",
            "output": {
                "is_elf": is_elf,
                "header_wiped": header_wiped,
                "snapshot_kind": "AOT ELF" if aot_sections else snapshot_kind,
                "snapshot_magic": magic_found,
                "snapshot_offset": magic_offset,
                "aot_sections_found": aot_sections,
                "size_bytes": len(data),
                "warnings": (
                    ["ELF header wiped — likely Zimperium zShield or similar RASP. "
                     "Need runtime dump to reconstruct for Blutter."]
                    if header_wiped else []
                ),
            },
        }

    # =========================================================================
    # blutter_extract
    # =========================================================================

    def blutter_extract(self, args: dict) -> dict:
        """Run Blutter on libapp.so to recover Dart class/method symbols.

        Blutter writes, into the output folder:
          - asm/                      — per-library Dart assembly with symbols
          - ida_script/addNames.py    — IDA script that names the Dart functions
          - pp.txt, objs.txt          — the object pool, flat and nested
          - blutter_frida.js          — a Frida script template for the app

        ``status`` is ok only when Blutter exited 0 AND wrote new files under asm/ in this
        run: an explicit ``output_dir`` can hold an earlier run's output (pass-2 F-27, F-51).

        Blutter must be installed: https://github.com/worawit/blutter
        Requirements: Python + cmake + ninja + a C++20 compiler (Blutter builds a Dart VM per version)
        """
        so_path = args.get("so_path", "")
        apk_path = args.get("apk_path", "")
        abi = args.get("abi", "arm64-v8a")
        output_dir = args.get("output_dir", "")
        dart_version = args.get("dart_version", "")  # Blutter's tag, e.g. "3.4.2_android_arm64" — bypass auto-detect
        problem = _so_path_error("blutter", so_path)
        if problem:
            return problem

        # Locate blutter
        blutter_script: Optional[Path] = None
        for p in blutter_candidates():
            if p.exists():
                blutter_script = p
                break

        if blutter_script is None:
            return {
                "status": "missing_tool",
                "tool": "blutter",
                "error": "Blutter not found",
                "hint": (
                    "git clone https://github.com/worawit/blutter\n"
                    f"Run setup then move/symlink to {_tools_dir()}/blutter/"
                ),
            }

        # Prepare Blutter's input. Blutter accepts an .apk (it extracts the
        # arm64 libs itself) or a DIRECTORY holding libapp.so AND
        # libflutter.so — a bare libapp.so path is only valid together with
        # --dart-version. Passing the .so file without that flag made every
        # normal call die with "Cannot find libapp file".
        libapp_path: Optional[Path] = None
        prepared_dir = scratch_dir("flutter", f"input-{time.time_ns()}")
        _sweep_stale_staged_inputs()
        prepared_dir.mkdir(parents=True, exist_ok=True)

        try:
            if apk_path and Path(apk_path).exists():
                try:
                    with open_apk(apk_path) as zf:
                        app_entry = f"lib/{abi}/libapp.so"
                        flutter_entry = f"lib/{abi}/libflutter.so"
                        if app_entry not in zf.namelist():
                            return {"status": "error", "tool": "blutter",
                                    "error": f"APK has no {app_entry} for abi={abi}"}
                        app = _read_entry(zf, zf.getinfo(app_entry), entry_cap_mb())
                        if app is None:
                            return {"status": "error", "tool": "blutter",
                                    "error": f"{app_entry} exceeds ANDROID_RE_MCP_MAX_ENTRY_MB"}
                        flutter = None
                        if flutter_entry in zf.namelist():
                            flutter = _read_entry(zf, zf.getinfo(flutter_entry), entry_cap_mb())
                        if flutter is None and not dart_version:
                            return {
                                "status": "error", "tool": "blutter",
                                "error": (f"APK has no {flutter_entry} for abi={abi}; pass "
                                          "dart_version to run Blutter without libflutter.so"),
                            }
                except Exception as exc:  # noqa: BLE001
                    return {"status": "error", "tool": "blutter", "error": str(exc)}
                libapp_path = prepared_dir / "libapp.so"
                libapp_path.write_bytes(app)
                if flutter is not None:
                    (prepared_dir / "libflutter.so").write_bytes(flutter)
            elif so_path:
                libapp_path = Path(so_path)
                if not dart_version:
                    sibling = libapp_path.parent / "libflutter.so"
                    if not sibling.exists():
                        return {
                            "status": "error",
                            "tool": "blutter",
                            "error": (
                                f"Blutter needs libflutter.so next to {libapp_path.name}; "
                                "pass apk_path (both libs are in the APK) or pass "
                                "dart_version to run without libflutter"
                            ),
                        }
                    (prepared_dir / "libapp.so").write_bytes(libapp_path.read_bytes())
                    (prepared_dir / "libflutter.so").write_bytes(sibling.read_bytes())
            else:
                return {"status": "error", "tool": "blutter",
                        "error": "libapp.so not found — provide so_path or apk_path"}

            # --dart-version switches Blutter to its no-libflutter path, where the
            # positional input must be the libapp.so FILE. Otherwise it needs the
            # directory holding both libraries.
            blutter_input = libapp_path if dart_version else prepared_dir

            # Keep Blutter's output out of its input directory (the old default
            # put `blutter_out` inside the staged libapp/libflutter pair).
            out_dir = (Path(output_dir) if output_dir else
                       scratch_dir("blutter", f"out-{time.time_ns()}"))
            out_dir.mkdir(parents=True, exist_ok=True)

            # Build blutter command
            cmd = [sys.executable, str(blutter_script), str(blutter_input), str(out_dir)]
            if dart_version:
                cmd += ["--dart-version", dart_version]

            before = _tree_snapshot(out_dir)
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                stdin=subprocess.DEVNULL, start_new_session=(os.name != "nt"),
            )
            try:
                stdout, stderr = proc.communicate(timeout=_TIMEOUT_LONG)
            except subprocess.TimeoutExpired:
                # Kill the whole build group (blutter spawns cmake/ninja/clang grandchildren);
                # subprocess.run's timeout only killed the direct child.
                if os.name != "nt":
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.communicate(timeout=5)
                except Exception:  # noqa: BLE001
                    pass
                raise
            returncode = proc.returncode

            def found(*parts: str, directory: bool = False) -> Optional[str]:
                target = out_dir.joinpath(*parts)
                return str(target) if (target.is_dir() if directory else target.is_file()) else None

            output_files = {
                "asm_dir": found("asm", directory=True),
                "ida_script": found("ida_script", "addNames.py"),
                "frida_script": found("blutter_frida.js"),
                "pp_txt": found("pp.txt"),
                "objs_txt": found("objs.txt"),
            }
            after = _tree_snapshot(out_dir)
            wrote_asm = any(k.startswith("asm/") and before.get(k) != v for k, v in after.items())
            # F-62: blutter.py can exit 0 after its own analysis step failed
            # (live: "exception: Precompiled runtime requires a precompiled
            # snapshot" on a Dart 2.18.6 app), and it sends that diagnostic to
            # STDERR while the version banner goes to STDOUT — taking
            # `stdout or stderr` lost the exception line. Combine both streams
            # for the tail and carry it in the error text itself, the way F-60
            # does for Hermes.
            combined = ((stdout or "") + "\n" + (stderr or "")).strip()
            output = {
                "libapp_path": str(libapp_path),
                "output_dir": str(out_dir),
                "files": output_files,
                "raw_tail": combined[-2000:],
                "returncode": returncode,
                "note": (
                    "Load ida_script/addNames.py in IDA Pro to name the Dart functions; "
                    "blutter_frida.js is a Frida script template for the app."
                ),
            }
            tail = combined[-400:]
            if returncode != 0:
                return {"status": "error", "tool": "blutter", "output": output,
                        "error": (f"Blutter exited {returncode} — its output "
                                  f"ended with: {tail}")}
            if not wrote_asm:
                return {"status": "error", "tool": "blutter", "output": output,
                        "error": ("Blutter exited 0 but wrote no new files under asm/ in this "
                                  "run (anything already in the folder is from an earlier "
                                  f"run) — its output ended with: {tail}")}
            return {"status": "ok", "tool": "blutter", "output": output}
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "blutter",
                    "error": f"Blutter timed out after {_TIMEOUT_LONG:g}s (large app — try --dart-version to skip auto-detect)"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "blutter", "error": str(exc)}
        finally:
            # the staged libapp/libflutter copies are Blutter's input only;
            # leaving them behind leaked 15-30 MB per call under scratch/
            shutil.rmtree(prepared_dir, ignore_errors=True)
