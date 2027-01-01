"""
handlers/patcher.py — APK smali patching and Frida gadget injection handler.

Gaps covered:
  #6  smali_patch    — edit a specific class/method in decompiled smali
      inject_gadget  — embed frida-gadget .so into APK + rebuild + sign
"""

from __future__ import annotations

import logging
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_TIMEOUT = 120
_TIMEOUT_LONG = 300
# split deliveries inject_gadget accepts besides a directory of module APKs (as apk_merge_splits does)
_SPLIT_SUFFIXES = (".apks", ".xapk", ".apkm")
# the split name of a native-library config split, as bundletool names it, and the lib/ directory it carries
_CONFIG_SPLIT_ABIS = {"config.arm64_v8a": "arm64-v8a", "config.armeabi_v7a": "armeabi-v7a",
                      "config.x86_64": "x86_64", "config.x86": "x86"}


def gadget_storage(apk: Path, abi: str) -> Optional[dict]:
    """How lib/<abi>/libgadget.so is stored in *apk*: compression and data offset (4 KB/16 KB alignment).

    With extractNativeLibs="false" the package manager maps the library from the APK, so it must be
    stored at a page boundary (16 KB pages: GAP-23).
    """
    import struct
    import zipfile

    try:
        with zipfile.ZipFile(apk) as z:
            info = z.getinfo(f"lib/{abi}/libgadget.so")
        with open(apk, "rb") as fh:
            fh.seek(info.header_offset)
            header = fh.read(30)
    except (KeyError, OSError, zipfile.BadZipFile):
        return None
    name_len, extra_len = struct.unpack("<HH", header[26:30])
    offset = info.header_offset + 30 + name_len + extra_len
    stored = info.compress_type == zipfile.ZIP_STORED
    return {"entry": info.filename, "stored": stored, "offset": offset,
            "page_aligned": stored and offset % 4096 == 0, "aligned_16k": stored and offset % 16384 == 0}
from android_re_mcp.clitools import find_cli
from android_re_mcp.config import load_config, signer_jar
from android_re_mcp.handlers.signing import (
    align_apk,
    is_fresh,
    signer_output_candidates,
    sign_command,
    signing_config_error,
    snapshot_dir,
)
from android_re_mcp import guard
from android_re_mcp.paths import tools_dir

def _tools_dir() -> Path:
    """Late-bound tools dir (frozen at import time in 1.10.0, before an
    isolated-HOME fixture could apply)."""
    return tools_dir()


def _gadgets_dir() -> Path:
    return _tools_dir() / "gadgets"


def _check(name: str) -> bool:
    return find_cli(name) is not None


def _get_signing_config() -> dict:
    """Signing settings from the packaged defaults plus the user's config file."""
    cfg = dict(load_config().get("signing", {}))
    cfg["jar_path"] = str(signer_jar())
    return cfg


class PatcherHandler:
    """APK smali patching and gadget injection handler."""

    # =========================================================================
    # Gap #6 — smali_patch
    # =========================================================================

    def smali_patch(self, args: dict) -> dict:
        """Patch a specific smali class file.

        Finds the target class in a decompiled smali directory (from
        apktool), applies a regex or literal replacement, and writes
        the result back. Does NOT rebuild the APK — call apk_rebuild_sign
        after patching.

        Args:
            smali_dir:      apktool output directory
            class_name:     Java class name e.g. "com.example.Security"
            search:         string or regex pattern to find
            replace:        replacement string
            use_regex:      if true, treat search as regex (default false)
            method_name:    optional — restrict edit to this method only
        """
        smali_dir = Path(args.get("smali_dir", ""))
        class_name = args.get("class_name", "")
        search = args.get("search", "")
        replace = args.get("replace", "")
        use_regex = bool(args.get("use_regex", False))
        method_name = args.get("method_name", "")

        if not args.get("smali_dir") or not smali_dir.exists():
            return {"status": "error", "tool": "smali_patch",
                    "error": f"smali_dir '{smali_dir}' not found"}
        if not smali_dir.is_dir():
            return {"status": "error", "tool": "smali_patch", "reason": "not_a_directory",
                    "error": f"smali_dir '{smali_dir}' is a file; give the apktool output directory"}
        if not class_name or not search:
            return {"status": "error", "tool": "smali_patch",
                    "error": "Provide class_name and search pattern"}
        try:
            guard.check_class_name(class_name)
        except guard.GuardError as exc:
            return {"status": "error", "tool": "smali_patch", "error": str(exc)}

        # Locate the .smali file
        smali_file = self._find_smali(smali_dir, class_name)
        if smali_file is not None:
            try:
                guard.resolve_inside(smali_dir, smali_file, "the smali file")
            except guard.GuardError as exc:
                return {"status": "error", "tool": "smali_patch", "error": str(exc)}
        if smali_file is None:
            return {
                "status": "error",
                "tool": "smali_patch",
                "error": f"Smali file for class '{class_name}' not found in {smali_dir}",
                "hint": "Check the class name using search_strings() first.",
            }

        try:
            original = smali_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return {"status": "error", "tool": "smali_patch",
                    "error": f"cannot read '{smali_file}' as UTF-8 smali: {exc}"}

        try:
            if method_name:
                # Count within the method only: the method header can contain
                # the same substring in flags/descriptors, and a whole-file
                # count misreports what the patch actually touched.
                content, matches = self._patch_in_method(
                    original, method_name, search, replace, use_regex)
            else:
                content = self._do_replace(original, search, replace, use_regex)
                # R7-14.3: this ran the pattern unbounded — a bounded regex
                # refused here must not hang on findall either.
                matches = (self._bounded_count(search, original) if use_regex
                           else original.count(search))
            changes = content != original
        except ValueError as exc:
            return {"status": "error", "tool": "smali_patch", "error": str(exc)}

        if changes:
            # Backup original
            backup = smali_file.with_suffix(".smali.bak")
            if not backup.exists():
                backup.write_text(original, encoding="utf-8")
            smali_file.write_text(content, encoding="utf-8")

        return {
            "status": "ok",
            "tool": "smali_patch",
            "output": {
                "smali_file": str(smali_file),
                "class_name": class_name,
                "method_name": method_name or "(all methods)",
                "occurrences_found": matches,
                "patched": changes,
                "backup": str(smali_file.with_suffix(".smali.bak")) if changes else None,
                "next_step": "Call apk_rebuild_sign(smali_dir) to rebuild and sign the APK.",
            },
        }

    def _find_smali(self, smali_dir: Path, class_name: str) -> Optional[Path]:
        """Locate a smali file by Java class name, always inside *smali_dir*."""
        try:
            guard.check_class_name(class_name)
        except guard.GuardError:
            return None
        # Convert com.example.Foo → com/example/Foo.smali
        relative = class_name.replace(".", "/") + ".smali"
        # May be in smali/, smali_classes2/, smali_classes3/ — searched in
        # runtime dex order, which is numeric: lexicographic sorting puts
        # smali_classes10/ before smali_classes2/ and patched a class the
        # loader would never resolve from that dex.
        def dex_order(path: Path) -> tuple[int, int]:
            name = path.name
            if name == "smali":
                return (0, 0)
            m = re.fullmatch(r"smali_classes(\d+)", name)
            if m:
                return (1, int(m.group(1)))
            return (2, 0)  # unknown subdirs last

        for subdir in sorted(smali_dir.iterdir(), key=dex_order):
            if subdir.is_dir():
                candidate = subdir / relative
                try:
                    guard.resolve_inside(smali_dir, candidate, "the smali file")
                except guard.GuardError:
                    continue
                if candidate.exists():
                    return candidate
        # Direct match
        direct = smali_dir / relative
        try:
            guard.resolve_inside(smali_dir, direct, "the smali file")
        except guard.GuardError:
            return None
        return direct if direct.exists() else None

    _MAX_REGEX_LEN = 500
    _REGEX_TIMEOUT_S = 5

    def _do_replace(self, text: str, search: str, replace: str, use_regex: bool) -> str:
        if not use_regex:
            return text.replace(search, replace)
        # R7-14.3: re.sub with a catastrophic pattern (reproduced: (a+)+$
        # hung on a 60-char smali line) cannot be interrupted in-process —
        # a worker thread holds the GIL inside re's C loop, so even a
        # timed join never wakes. The sub runs in a killable child process
        # instead; the timeout kills it and the call answers with an error.
        import json
        import subprocess as sp
        import sys

        if len(search) > self._MAX_REGEX_LEN:
            raise ValueError(f"regex pattern longer than {self._MAX_REGEX_LEN} chars — refused")
        worker = (
            "import json, re, sys\n"
            "search, replace = json.loads(sys.argv[1]), json.loads(sys.argv[2])\n"
            "text = sys.stdin.read()\n"
            "sys.stdout.write(json.dumps(re.sub(search, replace, text)))\n"
        )
        try:
            proc = sp.run(
                [sys.executable, "-c", worker, json.dumps(search), json.dumps(replace)],
                input=text, capture_output=True, text=True, errors="replace",
                timeout=self._REGEX_TIMEOUT_S,
            )
        except sp.TimeoutExpired as exc:
            raise ValueError(
                f"regex took longer than {self._REGEX_TIMEOUT_S}s (catastrophic backtracking?) — refused") from exc
        if proc.returncode != 0:
            raise ValueError(f"bad regex: {(proc.stderr or 'unknown error').strip()[:200]}")
        return json.loads(proc.stdout)

    def _bounded_count(self, pattern: str, text: str) -> int:
        """findall count in the same killable child as the sub (R7-14.3)."""
        import json
        import subprocess as sp
        import sys

        worker = (
            "import json, re, sys\n"
            "pattern = json.loads(sys.argv[1])\n"
            "text = sys.stdin.read()\n"
            "sys.stdout.write(str(len(re.findall(pattern, text))))\n"
        )
        try:
            proc = sp.run(
                [sys.executable, "-c", worker, json.dumps(pattern)],
                input=text, capture_output=True, text=True, errors="replace",
                timeout=self._REGEX_TIMEOUT_S,
            )
        except sp.TimeoutExpired as exc:
            raise ValueError(
                f"regex took longer than {self._REGEX_TIMEOUT_S}s (catastrophic backtracking?) — refused") from exc
        if proc.returncode != 0:
            raise ValueError(f"bad regex: {(proc.stderr or 'unknown error').strip()[:200]}")
        return int(proc.stdout.strip() or 0)

    def _patch_in_method(self, text: str, method_name: str, search: str, replace: str,
                         use_regex: bool) -> tuple[str, int]:
        """Apply replacement only within the named method block.

        The method is matched on the smali header's exact ``name(`` site, not
        on any substring: `.method public isRooted()Z` and
        `.method public isRootedDevice(...)Z` are different methods, and a
        descriptor may carry the search text elsewhere in the header.
        Returns (patched_text, in-method occurrence count).
        """
        method_re = re.compile(
            r"(^[ \t]*\.method[^\n]*?\s" + re.escape(method_name) + r"\([^\n]*?\r?\n)"
            r"(.*?)"
            r"(^[ \t]*\.end method[ \t]*)(?=\r?$)",
            re.DOTALL | re.MULTILINE,
        )
        count = 0

        def patch_body(m: re.Match) -> str:
            nonlocal count
            header, body, footer = m.group(1), m.group(2), m.group(3)
            count += (self._bounded_count(search, body) if use_regex
                      else body.count(search))
            patched_body = self._do_replace(body, search, replace, use_regex)
            return header + patched_body + footer

        return method_re.sub(patch_body, text), count

    # =========================================================================
    # Gap #6 — inject_gadget
    # =========================================================================

    def inject_gadget(self, args: dict) -> dict:
        """Embed frida-gadget into an APK and rebuild + sign it.

        The full workflow:
        1. Decompile APK with apktool
        2. Copy frida-gadget .so into lib/<abi>/
        3. Find Application.onCreate (or main Activity) and inject System.loadLibrary
        4. Rebuild with apktool
        5. Sign with uber-apk-signer

        Args:
            apk_path:       path to the target APK
            abi:            arm64-v8a | armeabi-v7a | x86_64 | x86
            gadget_path:    path to frida-gadget .so (optional — auto-detect from ~/tools/gadgets/)
            gadget_config:  frida-gadget config JSON (optional — defaults to listen mode)
            output_apk:     output APK path (optional)
        """
        from android_re_mcp.handlers.apktoolbin import resolve_apktool

        resolved = resolve_apktool("inject_gadget")
        if isinstance(resolved, dict):
            return resolved
        prefix, _version = resolved

        # inject_gadget always signs; a config.toml that exists but cannot be loaded may hold the
        # keystore, so stop before any work instead of debug-signing silently (pass-2 F-33)
        refused = signing_config_error()
        if refused is not None:
            return {**refused, "tool": "inject_gadget"}

        apk_path = Path(args.get("apk_path", ""))
        # Guard aliases (arm64/arm) are accepted at the guard layer for the
        # other ABI-taking tools; the APK directory names are only the four
        # real Android ABIs. Normalize here and refuse unknown values instead
        # of silently writing lib/arm64/ or lib/arm/.
        abi_dirs = {
            "arm64-v8a": "arm64-v8a", "arm64": "arm64-v8a",
            "armeabi-v7a": "armeabi-v7a", "arm": "armeabi-v7a",
            "x86_64": "x86_64", "x86": "x86",
        }
        gadget_path_arg = args.get("gadget_path", "")
        gadget_config = args.get("gadget_config", "")
        output_apk = args.get("output_apk", "")

        if not apk_path.exists():
            return {"status": "error", "tool": "inject_gadget",
                    "error": f"APK not found: {apk_path}"}
        if apk_path.is_dir() or apk_path.suffix.lower() in _SPLIT_SUFFIXES:
            return self._inject_split(apk_path, args, prefix, args.get("output_dir") or "")

        # The gadget must match the ABI the app already runs as: a lib/arm64-v8a/ gadget in a 32-bit-only
        # app makes Android run it as 64-bit, and the app's own armeabi-v7a libraries then fail to load.
        app_abis = self._apk_abis(apk_path)
        warnings: list[str] = []
        if args.get("abi") is None:
            abi = next((a for a in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86") if a in app_abis), "arm64-v8a")
            if abi in app_abis:
                abi_source = "the APK's own native libraries"
            elif app_abis:
                abi_source = f"default fallback (the APK has only non-gadget ABIs: {', '.join(sorted(app_abis))})"
            else:
                abi_source = "default (the APK has no native libraries)"
        else:
            abi = abi_dirs.get(str(args.get("abi")))
            if abi is None:
                return {"status": "error", "tool": "inject_gadget",
                        "error": ("abi must be one of " + ", ".join(sorted(abi_dirs)))}
            abi_source = "the abi argument"
        if app_abis and abi not in app_abis:
            warnings.append(f"the APK's native libraries are for {', '.join(sorted(app_abis))}, not {abi}: "
                            f"with the gadget in lib/{abi}/ Android runs the app as {abi} and its own "
                            "libraries no longer load")

        # 1. Find or verify gadget .so
        if gadget_path_arg and not Path(gadget_path_arg).is_file():
            return {"status": "error", "tool": "inject_gadget",
                    "error": f"gadget_path '{gadget_path_arg}' not found"}
        gadget_so = self._find_gadget(gadget_path_arg, abi)
        if gadget_so is None:
            return {
                "status": "missing_tool",
                "tool": "inject_gadget",
                "error": f"frida-gadget .so for abi={abi} not found",
                "hint": (
                    f"Download from github.com/frida/frida/releases and place in {_gadgets_dir()}/\n"
                    "OR use frida_server_push with the matching frida version."
                ),
            }

        # 2. Decompile
        work_dir = apk_path.parent / (apk_path.stem + "_gadget_work")
        try:
            proc = subprocess.run(
                [*prefix, "d", str(apk_path), "-o", str(work_dir), "-f"],
                capture_output=True, text=True, errors="replace", timeout=_TIMEOUT_LONG,
                       stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                return {"status": "error", "tool": "inject_gadget",
                        "error": f"apktool decompile failed: {proc.stderr}"}
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "inject_gadget", "error": "apktool timed out"}

        # 3. Copy gadget into lib/<abi>/
        lib_dir = work_dir / "lib" / abi
        lib_dir.mkdir(parents=True, exist_ok=True)
        gadget_dest = lib_dir / "libgadget.so"
        shutil.copy2(str(gadget_so), str(gadget_dest))

        # Optional: write gadget config JSON
        if gadget_config:
            config_dest = lib_dir / "libgadget.config.so"
            config_dest.write_text(gadget_config, encoding="utf-8")
        else:
            # Default: listen mode on port 27042
            config_dest = lib_dir / "libgadget.config.so"
            config_dest.write_text(
                '{"interaction":{"type":"listen","address":"127.0.0.1","port":27042}}\n',
                encoding="utf-8",
            )

        # extractNativeLibs="false": the package manager maps libraries straight from the APK, so the
        # gadget must be stored (the signer's zipalign -p then puts it on a 4 KB boundary)
        stored_libs = self._keep_libs_stored(work_dir)
        added_internet = self._ensure_internet(work_dir, config_dest.read_text(encoding="utf-8"))

        # 4. Inject System.loadLibrary("gadget") into the manifest's class
        try:
            patched_class = self._inject_loadlibrary(work_dir)
        except UnicodeDecodeError as exc:
            return {"status": "error", "tool": "inject_gadget",
                    "error": (f"gadget target smali is not valid UTF-8 ({exc}) — "
                              "refusing to patch it with dropped bytes")}
        if patched_class is None:
            return {"status": "error", "tool": "inject_gadget",
                    "error": ("no gadget target could be resolved from AndroidManifest.xml "
                              "(no application class and no launcher activity) — "
                              "inject System.loadLibrary(\"gadget\") manually")}

        # 5. Rebuild
        out_apk_unsigned = apk_path.parent / (apk_path.stem + "_gadget_unsigned.apk")
        try:
            proc = subprocess.run(
                [*prefix, "b", str(work_dir), "-o", str(out_apk_unsigned)],
                capture_output=True, text=True, errors="replace", timeout=_TIMEOUT_LONG,
                       stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                return {"status": "error", "tool": "inject_gadget",
                        "error": f"apktool rebuild failed: {proc.stderr}"}
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "inject_gadget", "error": "apktool rebuild timed out"}

        # 6. Sign
        cfg = _get_signing_config()
        jar_path = cfg.get("jar_path", "uber-apk-signer.jar")
        final_apk = Path(output_apk) if output_apk else apk_path.parent / (apk_path.stem + "_gadget.apk")

        signed_ok = False
        sign_error = ""
        idsig: str | None = None
        if Path(jar_path).exists() and _check("java"):
            # the same keystore-aware command apk_sign uses (R7-9a)
            # pre-align for 16 KB pages, then sign without the signer's zipalign -p (GAP-23)
            aligned_dir = Path(tempfile.mkdtemp(prefix="gadget-align-", dir=str(apk_path.parent)))
            to_sign = aligned_dir / out_apk_unsigned.name
            try:
                aligned_by = align_apk(out_apk_unsigned, to_sign)
                skip_zipalign = True
            except (OSError, zipfile.BadZipFile, ValueError, RuntimeError) as exc:
                to_sign, skip_zipalign = out_apk_unsigned, False
                aligned_by = f"not pre-aligned ({exc}); the signer's zipalign -p ran"
            sign_cmd = sign_command(str(to_sign), out_dir=str(apk_path.parent), skip_zipalign=skip_zipalign)
            # snapshot the output dir (name, mtime_ns, size) so only a NEW
            # or CHANGED file can count as the signed output (R8-4: a stale
            # file from an earlier failed run was accepted verbatim)
            before = snapshot_dir(apk_path.parent)
            try:
                sp = subprocess.run(sign_cmd, capture_output=True, text=True, errors="replace", timeout=_TIMEOUT, stdin=subprocess.DEVNULL)
                if sp.returncode == 0:
                    # uber-apk-signer names the output
                    # '<unsigned-stem>-aligned-debugSigned.apk' — capital S,
                    # which the 1.10.0 lowercase glob never matched; find it
                    # case-insensitively and require exactly one match that
                    # exists before claiming the APK is signed
                    candidates = signer_output_candidates(apk_path.parent, to_sign)
                    matches = [c for c in candidates if is_fresh(c, before)]
                    if len(matches) == 1 and matches[0].exists():
                        # L3: the signer may also write apksigner's v4 sidecar
                        # '<signed>.apk.idsig'; capture it before the rename so
                        # it can follow the APK (incremental installs need it).
                        sidecar = matches[0].with_name(matches[0].name + ".idsig")
                        # shutil.move survives a signer output that lands on
                        # another filesystem (Path.rename raises EXDEV there)
                        shutil.move(str(matches[0]), str(final_apk))
                        if sidecar.is_file():
                            idsig_path = Path(str(final_apk) + ".idsig")
                            shutil.move(str(sidecar), str(idsig_path))
                            idsig = str(idsig_path)
                        signed_ok = True
                    else:
                        sign_error = (
                            f"the signer exited 0 but {len(matches)} fresh signed outputs matched "
                            f"({len(candidates)} pre-existing file(s) not counted); expected exactly "
                            "one new '<unsigned>-aligned-*Signed.apk'")
                else:
                    # strip the JVM's 'Picked up JAVA_TOOL_OPTIONS…' banner
                    # (and any other 'Picked up ' notice) so the real signer
                    # error is the first thing the caller reads; the full
                    # text otherwise stays untruncated.
                    sign_error = "\n".join(
                        line for line in (sp.stderr or sp.stdout or "").splitlines()
                        if not line.startswith("Picked up "))
            except Exception as exc:  # noqa: BLE001
                sign_error = str(exc)
            finally:
                shutil.rmtree(aligned_dir, ignore_errors=True)
        else:
            sign_error = "uber-apk-signer not configured. Sign manually."
            aligned_by = None

        storage = gadget_storage(final_apk, abi) if signed_ok else None
        if storage and stored_libs and not storage.get("page_aligned"):
            warnings.append("extractNativeLibs is false but the signed gadget is not stored on a 4 KB boundary: "
                            "the install fails; check the signer's zipalign")
        elif storage and stored_libs and not storage.get("aligned_16k"):
            warnings.append("the signed gadget is stored on a 4 KB but not a 16 KB boundary: it will not load on "
                            "a 16 KB-page device")
        return {
            "status": "ok",
            "tool": "inject_gadget",
            "output": {
                "gadget_so": str(gadget_so),
                "aligned_by": aligned_by,
                "abi": abi,
                "abi_source": abi_source,
                **({"warnings": warnings} if warnings else {}),
                "extract_native_libs": not stored_libs,
                "gadget_storage": storage,
                **({"added_permission": "android.permission.INTERNET"} if added_internet else {}),
                "work_dir": str(work_dir),
                "patched_class": patched_class,
                "unsigned_apk": str(out_apk_unsigned),
                "signed_apk": str(final_apk) if signed_ok else None,
                "signed": signed_ok,
                "idsig": idsig,
                "sign_error": sign_error or None,
                "install_command": f"adb install -r {final_apk}" if signed_ok else None,
                "note": (
                    "Start frida-gadget listener: frida -H 127.0.0.1:27042"
                    if signed_ok else "Sign the APK first, then reinstall."
                ),
            },
        }

    @staticmethod
    def _ensure_internet(work_dir: Path, gadget_config: str) -> bool:
        """Add android.permission.INTERNET when the gadget opens a socket and the app lacks it.

        Without it the gadget loads but logs "Failed to start: Unable to create socket: Operation not
        permitted" (seen on f982678d, GAP-24). Returns True when the permission was added.
        """
        import json

        try:
            kind = ((json.loads(gadget_config) or {}).get("interaction") or {}).get("type", "listen")
        except (ValueError, AttributeError):
            return False
        if kind not in ("listen", "connect"):
            return False
        manifest = work_dir / "AndroidManifest.xml"
        try:
            text = manifest.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return False
        if re.search(r'<uses-permission[^>]*android:name="android\.permission\.INTERNET"', text):
            return False
        start = re.search(r"<manifest\b[^>]*>", text)
        if start is None:
            return False
        line = '<uses-permission android:name="android.permission.INTERNET"/>'
        manifest.write_text(text[:start.end()] + "\n    " + line + text[start.end():], encoding="utf-8")
        return True

    @staticmethod
    def _keep_libs_stored(work_dir: Path) -> bool:
        """When the decoded manifest says extractNativeLibs="false", make apktool store .so files.

        Returns True when the manifest asks for that. apktool's doNotCompress lists extensions.
        """
        manifest = work_dir / "AndroidManifest.xml"
        try:
            text = manifest.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        if not re.search(r'android:extractNativeLibs="false"', text):
            return False
        yml = work_dir / "apktool.yml"
        try:
            lines = yml.read_text(encoding="utf-8").splitlines()
        except OSError:
            return True
        if "doNotCompress:" in lines:
            at = lines.index("doNotCompress:") + 1
            listed = set()
            while at < len(lines) and lines[at].startswith("- "):
                listed.add(lines[at][2:].strip())
                at += 1
            if "so" not in listed:
                lines.insert(lines.index("doNotCompress:") + 1, "- so")
        else:
            lines += ["doNotCompress:", "- so"]
        yml.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return True

    @staticmethod
    def _split_parts(source: Path, dest: Path) -> "list[Path] | str":
        """Copy the module APKs of a split delivery into *dest*; an error string when it is not one."""
        import zipfile

        dest.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            found = sorted(p for p in source.iterdir() if p.is_file() and p.suffix.lower() == ".apk")
            for p in found:
                shutil.copy2(p, dest / p.name)
        else:
            try:
                with zipfile.ZipFile(source) as z:
                    members = [i for i in z.infolist() if i.filename.lower().endswith(".apk") and not i.is_dir()]
                    names = [Path(i.filename).name for i in members]
                    if len(set(names)) != len(names):
                        return "two module APKs in the bundle share a file name; unpack it by hand"
                    for info, name in zip(members, names, strict=True):
                        if info.file_size > 2 << 30:
                            return f"{info.filename} is larger than 2 GiB"
                        with z.open(info) as src, open(dest / name, "wb") as out:
                            shutil.copyfileobj(src, out)
            except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
                return f"not a readable bundle ({exc})"
        return sorted(dest.glob("*.apk"))

    @staticmethod
    def _part_manifest(apk: Path) -> Optional[dict]:
        import zipfile

        from android_re_mcp.handlers.apkscan import entry_cap_mb, open_apk, read_entry_ex
        from android_re_mcp.handlers.sweep import _parse_xml_bytes

        try:
            with open_apk(apk) as z:
                data, _reason = read_entry_ex(z, z.getinfo("AndroidManifest.xml"), entry_cap_mb())
        except (zipfile.BadZipFile, KeyError, OSError, RuntimeError):
            return None
        root = _parse_xml_bytes(data) if data is not None else None
        if root is None:
            return None
        android = "{http://schemas.android.com/apk/res/android}"
        app = root.find("application")
        return {"split": root.get("split"), "package": root.get("package"),
                "version_code": root.get(android + "versionCode"),
                "extract_native_libs": None if app is None else app.get(android + "extractNativeLibs")}

    def _inject_split(self, source: Path, args: dict, prefix: list, output_dir: str = "") -> dict:
        """inject_gadget on a split delivery (GAP-24): the gadget goes into split_config.<abi>.apk, the
        loadLibrary call into the base, and every part is signed with the same key."""
        import tempfile
        import zipfile

        from android_re_mcp.handlers.signing import SigningHandler
        from android_re_mcp.paths import scratch_dir

        def fail(error: str, reason: str = "error", **extra) -> dict:
            return {"status": "error", "tool": "inject_gadget", "reason": reason, "error": error, **extra}

        out_dir = Path(output_dir or source.parent / f"{source.stem}_gadget")
        if out_dir.exists() and any(out_dir.iterdir()):
            return fail(f"output_dir '{out_dir}' exists and is not empty; choose a new one", "output_exists")
        work = Path(tempfile.mkdtemp(prefix="gadget-split-", dir=scratch_dir("gadget")))
        parts = self._split_parts(source, work / "parts")
        if isinstance(parts, str):
            return fail(parts, "not_a_bundle")
        if len(parts) < 2:
            return fail(f"'{source}' holds {len(parts)} module APK(s); a split delivery has a base and at least "
                        "one split (pass a single APK as apk_path)", "not_a_bundle")
        manifests = {p: self._part_manifest(p) for p in parts}
        unreadable = [p.name for p, m in manifests.items() if m is None]
        if unreadable:
            return fail(f"no readable AndroidManifest.xml in {', '.join(unreadable)}", "not_a_bundle")
        bases = [p for p, m in manifests.items() if not m["split"]]
        if len(bases) != 1:
            return fail(f"expected one base APK (no split attribute), found {len(bases)}: "
                        + ", ".join(p.name for p in bases), "not_a_bundle")
        base = bases[0]
        packages = {m["package"] for m in manifests.values()}
        if len(packages) != 1:
            return fail(f"the parts name different packages: {', '.join(sorted(map(str, packages)))}", "not_a_bundle")
        abi_splits = {_CONFIG_SPLIT_ABIS[m["split"]]: p for p, m in manifests.items()
                      if m["split"] in _CONFIG_SPLIT_ABIS}
        app_abis = set(abi_splits) | self._apk_abis(base)
        chosen = self._choose_abi(args.get("abi"), app_abis)
        if isinstance(chosen, dict):
            return chosen
        abi, abi_source, warnings = chosen
        gadget_path_arg = args.get("gadget_path", "")
        if gadget_path_arg and not Path(gadget_path_arg).is_file():
            return fail(f"gadget_path '{gadget_path_arg}' not found")
        gadget_so = self._find_gadget(gadget_path_arg, abi)
        if gadget_so is None:
            return {"status": "missing_tool", "tool": "inject_gadget",
                    "error": f"frida-gadget .so for abi={abi} not found",
                    "hint": f"Download from github.com/frida/frida/releases and place in {_gadgets_dir()}/"}
        gadget_config = args.get("gadget_config") or \
            '{"interaction":{"type":"listen","address":"127.0.0.1","port":27042}}\n'
        target = abi_splits.get(abi, base)

        # base: decode, load the gadget from the launcher/application class, rebuild
        decoded = work / "base_decoded"
        try:
            proc = subprocess.run([*prefix, "d", str(base), "-o", str(decoded), "-f"], capture_output=True,
                                  text=True, errors="replace", timeout=_TIMEOUT_LONG, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return fail("apktool timed out decoding the base", "timeout")
        if proc.returncode != 0:
            return fail(f"apktool decompile of {base.name} failed: {proc.stderr}")
        if target == base:
            lib_dir = decoded / "lib" / abi
            lib_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(gadget_so, lib_dir / "libgadget.so")
            (lib_dir / "libgadget.config.so").write_text(gadget_config, encoding="utf-8")
            self._keep_libs_stored(decoded)
            if abi_splits:
                warnings.append(f"no split_config for {abi}: the gadget went into the base, beside config splits "
                                f"for {', '.join(sorted(abi_splits))}")
        added_internet = self._ensure_internet(decoded, gadget_config)
        try:
            patched_class = self._inject_loadlibrary(decoded)
        except UnicodeDecodeError as exc:
            return fail(f"gadget target smali is not valid UTF-8 ({exc})")
        if patched_class is None:
            return fail("no gadget target could be resolved from the base's AndroidManifest.xml (no application "
                        "class and no launcher activity)")
        rebuilt = work / "rebuilt" / base.name
        rebuilt.parent.mkdir()
        try:
            proc = subprocess.run([*prefix, "b", str(decoded), "-o", str(rebuilt)], capture_output=True,
                                  text=True, errors="replace", timeout=_TIMEOUT_LONG, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return fail("apktool timed out rebuilding the base", "timeout")
        if proc.returncode != 0 or not rebuilt.is_file():
            return fail(f"apktool rebuild of {base.name} failed: {proc.stderr}")

        to_sign = {base.name: rebuilt}
        if target != base:
            # the config split: copy every entry but the old signature, add the gadget beside the app's libs
            from android_re_mcp.handlers.apkscan import entry_cap_mb, read_entry_ex, skip_reason_text

            patched = work / "rebuilt" / target.name
            cap = entry_cap_mb()
            with zipfile.ZipFile(target) as src:
                stored = manifests[target]["extract_native_libs"] == "false" or any(
                    i.filename.endswith(".so") and i.compress_type == zipfile.ZIP_STORED for i in src.infolist())
                mode = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
                with zipfile.ZipFile(patched, "w") as dst:
                    for info in src.infolist():
                        if info.filename.upper().startswith("META-INF/") and info.filename.upper().endswith(
                                (".SF", ".RSA", ".DSA", ".EC", "MANIFEST.MF")):
                            continue
                        data, reason = read_entry_ex(src, info, cap)
                        if data is None:
                            return fail(f"{target.name}: {info.filename} is {skip_reason_text(reason, cap)}; "
                                        "raise ANDROID_RE_MCP_MAX_ENTRY_MB for a larger library", "unreadable_entry")
                        dst.writestr(info, data, compress_type=info.compress_type)
                    dst.write(gadget_so, f"lib/{abi}/libgadget.so", compress_type=mode)
                    dst.writestr(zipfile.ZipInfo(f"lib/{abi}/libgadget.config.so", (1981, 1, 1, 1, 1, 2)),
                                 gadget_config, compress_type=mode)
            to_sign[target.name] = patched
        order = [base.name] + sorted(n for n in (p.name for p in parts) if n != base.name)
        inputs = [str(to_sign.get(name, work / "parts" / name)) for name in order]
        signed = SigningHandler().sign_set(inputs)
        if signed.get("status") != "ok":
            return {**signed, "tool": "inject_gadget",
                    "error": f"signing the set failed: {signed.get('error')}",
                    "output": {"work_dir": str(work), "unsigned": inputs}}
        out_dir.mkdir(parents=True, exist_ok=True)
        final = []
        for name, one in zip(order, signed["output"]["signed"], strict=True):
            dest = out_dir / name
            shutil.move(one["signed_path"], dest)
            final.append(str(dest))
        storage = gadget_storage(out_dir / target.name, abi)
        stores_libs = manifests[base]["extract_native_libs"] == "false"
        if stores_libs and storage and not storage.get("page_aligned"):
            warnings.append("extractNativeLibs is false but the signed gadget is not stored on a 4 KB boundary: "
                            "the install fails; check the signer's zipalign")
        elif stores_libs and storage and not storage.get("aligned_16k"):
            warnings.append("the signed gadget is stored on a 4 KB but not a 16 KB boundary: it will not load on "
                            "a 16 KB-page device")
        return {
            "status": "ok",
            "tool": "inject_gadget",
            "output": {
                "input_kind": "directory" if source.is_dir() else "bundle",
                "package": packages.pop(),
                "parts": order,
                "base": base.name,
                "gadget_in": target.name,
                "abi_splits": {k: v.name for k, v in sorted(abi_splits.items())},
                "gadget_so": str(gadget_so),
                "abi": abi,
                "abi_source": abi_source,
                **({"warnings": warnings} if warnings else {}),
                "extract_native_libs": not stores_libs,
                "gadget_storage": storage,
                **({"added_permission": "android.permission.INTERNET"} if added_internet else {}),
                "patched_class": patched_class,
                "output_dir": str(out_dir),
                "signed_apks": final,
                "signed": True,
                "signer": signed["output"]["signer"],
                "install": {"tool": "adb_install", "apk_paths": final},
                "note": ("install every part together (adb_install apk_paths); a part signed with another key "
                         "fails with INSTALL_FAILED_INVALID_APK. Then connect with frida -H 127.0.0.1:27042 after "
                         "adb forward tcp:27042 tcp:27042"),
                "work_dir": str(work),
            },
        }

    @staticmethod
    def _choose_abi(abi_arg, app_abis: set) -> "tuple[str, str, list] | dict":
        abi_dirs = {"arm64-v8a": "arm64-v8a", "arm64": "arm64-v8a", "armeabi-v7a": "armeabi-v7a",
                    "arm": "armeabi-v7a", "x86_64": "x86_64", "x86": "x86"}
        warnings: list[str] = []
        if abi_arg is None:
            abi = next((a for a in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86") if a in app_abis), "arm64-v8a")
            if abi in app_abis:
                source = "the app's own native libraries"
            elif app_abis:
                source = f"default fallback (the app has only non-gadget ABIs: {', '.join(sorted(app_abis))})"
            else:
                source = "default (the app has no native libraries)"
        else:
            abi = abi_dirs.get(str(abi_arg))
            if abi is None:
                return {"status": "error", "tool": "inject_gadget",
                        "error": "abi must be one of " + ", ".join(sorted(abi_dirs))}
            source = "the abi argument"
        if app_abis and abi not in app_abis:
            warnings.append(f"the app's native libraries are for {', '.join(sorted(app_abis))}, not {abi}: with the "
                            f"gadget in lib/{abi}/ Android runs the app as {abi} and its own libraries no longer load")
        return abi, source, warnings

    def _find_gadget(self, explicit_path: str, abi: str) -> Optional[Path]:
        """Find the frida-gadget .so for the given ABI."""
        if explicit_path:
            return Path(explicit_path) if Path(explicit_path).is_file() else None

        abi_map = {
            "arm64-v8a": "android-arm64",
            "armeabi-v7a": "android-arm",
            "x86_64": "android-x86_64",
            "x86": "android-x86",
        }
        # inject_gadget normalizes/refuses abi before this point
        arch = abi_map[abi]

        if _gadgets_dir().exists():
            for f in sorted(_gadgets_dir().glob(f"frida-gadget-*-{arch}*.so"), reverse=True):
                # "android-arm*" also globs arm64 files, "android-x86*" x86_64 ones
                if re.search(rf"{arch}(?![A-Za-z0-9_])", f.name):
                    return f

        return None

    _LOAD_SMALI = (
        "    const-string v0, \"gadget\"\n"
        "    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n"
    )

    def _gadget_target_smali(self, work_dir: Path) -> Optional[Path]:
        """The class that loads the gadget: the manifest's application
        class, else the launcher activity (R7-9b). 1.10.0 grabbed a file
        literally named Application.smali/App.smali, else the FIRST smali
        with a constructor — often a library class that never loads."""
        import xml.etree.ElementTree as ET

        manifest = work_dir / "AndroidManifest.xml"
        if not manifest.is_file():
            return None
        try:
            root = ET.parse(manifest).getroot()
        except ET.ParseError:
            return None
        android = "{http://schemas.android.com/apk/res/android}"
        pkg = root.get("package", "")

        app_name = root.find("application").get(f"{android}name") \
            if root.find("application") is not None else None
        if not app_name:
            return self._launcher_target(work_dir, root, pkg)

        # '.MyApp' is relative to the package; 'MyApp' too; otherwise absolute
        if app_name.startswith("."):
            class_name = pkg + app_name
        elif "." in app_name:
            class_name = app_name
        else:
            class_name = f"{pkg}.{app_name}"
        found = self._find_smali(work_dir, class_name)
        if found is not None:
            return found
        # the declared application class was not decompiled into smali
        # (multidex gaps, R8 stripping) — the launcher activity is still a
        # valid injection target
        return self._launcher_target(work_dir, root, pkg)

    def _launcher_target(self, work_dir: Path, root, pkg: str) -> Optional[Path]:
        """The launcher activity's smali, via the MAIN/LAUNCHER intent filter."""
        android = "{http://schemas.android.com/apk/res/android}"
        application = root.find("application")
        components = list(application) if application is not None else []
        for activity in components:
            if activity.tag not in ("activity", "activity-alias"):
                continue
            for filt in activity.iter("intent-filter"):
                actions = {a.get(f"{android}name") for a in filt.findall("action")}
                categories = {c.get(f"{android}name") for c in filt.findall("category")}
                if "android.intent.action.MAIN" in actions and \
                        "android.intent.category.LAUNCHER" in categories:
                    # an <activity-alias> launches its targetActivity, which is the class that runs
                    app_name = activity.get(f"{android}targetActivity" if activity.tag == "activity-alias"
                                            else f"{android}name")
                    if not app_name:
                        continue
                    if app_name.startswith("."):
                        class_name = pkg + app_name
                    elif "." in app_name:
                        class_name = app_name
                    else:
                        class_name = f"{pkg}.{app_name}"
                    found = self._find_smali(work_dir, class_name)
                    if found is not None:
                        return found
        return None

    @staticmethod
    def _inject_into_clinit(content: str) -> str:
        """The load code goes into <clinit> at its top (R7-9b), keeping the original body.

        A const-string at the top is a dead store for any existing v0 —
        registers are always written before read in verifiable smali, so
        nothing live is clobbered. <clinit> is created when the class has
        none. The header matches any flags before <clinit>()V and CRLF, and
        .locals/.registers is found past comments and blank lines, so an
        existing <clinit> is never duplicated (apktool keeps only one when
        rebuilding, which silently dropped the original static init).
        """
        load_block = PatcherHandler._LOAD_SMALI
        nl = "\r\n" if "\r\n" in content else "\n"
        load_block = load_block.replace("\n", nl)
        clinit = re.search(r"^[ \t]*\.method\b[^\n]*?\s<clinit>\(\)V[ \t]*\r?$", content, re.MULTILINE)
        if clinit is None:
            new_method = (
                ".method static constructor <clinit>()V" + nl
                + "    .locals 1" + nl
                + load_block +
                "    return-void" + nl
                + ".end method" + nl + nl
            )
            first_method = re.search(r"^[ \t]*\.method\b", content, re.MULTILINE)
            if first_method:
                return content[:first_method.start()] + new_method + content[first_method.start():]
            # no methods at all: append the new <clinit> at the end of the class file
            sep = "" if content.endswith(("\n", "\r")) else nl
            return content + sep + new_method

        end_m = re.search(r"^[ \t]*\.end method[ \t]*\r?$", content[clinit.end():], re.MULTILINE)
        method_stop = clinit.end() + end_m.start() if end_m else len(content)
        pos = clinit.end()
        while pos < method_stop:
            nl_idx = content.find("\n", pos, method_stop)
            line_end = method_stop if nl_idx == -1 else nl_idx + 1
            line = content[pos:line_end]
            stripped = line.strip()
            m = re.match(r"^\.(?:locals|registers)\s+(\d+)\b", stripped)
            if m:
                need = max(1, int(m.group(1)))
                new_line = re.sub(r"(\.(?:locals|registers)\s+)\d+",
                                  rf"\g<1>{need}", line, count=1)
                if new_line.endswith(("\n", "\r")):
                    return content[:pos] + new_line + load_block + content[line_end:]
                return content[:pos] + new_line + nl + load_block + content[line_end:]
            if stripped and not stripped.startswith("#") and not stripped.startswith("."):
                # First instruction with no .locals/.registers directive: add one.
                return content[:pos] + "    .locals 1" + nl + load_block + content[pos:]
            pos = line_end
        # Only blank/comment lines before .end method
        insert_at = method_stop
        prefix = "" if insert_at > 0 and content[insert_at - 1] == "\n" else nl
        return content[:insert_at] + prefix + "    .locals 1" + nl + load_block + content[insert_at:]

    @staticmethod
    def _apk_abis(apk_path: Path) -> set[str]:
        """The ABIs the APK carries native libraries for (lib/<abi>/*.so)."""
        from android_re_mcp.handlers.apkscan import open_apk

        try:
            with open_apk(apk_path) as zf:
                names = zf.namelist()
        except Exception:  # noqa: BLE001 - apktool reports an unreadable APK itself
            return set()
        return {parts[1] for parts in (name.split("/") for name in names)
                if len(parts) == 3 and parts[0] == "lib" and parts[2].endswith(".so")}

    def _inject_loadlibrary(self, work_dir: Path) -> Optional[str]:
        """Returns the patched smali path, or None when no target resolves."""
        target_file = self._gadget_target_smali(work_dir)
        if target_file is None:
            return None

        content = target_file.read_text(encoding="utf-8")  # strict: dropped
        # bytes here corrupt the smali silently and still build
        new_content = self._inject_into_clinit(content)
        if new_content == content:
            return None
        target_file.write_text(new_content, encoding="utf-8")
        return str(target_file)
