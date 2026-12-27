"""
handlers/apkeditor.py — split-APK delivery merge, wrapped around APKEditor `m`.

android-re-mcp can analyze a single APK but not a split-only delivery
(``.apks``/``.xapk``/``.apkm`` or a directory of module APKs): apktool,
jadx and androguard all need the merged artifact. APKEditor's ``m``
(arsc/AXML machinery in ARSCLib, Apache-2.0) is the one command here with
standalone value; everything else it offers is either covered
(``d``/``b``/``info`` vs apktool/jadx), invalid for our use
(``b -t sig`` "signature restore" fails apksigner verification even for an
unmodified rebuild), or a RE-toolkit should not emit (`p` protect).

Contract (verified against the released 1.4.9 jar, 2026-12-01):
- output-only: ``output_apk`` must not exist; merging changes the package
  form, so there is no in-place mode,
- ``-clean-meta`` is always passed: without it the merged APK inherits the
  base module's stale v2/v3 signing block and fails apksigner verification
  (``DOES NOT VERIFY / CHUNKED_SHA256 digest mismatch``); the output is
  unsigned and ready for ``apk_sign``,
- the input is copied to a private scratch directory first — the jar
  extracts bundle members to ``tmp_<hash>`` next to its input,
- APKEditor's protected-input path exits 0 WITHOUT writing an output file,
  so the handler pre-flights the marker paths itself (no jar needed) and
  treats "exit 0, no output" as a failure,
- post-merge verification uses aapt2 dump badging when aapt2 is available
  and degrades to ``unavailable`` when it is not.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Optional

from android_re_mcp.clitools import find_cli
from android_re_mcp.handlers.apkscan import open_apk
from android_re_mcp.handlers.caps import cap_items
from android_re_mcp.handlers.zipstruct import apkeditor_markers
from android_re_mcp.paths import scratch_dir

_TIMEOUT_MERGE = 900
_LOG_TAIL_SHOWN = 40


def _sha256_file(path: Path) -> str:
    """Streaming SHA-256; never loads a multi-GB bundle into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _missing() -> dict:
    return {
        "status": "missing_tool",
        "tool": "apkeditor",
        "error": "APKEditor.jar (or java) not found. Run install_tool('apkeditor'), "
                 "or set [apkeditor] jar_path in the user config.toml.",
    }


class ApkEditorHandler:
    """Stateless wrapper; every call works in its own scratch directory."""

    def _require(self) -> tuple[Path, str] | dict:
        from android_re_mcp.config import apkeditor_jar

        jar = apkeditor_jar()
        java = find_cli("java")
        if not jar.is_file() or not java:
            return _missing()
        return jar, java

    def _run(self, java: str, jar: Path, args: list[str],
             timeout: int) -> subprocess.CompletedProcess:
        return subprocess.run(
            [java, "-jar", str(jar), *args],
            capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL,
        )

    # ── apk_merge_splits ───────────────────────────────────────────────────

    def apk_merge_splits(self, args: dict) -> dict:
        input_arg = args.get("input_path", "")
        output_arg = args.get("output_apk", "")
        source = Path(input_arg)
        if not input_arg or not source.exists():
            return {"status": "error", "tool": "apk_merge_splits",
                    "error": f"input_path '{input_arg}' does not exist"}

        expected = args.get("expected_sha256")
        if expected and not source.is_file():
            return {"status": "error", "tool": "apk_merge_splits",
                    "error": "expected_sha256 applies to a bundle file; a directory "
                             "input has no single digest — hash the bundle or drop the check"}

        # pre-flight, no jar involved: collect every module's entry names and
        # refuse marker-protected bundles here — APKEditor's own protected
        # path exits 0 WITHOUT writing an output file, so catching it before
        # the jar is the only honest detection
        names = self._collect_module_names(source)
        if names is None:
            return {"status": "error", "tool": "apk_merge_splits",
                    "error": f"input_path '{input_arg}' is not a readable zip archive"}
        if not names:
            return {"status": "error", "tool": "apk_merge_splits",
                    "error": "not_a_bundle: no .apk members inside the input"}
        markers = apkeditor_markers(names)
        if markers["protected"]:
            return {
                "status": "error",
                "tool": "apk_merge_splits",
                "error": "protected_input: the bundle carries APKEditor marker paths "
                         f"({', '.join(markers['marker_paths'][:3])}) — APKEditor refuses "
                         "these by design (Util.isProtected); inspect with zip_test",
                "output": {"marker_paths": markers["marker_paths"]},
            }

        output = Path(output_arg)
        if not output_arg:
            return {"status": "error", "tool": "apk_merge_splits",
                    "error": "output_apk is required (output-only: the merge always writes a new APK)"}
        if output.exists():
            return {"status": "error", "tool": "apk_merge_splits",
                    "error": f"output_apk '{output_arg}' already exists "
                             "(output-only; choose a new path)"}

        require = self._require()
        if isinstance(require, dict):
            return require
        jar, java = require

        splits = self._inventory_input(source)
        extract_native_libs = args.get("extract_native_libs") or "manifest"
        validate_resources_dir = bool(args.get("validate_resources_dir", False))

        work = Path(tempfile.mkdtemp(dir=scratch_dir("apkeditor")))
        try:
            # Copy first, verify the COPY, then merge the copy. A hash taken
            # before the copy proves nothing about the bytes the jar reads
            # (TOCTOU), and the jar writes tmp_* next to its input — a
            # directory input must not make the caller's folder that place.
            if source.is_file():
                staged = work / f"bundle{source.suffix or '.apks'}"
                shutil.copy2(source, staged)
                input_path = str(staged)
                if expected:
                    actual = _sha256_file(staged)
                    if actual != expected.lower():
                        return {"status": "error", "tool": "apk_merge_splits",
                                "error": f"expected_sha256 mismatch: input is {actual}"}
            else:
                staged_dir = work / "input"
                staged_dir.mkdir()
                for module in sorted(source.glob("*.apk")):
                    shutil.copy2(module, staged_dir / module.name)
                input_path = str(staged_dir)

            argv = ["m", "-i", input_path, "-o", str(output), "-clean-meta"]
            if extract_native_libs != "none":
                argv += ["-extractNativeLibs", extract_native_libs]
            if args.get("validate_modules", True):
                argv += ["-validate-modules"]
            if validate_resources_dir:
                argv += ["-vrd"]

            try:
                proc = self._run(java, jar, argv, _TIMEOUT_MERGE)
            except subprocess.TimeoutExpired:
                output.unlink(missing_ok=True)
                return {"status": "error", "tool": "apk_merge_splits",
                        "error": f"merge exceeded the {_TIMEOUT_MERGE}s timeout",
                        "output": {"timeout": True}}

            # A non-zero exit is a failure even when a partial file exists:
            # reporting ok here made callers sign/analyze a corrupt APK and
            # left the leftover output blocking the retry.
            if proc.returncode != 0:
                output.unlink(missing_ok=True)
                return self._failure(proc, output)
            if not output.is_file():
                return self._failure(proc, output)
            if self._inventory_output(output).get("error"):
                output.unlink(missing_ok=True)
                return {"status": "error", "tool": "apk_merge_splits",
                        "error": "the merge output is not a readable zip; removed it",
                        "output": {"exit_code": proc.returncode,
                                   "log_tail": [line for line in
                                                ((proc.stdout or "") + (proc.stderr or "")).splitlines()
                                                if line.strip()][-_LOG_TAIL_SHOWN:]}}

            merged = self._inventory_output(output)
            manifest, verification, warnings = self._verify_output(output)

            log_tail = [line for line in ((proc.stdout or "") + (proc.stderr or "")).splitlines()
                        if line.strip()][-_LOG_TAIL_SHOWN:]
            shown, cap_info = cap_items(log_tail, "read the full log in the scratch dir")
            return {
                "status": "ok",
                "tool": "apk_merge_splits",
                "output": {
                    "input": input_arg,
                    "output_apk": str(output),
                    "input_kind": "bundle" if source.is_file() else "directory",
                    "splits": splits["splits"],
                    "split_count": splits["count"],
                    "merged": merged,
                    "manifest": manifest,
                    "signature": "stripped (unsigned) — -clean-meta removed META-INF and the "
                                 "stale signing block; sign with apk_sign",
                    "verification": verification,
                    "warnings": warnings,
                    "log_tail": shown,
                    "log_tail_info": cap_info,
                    "next": "apk_sign",
                },
            }
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # ── helpers ────────────────────────────────────────────────────────────

    def _collect_module_names(self, source: Path) -> Optional[list[str]]:
        """Every entry name across the bundle's modules; None when the input
        (or a member) is not a readable zip."""
        names: list[str] = []
        try:
            if source.is_file():
                with open_apk(source) as z:
                    members = [i for i in z.infolist()
                               if i.filename.lower().endswith(".apk")]
                    for info in members:
                        # Stream the member; a 64 MiB read cap truncated the
                        # EOCD and mislabelled ordinary modern base APKs as
                        # "not a readable zip".
                        with z.open(info) as fh, open_apk(fh) as module:
                            names.extend(module.namelist())
            else:
                for path in sorted(source.glob("*.apk")):
                    with open_apk(path) as module:
                        names.extend(module.namelist())
        except (zipfile.BadZipFile, OSError, RuntimeError, EOFError):
            return None
        return names

    def _inventory_input(self, source: Path) -> dict:
        """Split inventory of the input: members of a bundle, files of a dir."""
        splits: list[dict[str, Any]] = []
        try:
            if source.is_file():
                with open_apk(source) as z:
                    members = [i for i in z.infolist()
                               if i.filename.lower().endswith(".apk")]
                    for info in members:
                        splits.append({
                            "name": info.filename,
                            "size": info.file_size,
                            **self._module_stats(z, info),
                        })
            else:
                for path in sorted(source.glob("*.apk")):
                    with open_apk(path) as z:
                        splits.append({
                            "name": path.name, "size": path.stat().st_size,
                            **self._module_stats_from_names(z.namelist()),
                        })
        except (zipfile.BadZipFile, OSError, RuntimeError, EOFError):
            pass
        return {"splits": splits, "count": len(splits)}

    def _module_stats(self, z: zipfile.ZipFile, info: zipfile.ZipInfo) -> dict:
        try:
            with z.open(info) as fh, open_apk(fh) as module:
                return self._module_stats_from_names(module.namelist())
        except (zipfile.BadZipFile, OSError, RuntimeError, EOFError):
            return {}

    def _module_stats_from_names(self, names: list[str]) -> dict:
        dex = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
        # `lib/` directory entries made n.split("/")[1] an empty string —
        # a phantom ABI in every inventory
        abis = sorted({n.split("/")[1] for n in names
                       if n.startswith("lib/") and "/" in n and n.split("/")[1]})
        return {"dex_count": len(dex), "abis": abis}

    def _inventory_output(self, output: Path) -> dict:
        stats: dict[str, Any] = {}
        try:
            with open_apk(output) as z:
                names = z.namelist()
                dex = [(n, z.getinfo(n).file_size) for n in names
                       if n.startswith("classes") and n.endswith(".dex")]
                libs = sorted({n.split("/")[1] for n in names
                               if n.startswith("lib/") and "/" in n and n.split("/")[1]})
                stats = {
                    "entries": len(names),
                    "dex": [n for n, _s in dex],
                    "native_lib_abis": libs,
                    "size": output.stat().st_size,
                    "has_signature_block": any(n == "META-INF/MANIFEST.MF" or
                                               n.endswith((".RSA", ".DSA", ".EC"))
                                               for n in names),
                }
        except (zipfile.BadZipFile, OSError, RuntimeError, EOFError):
            stats["error"] = "output is not readable as a zip"
        return stats

    def _verify_output(self, output: Path) -> tuple[Optional[dict], dict, list[str]]:
        from android_re_mcp.handlers.apkops import ApkOpsHandler

        aapt2 = ApkOpsHandler._find_aapt2()
        warnings: list[str] = []
        if aapt2 is None:
            return None, {"aapt2": "unavailable"}, \
                ["aapt2 not found — package/version not verified post-merge"]
        try:
            proc = subprocess.run(
                [aapt2, "dump", "badging", str(output)],
                capture_output=True, text=True, errors="replace", timeout=120, stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None, {"aapt2": "failed"}, ["aapt2 could not run on the merged output"]
        if proc.returncode != 0:
            try:
                with open_apk(output) as z:
                    readable = "AndroidManifest.xml" in z.namelist()
            except (zipfile.BadZipFile, OSError):
                readable = False
            if readable:
                warnings.append("aapt2 dump badging failed on the merged output "
                                f"({(proc.stderr or '').strip()[:160]})")
                return None, {"aapt2": "failed"}, warnings
            return None, {"aapt2": "failed", "zip_readable": False}, \
                ["aapt2 failed and the output is not a readable zip — treat the merge as failed"]
        manifest: dict[str, Any] = {}
        for line in (proc.stdout or "").splitlines():
            if line.startswith("package:"):
                # values are quoted and may hold spaces (versionName='1.2 beta 3')
                for name, key in (("name", "package"), ("versionCode", "version_code"),
                                  ("versionName", "version_name")):
                    match = re.search(rf"(?:^|\s){name}='([^']*)'", line)
                    if match:
                        manifest[key] = match.group(1)
                break
        return manifest, {"aapt2": "ok"}, warnings

    def _failure(self, proc: subprocess.CompletedProcess, output: Path) -> dict:
        log = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode == 0:
            reason = ("APKEditor exited 0 without writing an output file — usually a "
                      "protected bundle (the marker pre-flight should have caught it) "
                      "or a bundle with no .apk modules")
        elif "No *.apk files found" in log:
            reason = "not_a_bundle: no .apk members inside the input"
        elif "PROTECTED" in log:
            reason = "protected_input: APKEditor refused the bundle"
        elif "versionCode" in log or ("version" in log.lower() and "mismatch" in log.lower()):
            reason = "version_mismatch: base/split version codes differ (-validate-modules)"
        else:
            reason = f"merge failed (exit {proc.returncode})"
        return {
            "status": "error",
            "tool": "apk_merge_splits",
            "error": reason,
            "output": {"exit_code": proc.returncode,
                       "log_tail": [line for line in log.splitlines() if line.strip()]
                                   [-_LOG_TAIL_SHOWN:]},
        }
