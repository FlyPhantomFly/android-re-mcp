"""
handlers/static.py — Static analysis handlers.

Tools: apk_decompile, apk_decompile_java, apk_identify, apk_scan_secrets,
       apk_analyze_full, quark_scan, manifest_parse, search_strings,
       analyze_code, find_crypto_usage, find_urls

Built against androguard 4.1.x; the xref helpers tolerate the shapes that
3.x returned as well (see _xref_names), so both versions keep working.
"""

from __future__ import annotations

import json
import logging
import os
import re as _re
import subprocess
import time
import zipfile
from pathlib import Path

from android_re_mcp.handlers.apkscan import entry_cap_mb, open_apk, read_entry_ex, skip_reason_text
from android_re_mcp.handlers.caps import output_cap
from android_re_mcp.paths import artifact_key, logs_dir, scratch_dir

from android_re_mcp.clitools import find_cli as _find_cli, jvm_text, zip_flag_hint

logger = logging.getLogger(__name__)

_TIMEOUT_DEFAULT = 120
_TIMEOUT_LONG = 300
# `--text` can surface a match inside a huge single-line binary blob;
# clamp the per-match text we return (the honest total is unaffected).
_MATCH_TEXT_MAX = 2000
_BINARY_CONTEXT = 200  # bytes kept either side of a match in a binary file, inside its NUL-delimited string


def _check_tool(name: str) -> bool:
    """Resolve through the shared CLI resolver (check_tools parity)."""
    return _find_cli(name) is not None


def _missing(tool: str) -> dict:
    return {
        "status": "missing_tool",
        "tool": tool,
        "error": f"'{tool}' not found on PATH.",
        "hint": f"Run android-re-mcp --setup, or install '{tool}' yourself.",
    }


def _wrote_since(out_dir: Path) -> bool:
    """True when a fresh (non-pre-existing) out_dir holds at least one file from this run."""
    if not out_dir.is_dir():
        return False
    for path in out_dir.rglob("*"):
        try:
            if path.is_file():
                return True
        except OSError:
            continue
    return False


def _not_found(tool: str, apk_path: str) -> dict:
    return {
        "status": "error",
        "tool": tool,
        "error": f"apk_path '{apk_path}' not found",
    }


_APKID_SCAN_ERROR = _re.compile(r"^Exception scanning (?P<entry>.+?) in .+?, depth=(?P<depth>\d+): ", _re.M)


def _apkid_scan_errors(stderr: str) -> list[dict]:
    """The entries APKiD logged as unreadable, each with the exception line that ends its traceback."""
    found = list(_APKID_SCAN_ERROR.finditer(stderr))
    errors = []
    for i, m in enumerate(found):
        block = stderr[m.end():found[i + 1].start() if i + 1 < len(found) else len(stderr)]
        reasons = [ln for ln in block.splitlines() if ln.strip() and not ln[0].isspace() and not ln.startswith("Traceback")]
        errors.append({"entry": m.group("entry"), "depth": int(m.group("depth")),
                       "reason": (reasons[-1] if reasons else "unknown")[:240]})
    return errors


class StaticHandler:
    """Stateless static analysis handler."""

    # ── apk_decompile ──────────────────────────────────────────────────────

    def apk_decompile(self, args: dict) -> dict:
        """[TOOL] apktool decompile."""
        from android_re_mcp.handlers.apktoolbin import resolve_apktool

        resolved = resolve_apktool()
        if isinstance(resolved, dict):
            return resolved
        prefix, _version = resolved

        apk_path = args.get("apk_path", "")
        mode = args.get("mode", "full")
        out_dir = str(Path(apk_path).with_suffix("")) + "_apktool"

        # apktool's -f empties the folder first. It may hold smali the analyst edited for
        # apk_rebuild_sign, so an existing one is moved aside, never deleted.
        previous = None
        if os.path.lexists(out_dir):
            previous = f"{out_dir}.{time.strftime('%Y%m%d-%H%M%S')}"
            n = 1
            while os.path.lexists(previous):
                previous = f"{out_dir}.{time.strftime('%Y%m%d-%H%M%S')}.{n}"
                n += 1
            try:
                os.replace(out_dir, previous)
            except OSError as exc:
                return {"status": "error", "tool": "apktool", "reason": "output_in_use",
                        "error": f"{out_dir} exists and could not be moved aside ({exc}); nothing was decompiled"}

        cmd = [*prefix, "d", apk_path, "-o", out_dir, "-f"]
        if mode == "resources_only":
            cmd += ["--no-src"]
        elif mode == "smali_only":
            cmd += ["--no-res"]

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True, errors="replace",
                timeout=_TIMEOUT_LONG,
                       stdin=subprocess.DEVNULL,
            )
            if proc.returncode == 0:
                output = {"out_dir": out_dir, "mode": mode}
                if previous:
                    output["previous_out_dir"] = previous
                    output["note"] = f"the earlier {Path(out_dir).name} was moved to {previous}, not deleted"
                return {
                    "status": "ok",
                    "tool": "apktool",
                    "output": output,
                    "raw": proc.stdout,
                }
            error = jvm_text(proc.stderr) or proc.stdout
            result = {"status": "error", "tool": "apktool", "error": error, "raw": proc.stdout}
            if previous:
                result["previous_out_dir"] = previous
            hint = zip_flag_hint(error)
            if hint:
                result["hint"] = hint
            return result
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "apktool", "error": "Timeout after 300s",
                    **({"previous_out_dir": previous} if previous else {})}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "apktool", "error": str(exc),
                    **({"previous_out_dir": previous} if previous else {})}

    # ── apk_decompile_java ─────────────────────────────────────────────────

    def apk_decompile_java(self, args: dict) -> dict:
        """[TOOL] jadx decompile to Java.

        Falls back to apktool when jadx is unavailable: the call still
        succeeds, the result carries ``engine: "apktool"`` and a note that
        the output is smali — not Java source — so the caller can react
        (run ``android-re-mcp --setup`` to install jadx 1.5.7).
        """
        apk_path = args.get("apk_path", "")
        jadx_cli = _check_tool("jadx") and (_find_cli("jadx") or "jadx")
        if jadx_cli:
            if not Path(apk_path).is_file():
                return _not_found("apk_decompile_java", apk_path)
            out_dir = str(Path(apk_path).with_suffix("")) + "_jadx"

            # Move an earlier <stem>_jadx aside (never merge/delete it): merging left stale
            # classes from another APK/version in out_dir to be mistaken for this APK's code.
            previous = None
            if os.path.lexists(out_dir):
                previous = f"{out_dir}.{time.strftime('%Y%m%d-%H%M%S')}"
                n = 1
                while os.path.lexists(previous):
                    previous = f"{out_dir}.{time.strftime('%Y%m%d-%H%M%S')}.{n}"
                    n += 1
                try:
                    os.replace(out_dir, previous)
                except OSError as exc:
                    return {"status": "error", "tool": "jadx", "reason": "output_in_use",
                            "error": f"{out_dir} exists and could not be moved aside ({exc}); nothing was decompiled"}

            prev_kw = {"previous_out_dir": previous} if previous else {}
            try:
                proc = subprocess.run(
                    [jadx_cli, "-d", out_dir, apk_path],
                    capture_output=True,
                    text=True, errors="replace",
                    timeout=_TIMEOUT_LONG,
                           stdin=subprocess.DEVNULL,
                )
                # out_dir is fresh (any earlier folder was moved aside), so any file in it is this run's.
                wrote = _wrote_since(Path(out_dir))
                counted = _re.search(r"finished with errors, count: (\d+)", proc.stdout + proc.stderr)
                if proc.returncode == 0:
                    # pass-6 F-103: jadx exits 0 on input it cannot read and writes nothing, so
                    # rc 0 alone answered ok for a file that is not an APK, dex, jar or aar.
                    if not wrote:
                        errors = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines()
                                  if "ERROR" in ln][:5]
                        return {
                            "status": "error",
                            "tool": "jadx",
                            **prev_kw,
                            "error": "jadx exited 0 but wrote no output for "
                                     f"'{apk_path}': " + ("; ".join(errors) or "it did not recognise the input"),
                        }
                    output = {"out_dir": out_dir, "engine": "jadx"}
                    if previous:
                        output["previous_out_dir"] = previous
                        output["note"] = f"the earlier {Path(out_dir).name} was moved to {previous}, not deleted"
                    if counted:
                        output["jadx_errors"] = int(counted.group(1))
                    return {
                        "status": "ok",
                        "tool": "jadx",
                        "output": output,
                        "raw": proc.stdout,
                    }
                # pass-6 F-105: jadx exits 3 (not 0) when a run finished with errors, even
                # though it wrote the whole tree. A run with output and the count line is a
                # partial success and reports jadx_errors; a crash without that line stays an error.
                if wrote and counted:
                    return {
                        "status": "ok",
                        "tool": "jadx",
                        "output": {"out_dir": out_dir, "engine": "jadx",
                                   "jadx_errors": int(counted.group(1)),
                                   **({"previous_out_dir": previous} if previous else {})},
                        "raw": proc.stdout,
                    }
                return {
                    "status": "error",
                    "tool": "jadx",
                    **prev_kw,
                    "error": proc.stderr or proc.stdout,
                }
            except subprocess.TimeoutExpired:
                return {"status": "error", "tool": "jadx", "error": "Timeout after 300s", **prev_kw}
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "tool": "jadx", "error": str(exc), **prev_kw}

        # jadx unavailable — degrade to apktool instead of failing the call
        from android_re_mcp.handlers.apktoolbin import resolve_apktool

        resolved = resolve_apktool("jadx")  # names the calling tool in the error
        if isinstance(resolved, dict):
            return {
                "status": "missing_tool",
                "tool": "jadx",
                "error": "neither jadx nor apktool is available "
                         f"({resolved['error']}).",
                "hint": "Run android-re-mcp --setup to install both (jadx 1.5.7, apktool 2.12.1).",
            }
        result = self.apk_decompile({"apk_path": apk_path})
        if result.get("status") != "ok":
            return result
        return {
            "status": "ok",
            "tool": "apk_decompile_java",
            "output": {
                **result["output"],
                "engine": "apktool (jadx unavailable)",
                "fallback": True,
                "note": (
                    "jadx is not installed, so the decompile ran with apktool: "
                    "the out_dir contains smali + resources, not Java source. "
                    "Run android-re-mcp --setup to install jadx 1.5.7 for Java output."
                ),
            },
        }

    # ── apk_identify ───────────────────────────────────────────────────────

    def apk_identify(self, args: dict) -> dict:
        """[TOOL] apkid — identify packers and obfuscators."""
        apkid_cli = _find_cli("apkid")
        if apkid_cli is None:
            return _missing("apkid")

        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).is_file():
            return _not_found("apk_identify", apk_path)

        try:
            proc = subprocess.run(
                [apkid_cli, "--json", apk_path],
                capture_output=True,
                text=True, errors="replace",
                timeout=_TIMEOUT_DEFAULT,
                       stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "apkid", "error": "Timeout after 120s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "apkid", "error": str(exc)}

        # apkid exits 0 for ANY input (even a missing file) and prints its
        # JSON result — or nothing at all when it cannot scan. An empty or
        # unparseable report is an honest error, never an "ok" with no data.
        parsed = None
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            pass
        if proc.returncode != 0 or not isinstance(parsed, dict) \
                or not isinstance(parsed.get("files"), list):
            return {
                "status": "error",
                "tool": "apkid",
                "error": (f"apkid produced no readable result "
                          f"(exit {proc.returncode})"),
                "detail": {
                    "stdout_tail": proc.stdout[-400:],
                    "stderr_tail": (proc.stderr or "")[-400:],
                },
            }

        # pass-4 F-73: APKiD exits 0 and leaves out every entry it could not open, logging each one on
        # stderr. An APK with the zip encryption flag set on its entries (an anti-analysis trick Android
        # ignores) came back as `files: []`, which reads exactly like "nothing detected".
        errors = _apkid_scan_errors(proc.stderr or "")
        if errors:
            encrypted = any("is encrypted" in e["reason"] for e in errors)
            hint = ("These entries set the zip encryption flag. If zip_test reports fake encryption, the flag "
                    "is an anti-analysis trick that Android ignores and APKiD cannot read past."
                    if encrypted else "Run zip_test on the APK to see what is wrong with these entries.")
            if not parsed["files"]:
                return {
                    "status": "error",
                    "tool": "apkid",
                    "error": (f"APKiD could not read {len(errors)} entries of the APK and matched nothing, so the "
                              f"empty result says nothing about packers: {errors[0]['entry']}: {errors[0]['reason']}"),
                    "hint": hint,
                    "scan_errors": errors[:20],
                }
            parsed["scan_errors"] = errors[:20]
            parsed["notes"] = [f"APKiD could not read {len(errors)} entries; its matches cover only the rest. {hint}"]

        return {
            "status": "ok",
            "tool": "apkid",
            "output": parsed,
            "raw": proc.stdout,
        }

    # ── apk_scan_secrets ───────────────────────────────────────────────────

    def asset_scan(self, args: dict) -> dict:
        """[TOOL] Entropy, magic and embedded formats of assets/, res/raw/ and odd top-level files (GAP-17)."""
        import zipfile

        from android_re_mcp.handlers.apkscan import PayloadTooLarge, _open_zip
        from android_re_mcp.handlers.assetscan import scan

        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).is_file():
            return _not_found("asset_scan", apk_path)
        prefix = args.get("prefix")
        if prefix is not None and not isinstance(prefix, str):
            return {"status": "error", "tool": "asset_scan", "error": "'prefix' must be a string"}
        try:
            with _open_zip(apk_path) as zf:
                output = scan(zf, prefix or None)
        except (zipfile.BadZipFile, PayloadTooLarge, OSError) as exc:
            return {"status": "error", "tool": "asset_scan", "error": str(exc)}
        return {"status": "ok", "tool": "asset_scan", "output": output}

    def apk_scan_secrets(self, args: dict) -> dict:
        """[TOOL] apkleaks — scan for hardcoded secrets."""
        apkleaks_cli = _find_cli("apkleaks")
        if apkleaks_cli is None:
            return _missing("apkleaks")

        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).is_file():
            return _not_found("apk_scan_secrets", apk_path)

        # apkleaks opens its -o file with "w" (truncates) and os.remove()s
        # it when nothing was scanned — writing beside the APK destroyed a
        # pre-existing <name>_apkleaks.json in both directions. The report
        # goes to the private scratch dir instead; nothing outside it is
        # ever written or deleted.
        out_json = str(scratch_dir("apkleaks")
                       / f"{artifact_key(apk_path)}.json")
        Path(out_json).unlink(missing_ok=True)

        try:
            proc = subprocess.run(
                [apkleaks_cli, "-f", apk_path, "-o", out_json, "--json"],
                capture_output=True,
                text=True, errors="replace",
                timeout=_TIMEOUT_LONG,
                       stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return {"status": "error", "tool": "apkleaks", "error": "Timeout after 300s"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "apkleaks", "error": str(exc)}

        detail = {
            "stdout_tail": (proc.stdout or "")[-400:],
            "stderr_tail": (proc.stderr or "")[-400:],
        }
        if proc.returncode != 0 or "Can't find jadx binary" in (proc.stdout or "") \
                or "Can't find jadx binary" in (proc.stderr or ""):
            error = (f"apkleaks failed (exit {proc.returncode}): no jadx on PATH"
                     if "Can't find jadx binary" in (proc.stdout or "")
                     else f"apkleaks failed (exit {proc.returncode})")
            return {
                "status": "error",
                "tool": "apkleaks",
                "error": error,
                "hint": ("Run android-re-mcp --setup to install jadx 1.5.7 "
                         "(apkleaks decompiles the APK with it)."),
                "detail": detail,
            }
        # apkleaks deletes its report when nothing matched and says so
        if not Path(out_json).exists() and "Done with nothing" in (proc.stdout or ""):
            if "Decompiling APK" not in (proc.stdout or ""):
                # apkleaks 2.6.3 exits 0 on a file it cannot open: it prints the zip error, then the
                # same "Done with nothing" line, without ever decompiling, so nothing was scanned
                plain = _re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout or "").split("** Done with nothing")[0]
                said = [line.strip() for line in plain.splitlines() if line.strip()]
                return {"status": "error", "tool": "apkleaks",
                        "error": f"apkleaks could not read the APK: {said[-1] if said else 'no reason given'}",
                        "detail": detail}
            return {"status": "ok", "tool": "apkleaks",
                    "output": {"findings": {"results": []}, "report_path": None},
                    "raw": proc.stdout}
        try:
            with open(out_json) as fh:
                findings = json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError):
            return {
                "status": "error",
                "tool": "apkleaks",
                "error": (f"apkleaks exited 0 but wrote no readable report "
                          f"at {out_json}"),
                "detail": detail,
            }

        return {
            "status": "ok",
            "tool": "apkleaks",
            "output": {"findings": findings, "report_path": out_json},
            "raw": proc.stdout,
        }

    # ── apk_analyze_full ───────────────────────────────────────────────────

    def apk_analyze_full(self, args: dict) -> dict:
        """[TOOL] Orchestrate all static tools, synthesise findings.

        Children run one after the other; a child that fails no longer
        disappears into the output — its status is reported per tool and the
        overall result is "degraded" (some stages failed) or "error" (all of
        them failed) instead of a masked "ok".
        """
        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).exists():
            return _not_found("apk_analyze_full", apk_path)

        stages = [
            ("apkid", "apkid", self.apk_identify, {"apk_path": apk_path}),
            ("apkleaks", "secrets", self.apk_scan_secrets, {"apk_path": apk_path}),
            ("manifest", "manifest", self.manifest_parse, {"apk_path": apk_path}),
            ("quark", "quark", self.quark_scan, {"apk_path": apk_path}),
        ]

        tool_statuses: dict[str, str] = {}
        tool_errors: dict[str, str] = {}
        stage_outputs: dict[str, dict] = {"apkid": {}, "secrets": {}, "manifest": {}, "quark": {}}
        manifest_result: dict = {}

        for label, output_key, fn, kw in stages:
            result = fn(kw)
            status = str(result.get("status", "error"))
            tool_statuses[label] = status
            if status == "ok":
                stage_outputs[output_key] = result.get("output", {}) or {}
                if label == "manifest":
                    manifest_result = result
            elif status == "missing_tool":
                # Optional stage: recorded honestly in tool_statuses, but it
                # is neither a failure (no error entry) nor counted against
                # the pipeline health.
                pass
            else:
                tool_errors[label] = str(result.get("error", "failed"))

        # Optional (missing_tool) stages are excluded from the health count:
        # only stages that actually ran can fail.
        ran = [s for s in tool_statuses.values() if s != "missing_tool"]
        ok_count = sum(1 for s in ran if s == "ok")
        if not ran or ok_count == 0:
            status = "error"
        elif ok_count == len(ran):
            status = "ok"
        else:
            status = "degraded"

        apkid_out = stage_outputs.get("apkid", {})
        analysis: dict = {
            "framework": _derive_framework(apkid_out, _apk_entry_names(apk_path)),
            "protection_tier": _derive_protection_tier(apkid_out, manifest_result),
            "top_findings": _top_findings(stage_outputs),
            "apkid": stage_outputs["apkid"],
            "secrets": stage_outputs["secrets"],
            "manifest": stage_outputs["manifest"],
            "quark": stage_outputs["quark"],
            "tool_statuses": tool_statuses,
        }
        if tool_errors:
            analysis["errors"] = tool_errors

        return {
            "status": status,
            "tool": "apk_analyze_full",
            "output": analysis,
            **({"error": "; ".join(f"{k}: {v}" for k, v in tool_errors.items())}
               if tool_errors else {}),
        }

    # ── quark_scan — quark-engine behaviour rules (E-PY-3) ─────────────────

    def quark_scan(self, args: dict) -> dict:
        """[TOOL] Run quark-engine's behaviour rules over an APK.

        The rule set is not bundled (quark-rules is a separate repo): it is
        downloaded once with `freshquark` (ships with quark-engine), or the
        caller passes rules_dir pointing at a directory of rule JSONs.
        """
        try:
            import importlib.util

            if importlib.util.find_spec("quark") is None:
                raise ModuleNotFoundError("quark")
        except ModuleNotFoundError:
            return {
                "status": "missing_tool",
                "tool": "quark_scan",
                "error": "quark-engine is not installed in this Python environment.",
                "hint": "Run android-re-mcp --setup, or install quark-engine yourself.",
            }

        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).exists():
            return _not_found("quark_scan", apk_path)
        if not Path(apk_path).is_file():
            return {
                "status": "error",
                "tool": "quark_scan",
                "error": f"apk_path '{apk_path}' is not a file",
            }
        if not zipfile.is_zipfile(apk_path):
            return {
                "status": "error",
                "tool": "quark_scan",
                "error": f"apk_path '{apk_path}' is not a zip archive, so it is not an APK",
            }

        rules_dir = _quark_rules_dir(args.get("rules_dir"))
        if rules_dir is None:
            return {
                "status": "missing_tool",
                "tool": "quark_scan",
                "error": "No quark rule set found.",
                "hint": (
                    "Run `freshquark` once (installed with quark-engine) to download the "
                    "quark-rules set, or pass rules_dir pointing at a directory of rule JSONs."
                ),
            }

        keywords = [str(k).lower() for k in args.get("keywords") or []]
        min_score = _as_int(args.get("min_score", 0)) or 0
        max_results = max(1, _as_int(args.get("max_results", 10)) or 10)

        try:
            scan = _quark_run_scan(
                apk_path, rules_dir, keywords, min_score, max_results
            )
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "quark_scan", "error": str(exc)}

        scan["report"] = _quark_report(apk_path, rules_dir, scan)
        return {"status": "ok", "tool": "quark_scan", "output": scan}

    # ── manifest_parse ─────────────────────────────────────────────────────

    def manifest_parse(self, args: dict) -> dict:
        """[TOOL] Parse AndroidManifest.xml using androguard.

        Components are resolved straight from the manifest XML, which also
        flags components that are exported *by default*: an activity, service
        or receiver carrying an intent filter under targetSdk < 31, and
        providers on pre-17 SDK levels (auto-exported without an explicit
        android:exported attribute).
        """
        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).exists():
            return _not_found("manifest_parse", apk_path)

        loaded = _load_androguard()
        if loaded is None:
            return _missing("androguard")
        APK = loaded[0]

        try:
            apk = APK(apk_path)
            components = _component_entries(apk)

            exported_names: dict[str, list[str]] = {
                "activity": [], "activity-alias": [], "service": [],
                "receiver": [], "provider": [],
            }
            for comp in components:
                if comp["exported"]:
                    exported_names[comp["type"]].append(comp["name"])

            permissions = list(apk.get_permissions())
            # <uses-permission-sdk-23> requests the permission from API 23 up;
            # androguard does not report it, so fold it in and say which
            # entries came from that tag rather than hiding the distinction.
            sdk23 = [p for p in sdk23_permissions(apk) if p not in permissions]
            permissions = permissions + sdk23
            output = {
                "package_name": str(apk.get_package()),
                "version_name": apk.get_androidversion_name(),
                "version_code": apk.get_androidversion_code(),
                "min_sdk": _as_int(apk.get_min_sdk_version()),
                "target_sdk": _as_int(apk.get_target_sdk_version()),
                "debuggable": manifest_flag(
                    apk, apk.get_attribute_value("application", "debuggable")
                ),
                "allow_backup": manifest_flag(
                    apk, apk.get_attribute_value("application", "allowBackup")
                ),
                "network_security_config": apk.get_attribute_value(
                    "application", "networkSecurityConfig"
                ),
                "permissions": permissions,
                "permissions_sdk23": sdk23,
                "dangerous_permissions": [p for p in permissions if _is_dangerous(p)],
                "exported_activities": exported_names["activity"]
                + exported_names["activity-alias"],
                "exported_services": exported_names["service"],
                "exported_receivers": exported_names["receiver"],
                "exported_providers": exported_names["provider"],
                "exported_components": sorted(
                    comp["name"] for comp in components if comp["exported"]
                ),
                "components": components,
            }
            if args.get("categorize_permissions"):
                output["permission_categorization"] = _categorize_permissions(permissions)
            if args.get("include_nsc"):
                from android_re_mcp.handlers.sweep import load_network_security_config
                output["nsc"] = load_network_security_config(apk, apk_path)
            if args.get("include_surface"):
                output["surface"] = manifest_surface(apk)
            return {
                "status": "ok",
                "tool": "androguard",
                "output": output,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "androguard", "error": str(exc)}

    # ── search_strings ─────────────────────────────────────────────────────

    def search_strings(self, args: dict) -> dict:
        """[TOOL] ripgrep search across decompiled output."""
        if not _check_tool("rg"):
            return _missing("rg (ripgrep)")

        path = args.get("path", "")
        pattern = args.get("pattern", "")

        import base64
        import tempfile
        import threading

        # Stream rg's JSON output instead of buffering it; keep only the
        # capped match list while still counting every match for the honest
        # total. `--text` keeps rg from skipping files it detects as binary
        # (a directory walk silently dropped every file with a NUL byte —
        # reproduced on a decompiled tree with a corrupt resource); odd
        # bytes still arrive as base64 `lines.bytes` rather than raising
        # KeyError. Decompiled trees often carry a .gitignore and hidden
        # files, so rg is told to read those too. A reader thread keeps stdout drained while the main
        # thread waits with a timeout.
        cap = output_cap() or None  # 0 disables capping
        matches: list[dict] = []
        total = 0
        reader_error: list[str] = []
        stderr_tmp = tempfile.TemporaryFile()
        proc = subprocess.Popen(
            [_find_cli("rg") or "rg", "--json", "--text", "--no-ignore", "--hidden", "-e", pattern, "--", path],
            stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
            stderr=stderr_tmp,
            text=True, errors="replace",
        )
        assert proc.stdout is not None

        def _reader() -> None:
            nonlocal total
            try:
                for line in proc.stdout:  # type: ignore[union-attr]
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if obj.get("type") != "match":
                        continue
                    data = obj.get("data") or {}
                    lines = data.get("lines") or {}
                    if "text" in lines:
                        raw = str(lines["text"]).encode("utf-8", errors="replace")
                    elif "bytes" in lines:
                        try:
                            raw = base64.b64decode(str(lines["bytes"]))
                        except (ValueError, TypeError):
                            raw = b""
                    else:
                        continue
                    path_text = (data.get("path") or {}).get("text")
                    if path_text is None:
                        continue
                    # cap is None when the cap is disabled — compare only
                    # against a real cap (a bare `len(matches) < cap`
                    # raised TypeError with cap=None and killed the reader
                    # thread mid-stream: ok with no matches and a total
                    # frozen at 1).
                    if b"\x00" not in raw:
                        total += 1  # a text line: one match per line, as rg counts them
                        if cap is None or len(matches) < cap:
                            matches.append({
                                "file": path_text,
                                "line": data.get("line_number"),
                                "text": raw.decode("utf-8", errors="replace").rstrip("\n")[:_MATCH_TEXT_MAX],
                            })
                        continue
                    # pass-4 F-72: in a binary file a "line" runs from newline to newline, often the whole
                    # file, so 26,501 hits in a .so came back as one match whose text was the ELF header.
                    # Each occurrence is its own match: the NUL-delimited string around it, with its offset.
                    line_start = data.get("absolute_offset") or 0
                    for sub in data.get("submatches") or []:
                        total += 1
                        if cap is not None and len(matches) >= cap:
                            continue
                        start, end = int(sub.get("start") or 0), int(sub.get("end") or 0)
                        left = max(raw.rfind(b"\x00", 0, start) + 1, start - _BINARY_CONTEXT)
                        right = raw.find(b"\x00", end)
                        right = min(len(raw) if right < 0 else right, end + _BINARY_CONTEXT)
                        matches.append({
                            "file": path_text,
                            "line": data.get("line_number"),
                            "offset": line_start + start,
                            "text": raw[left:right].decode("utf-8", errors="replace").strip("\n"),
                        })
            except Exception as exc:  # noqa: BLE001 - surface, never swallow
                reader_error.append(f"{type(exc).__name__}: {exc}")
            finally:
                if proc.stdout and not proc.stdout.closed:
                    proc.stdout.close()

        reader = threading.Thread(target=_reader, name="rg-json-reader", daemon=True)
        reader.start()
        try:
            returncode = proc.wait(timeout=_TIMEOUT_DEFAULT)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            return {"status": "error", "tool": "ripgrep",
                    "error": f"Timeout after {_TIMEOUT_DEFAULT}s"}
        reader.join(timeout=2)
        stderr_tmp.seek(0)
        stderr = stderr_tmp.read().decode("utf-8", errors="replace")
        stderr_tmp.close()

        if reader_error:
            return {
                "status": "error", "tool": "ripgrep",
                "error": (f"ripgrep result reader failed mid-stream "
                          f"({reader_error[0]}) — the output is incomplete"),
                "total_seen": total,
            }

        # rg: 0 = matches, 1 = no matches, 2 = usage/regex/IO error. One unreadable
        # file in the tree also exits 2, with every match already printed: those
        # matches are kept and the unread files are named.
        unread: list[str] = []
        if returncode == 2 and total:
            unread = [line.strip()[:300] for line in stderr.splitlines() if line.strip()]
        elif returncode not in (0, 1):
            detail = (stderr or "unknown ripgrep error").strip().splitlines()
            return {
                "status": "error", "tool": "ripgrep",
                "error": (f"rg failed (exit {returncode}): "
                          f"{detail[0][:300] if detail else 'unknown'}"),
            }

        out: dict = {"matches": matches, "total": total}
        if cap and total > cap:
            out["shown"] = cap
            out["truncated"] = True
            out["hint"] = f"{total - cap} more matches omitted. narrow the pattern or path"
        if unread:
            out["warnings"] = unread[:10]
            out["note"] = (f"rg reported {len(unread)} problem(s) and may not have searched every file; "
                           "see warnings")
        return {
            "status": "ok",
            "tool": "ripgrep",
            "output": out,
        }

    # ── analyze_code — cross-reference search over the call graph ─────────

    def analyze_code(self, args: dict) -> dict:
        """Cross-reference method calls across all classes in an APK.

        Finds callers/callees for a target method or class pattern with the
        dexfile-cli jar (0.8.0 or newer), or with androguard's call graph.

        Args:
            apk_path:       path to APK
            class_filter:   Java class prefix to focus on (e.g. "com.example")
            method_filter:  method name substring to find
            max_results:    max methods to return (default 100)
        """
        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).exists():
            return _not_found("analyze_code", apk_path)

        class_filter = args.get("class_filter", "")
        method_filter = args.get("method_filter", "")
        try:
            max_results = max(1, int(args.get("max_results", 100)))
        except (TypeError, ValueError):
            max_results = 100

        from android_re_mcp.handlers.dex import DexHandler

        scan = DexHandler().methods_with_calls(apk_path, class_filter, method_filter, max_results)
        if scan is not None:
            return {
                "status": "ok",
                "tool": "analyze_code",
                "output": {
                    "total": scan["total"],
                    "truncated": scan["truncated"],
                    "class_filter": class_filter,
                    "method_filter": method_filter,
                    "methods": [{"class": m["class"], "method": m["method"], "descriptor": m["descriptor"],
                                 "callers": [_format_dex_ref(r) for r in m["callers"]],
                                 "callees": [_format_dex_ref(r) for r in m["callees"]]}
                                for m in scan["methods"]],
                    **_unexamined(scan),
                },
            }

        if _load_androguard() is None:
            return _missing("androguard")

        dex_skipped: list[dict] = []
        try:
            try:
                _apk, _dex, dx = _analyze_apk(apk_path)
            except Exception:  # noqa: BLE001 — one damaged dex must not lose the APK
                dx, dex_skipped = _analyze_apk_per_dex(apk_path)
            results: list[dict] = []
            total_matches = 0

            for cls in dx.get_classes():
                class_name = _clean_class_name(getattr(cls, "name", cls))
                if class_filter and class_filter not in class_name:
                    continue

                for method in cls.get_methods():
                    m_name = str(method.name)
                    if method_filter and method_filter.lower() not in m_name.lower():
                        continue

                    total_matches += 1
                    if len(results) < max_results:
                        callers = [
                            _format_ref(*_xref_names(ref))
                            for ref in method.get_xref_from()
                        ]
                        callees = [
                            _format_ref(*_xref_names(ref))
                            for ref in method.get_xref_to()
                        ]
                        results.append({
                            "class": class_name,
                            "method": m_name,
                            "callers": callers[:20],
                            "callees": callees[:20],
                        })

            output: dict = {
                "total": total_matches,
                "truncated": total_matches > len(results),
                "class_filter": class_filter,
                "method_filter": method_filter,
                "methods": results,
            }
            if dex_skipped:
                output["skipped"] = dex_skipped
                output["note"] = (
                    f"{len(dex_skipped)} dex entr"
                    f"{'y was' if len(dex_skipped) == 1 else 'ies were'} not parsed "
                    "(see skipped); the results cover the rest"
                )
            return {
                "status": "ok",
                "tool": "analyze_code",
                "output": output,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "analyze_code", "error": str(exc)}

    # ── find_crypto_usage — call-graph scan for crypto API call sites ─────

    def find_crypto_usage(self, args: dict) -> dict:
        """Find all javax.crypto / java.security usages in the APK bytecode.

        Returns class+method combinations that reference crypto APIs,
        along with argument types and constants (potential key material).

        Args:
            apk_path:   path to APK
        """
        apk_path = args.get("apk_path", "")
        if not apk_path or not Path(apk_path).exists():
            return _not_found("find_crypto_usage", apk_path)

        _CRYPTO_APIS = {
            "Ljavax/crypto/Cipher;": "Cipher",
            "Ljavax/crypto/Mac;": "Mac/HMAC",
            "Ljavax/crypto/spec/SecretKeySpec;": "SecretKeySpec",
            "Ljavax/crypto/KeyGenerator;": "KeyGenerator",
            "Ljava/security/MessageDigest;": "MessageDigest",
            "Ljava/security/KeyStore;": "KeyStore",
            "Ljava/security/SecureRandom;": "SecureRandom",
            "Landroid/security/keystore/KeyGenParameterSpec;": "AndroidKeystore",
            "Ljavax/net/ssl/TrustManagerFactory;": "TrustManagerFactory",
            "Ljavax/net/ssl/SSLContext;": "SSLContext",
            "Lokhttp3/CertificatePinner;": "OkHttp-CertPinner",
        }

        # Crypto classes themselves are not call sites of interest.
        crypto_classes = {_clean_class_name(api) for api in _CRYPTO_APIS}

        from android_re_mcp.handlers.dex import DexHandler

        scan = DexHandler().class_references(apk_path, sorted(crypto_classes))
        if scan is None and _load_androguard() is None:
            return _missing("androguard")

        try:
            dex_skipped: list[dict] = []
            if scan is not None:
                iterable = _calls_in_scan(scan)
            else:
                try:
                    dx = _analyze_apk(apk_path)[2]
                except Exception:  # noqa: BLE001 — one damaged dex must not lose the APK
                    dx, dex_skipped = _analyze_apk_per_dex(apk_path)
                iterable = _calls_in_analysis(dx)
            crypto_usages: list[dict] = []
            seen: set[tuple] = set()
            for class_name, method_name, callee_cls in iterable:
                key = (class_name, method_name, callee_cls)
                if callee_cls in _CRYPTO_APIS and class_name not in crypto_classes and key not in seen:
                    seen.add(key)
                    crypto_usages.append({
                        "caller_class": class_name,
                        "caller_method": method_name,
                        "crypto_api": _CRYPTO_APIS[callee_cls],
                        "api_class": _clean_class_name(callee_cls),
                    })

            out: dict = {
                "total_usages": len(crypto_usages),
                "usages": crypto_usages,
                "summary": {
                    api: sum(1 for u in crypto_usages if u["crypto_api"] == api)
                    for api in set(u["crypto_api"] for u in crypto_usages)
                },
                **_unexamined(scan or {}),
            }
            if dex_skipped:
                out["skipped"] = dex_skipped
                out["note"] = (f"{len(dex_skipped)} dex entr"
                               f"{'y was' if len(dex_skipped) == 1 else 'ies were'} not parsed "
                               "(see skipped); the results cover the rest")
            return {
                "status": "ok",
                "tool": "find_crypto_usage",
                "output": out,
            }
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "find_crypto_usage", "error": str(exc)}

    # ── find_urls — URLs and hosts from the DEX string table and assets ──

    def find_urls(self, args: dict) -> dict:
        """Extract all hardcoded URLs, hostnames, and API endpoints from APK bytecode.

        Reads the DEX string table directly (every ``classes*.dex`` entry) instead
        of building Androguard's whole-APK analysis. The full analysis of a 20-dex,
        287 MB game needed ~10 GB (pass-4 F-78); the string table is the same source
        for ``const-string`` values and costs one dex at a time.

        Args:
            apk_path:       path to APK
            include_assets: also scan APK assets for URLs (default true)
        """

        apk_path = args.get("apk_path", "")
        include_assets = bool(args.get("include_assets", True))

        if not apk_path or not Path(apk_path).exists():
            return _not_found("find_urls", apk_path)

        urls_from_code: set[str] = set()
        urls_from_assets: set[str] = set()
        skipped: list[dict] = []  # pass-5 F-81: a dex or asset that was not read is named, not dropped
        cap = entry_cap_mb()

        try:
            with open_apk(apk_path) as zf:
                for name in zf.namelist():
                    if not _DEX_ENTRY.match(name):
                        continue
                    data, why = read_entry_ex(zf, zf.getinfo(name), cap)
                    if data is None:
                        skipped.append({"entry": name, "reason": skip_reason_text(why, cap)})
                        continue
                    for text in _dex_strings(data):
                        if not text or not ("http" in text or "://" in text or "." in text):
                            continue
                        urls_from_code.update(_urls_in(text))
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "find_urls", "error": str(exc)}

        # Scan APK assets (JSON configs, XML, plain text)
        if include_assets:
            try:
                with open_apk(apk_path) as zfile:
                    for name in zfile.namelist():
                        if name.startswith("assets/") and not name.endswith(".so"):
                            try:
                                data, why = read_entry_ex(zfile, zfile.getinfo(name), cap)
                                if data is None:
                                    skipped.append({"entry": name, "reason": skip_reason_text(why, cap)})
                                    continue
                                text = data.decode("utf-8", errors="ignore")
                                urls_from_assets.update(_urls_in(text))
                            except Exception:  # noqa: BLE001
                                continue
            except Exception:  # noqa: BLE001
                pass

        all_urls = sorted(urls_from_code | urls_from_assets)

        # Categorise
        api_endpoints = [u for u in all_urls if "/api/" in u or "/v1/" in u or "/v2/" in u or "/graphql" in u]
        auth_endpoints = [u for u in all_urls if any(k in u.lower() for k in
                          ["login", "auth", "token", "oauth", "sso", "sign"])]

        output: dict = {
            "total": len(all_urls),
            "from_bytecode": len(urls_from_code),
            "from_assets": len(urls_from_assets),
            "all_urls": all_urls,
            "api_endpoints": api_endpoints,
            "auth_endpoints": auth_endpoints,
        }
        if skipped:
            dex_skipped = sum(1 for item in skipped if _DEX_ENTRY.match(item["entry"]))
            output["skipped"] = skipped[:20]
            output["note"] = (f"{len(skipped)} entr{'y was' if len(skipped) == 1 else 'ies were'} not read "
                              f"({dex_skipped} dex), so their URLs are missing; see skipped"
                              + ("" if len(skipped) <= 20 else " (first 20 listed)"))
        return {"status": "ok", "tool": "find_urls", "output": output}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_DEX_ENTRY = _re.compile(r"^classes\d*\.dex$")


def _uleb128(data: bytes, pos: int) -> tuple[int, int]:
    """Decode one DEX ULEB128 value at *pos* (bounded to five bytes)."""
    value = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise ValueError("truncated uleb128")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise ValueError("uleb128 is longer than five bytes")


def _mutf8(raw: bytes) -> str:
    """Decode a DEX string (MUTF-8), not as plain UTF-8 (pass-5 F-80).

    MUTF-8 writes U+0000 as ``C0 80`` and a character outside the BMP as two 3-byte
    surrogates. Plain UTF-8 with replacement turned both into U+FFFD, so XMP's
    ``http://ns.adobe.com/xap/1.0/`` (a Java string that ends in a NUL) came back
    with two replacement characters glued to it.
    """
    if raw.isascii():
        return raw.decode("ascii")
    try:
        text = raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _dex_strings(data: bytes) -> list[str]:
    """Every string in a DEX string table, or in every part of a 041 container (class/method names and constants).

    A malformed header yields an empty list, never an exception: one bad dex in a
    multi-dex APK must not lose the other dexes (or the asset scan). Strings are
    MUTF-8 (see :func:`_mutf8`).
    """
    if len(data) < 0x70 or data[:4] != b"dex\n":
        return []
    if data[4:8] != b"041\x00":
        return _dex_part_strings(data, 0)
    # A DEX 041 container holds several dexes back to back, each header's file_size reaching the next one;
    # their offsets count from the start of the container (checked on ART: f982678d ran both parts of one).
    out: list[str] = []
    header = 0
    while header + 0x70 <= len(data) and data[header:header + 4] == b"dex\n":
        out += _dex_part_strings(data, header)
        part_size = int.from_bytes(data[header + 0x20:header + 0x24], "little")
        if part_size < 0x70:
            break
        header += part_size
    return out


def _dex_part_strings(data: bytes, header: int) -> list[str]:
    """The string table named by the dex header at *header*; its offsets count from the start of *data*."""
    size = int.from_bytes(data[header + 0x38:header + 0x3C], "little")
    offset = int.from_bytes(data[header + 0x3C:header + 0x40], "little")
    if size > 5_000_000 or offset < 0x70 or offset + 4 * size > len(data):
        return []
    out: list[str] = []
    for index in range(size):
        at = offset + 4 * index
        string_at = int.from_bytes(data[at:at + 4], "little")
        if string_at >= len(data):
            continue
        try:
            _length, start = _uleb128(data, string_at)
            end = data.find(b"\x00", start)
            if end < 0:
                continue
            out.append(_mutf8(data[start:end]))
        except (ValueError, IndexError):
            continue
    return out


# Scheme URLs stay greedy; bare hosts require the full dotted domain (so
# `tracker.example.io` is not truncated to `example.io`) and an identifier
# boundary. Bare candidates are filtered by :func:`_host_like` below.
_URL_RE = _re.compile(
    r"https?://[^\s\"'<>)\]\x00-\x1f\x7f\ufffd]+|"
    r"wss?://[^\s\"'<>)\]\x00-\x1f\x7f\ufffd]+|"
    r"(?<![\w.$-])"
    r"(?:[A-Za-z0-9](?:[\w-]*[A-Za-z0-9])?\.)+"
    r"(?:com|io|net|org|co|dev|app|api|cloud|online|info|biz)"
    r"(?=[/?#\s\"'<>)\],;:\x00-\x1f\x7f]|$)",
    _re.IGNORECASE,
)

# Common Java/Android/SDK package roots that read as bare "domains" with a
# TLD spelling (java.io, androidx.app, kotlin.co). Used only to filter
# bare-host candidates in find_urls; scheme URLs are unaffected.
_PACKAGE_HOST_ROOTS = frozenset({
    "android", "androidx", "java", "javax", "kotlin", "kotlinx", "dalvik",
    "libcore", "sun", "io", "co", "com", "org", "net", "app", "api", "cloud",
    "dev", "info", "online", "biz", "compat", "core", "utils", "util",
})


def _urls_in(text: str) -> list[str]:
    """URLs and bare hostnames in *text*.

    The hostname rules judge bare domains only: a URL with a scheme is kept as it is, because its path
    can hold capitals (`https://host/v1/getUser`) that the rules read as a class name.
    """
    return [match.rstrip(".,;") for match in _URL_RE.findall(text)
            if len(match) > 6 and ("://" in match or _host_like(match))]


def _host_like(match: str) -> bool:
    """True when a bare-domain candidate looks like a hostname.

    Java/Android package roots with a TLD spelling (`java.io`,
    `androidx.app`, `kotlin.co`) are not hostnames. Bare candidates must be
    lowercase (`Dispatchers.IO` is a class fragment), must not be a reversed
    Java package root (`com.google.android...`), and must not be an obvious
    SDK config label (`cache.info`, `debug.firebase.analytics.app`).
    """
    if match != match.lower():
        return False
    labels = match.split(".")
    if len(labels) == 2 and labels[0] in _PACKAGE_HOST_ROOTS:
        return False
    if len(labels) > 2 and labels[0] in {"com", "org", "net", "io"}:
        return False
    if labels[0] in {"cache", "debug"}:
        return False
    return True

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# The npm permissions-checker triage taxonomy (DANGEROUS_PERMISSIONS),
# ported with a per-permission reason table: runtime-"dangerous" grants
# plus install-time/signature grants worth triage. Membership below this
# taxonomy line is a *triage* ranking, not Google's protection levels.
_PERMISSION_REASONS: dict[str, str] = {}
for _names, _reason in (
    (
        {"READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_MMS", "WRITE_SMS", "RECEIVE_MMS"},
        "SMS/MMS access can enable toll fraud and message interception",
    ),
    (
        {"READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS"},
        "contacts and account list access — exposes the user's social graph",
    ),
    (
        {"RECORD_AUDIO", "CAMERA"},
        "microphone/camera access allows covert recording",
    ),
    (
        {
            "PROCESS_OUTGOING_CALLS", "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE",
            "ADD_VOICEMAIL", "USE_SIP", "READ_PHONE_STATE", "READ_PHONE_NUMBERS",
        },
        "call handling and phone-state access",
    ),
    (
        {"ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION"},
        "location access enables user tracking",
    ),
    (
        {"READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE"},
        "external-storage access (files, photos, downloads)",
    ),
    (
        {"USE_BIOMETRIC", "USE_FINGERPRINT", "BODY_SENSORS", "ACTIVITY_RECOGNITION"},
        "biometric/body-sensor access",
    ),
    (
        {"ACCESS_WIFI_STATE", "CHANGE_WIFI_STATE", "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN", "NFC"},
        "connectivity grant worth triage (installed silently, not runtime-prompted)",
    ),
    (
        {"READ_CALENDAR", "WRITE_CALENDAR"},
        "calendar access reveals schedule and attendees",
    ),
    (
        {"PACKAGE_USAGE_STATS", "BIND_DEVICE_ADMIN", "INSTALL_PACKAGES", "DELETE_PACKAGES"},
        "package/administration grant worth triage (installed silently, not runtime-prompted)",
    ),
):
    for _n in _names:
        _PERMISSION_REASONS[_n] = _reason

_DANGEROUS_PERMS = frozenset(_PERMISSION_REASONS)


def _load_androguard():
    """Import androguard lazily, silencing its loguru DEBUG chatter.

    Returns ``(APK, AnalyzeAPK)`` on success, ``None`` when the extra is
    not installed.
    """
    try:
        from loguru import logger as _loguru  # type: ignore[import-not-found]

        _loguru.disable("androguard")
    except ImportError:
        pass
    try:
        from androguard.core.apk import APK  # type: ignore[import-not-found]
        from androguard.misc import AnalyzeAPK  # type: ignore[import-not-found]
    except ImportError:
        return None
    return APK, AnalyzeAPK


def _analyze_apk(apk_path: str):
    """Return ``(apk, dex, dx)`` from AnalyzeAPK.

    Kept module-level so tests can substitute a fake analysis without
    touching androguard. dex is a single DEX object on 3.x and a list of
    them on 4.x; handlers only need ``dx``.
    """
    loaded = _load_androguard()
    if loaded is None:
        raise ImportError("androguard is not installed")
    _APK, AnalyzeAPK = loaded
    return AnalyzeAPK(apk_path)


def _analyze_apk_per_dex(apk_path: str):
    """``(dx, skipped)`` from the dexes that parse, when AnalyzeAPK refuses one.

    AnalyzeAPK gives up on the whole APK if a single dex is damaged — a
    bad Adler32 is a deliberate packer trick, so the APKs worth reading are
    exactly the ones it drops. Build the analysis dex by dex instead and
    report the ones that failed, as jni_bindings already does.
    """
    from androguard.core.analysis.analysis import Analysis
    from androguard.core.dex import DEX

    loaded = _load_androguard()
    if loaded is None:
        raise ImportError("androguard is not installed")
    APK = loaded[0]
    apk = APK(apk_path)
    dx = Analysis()
    parsed = 0
    skipped: list[dict] = []
    for name in sorted(n for n in apk.get_files()
                       if n.startswith("classes") and n.endswith(".dex")):
        try:
            dx.add(DEX(apk.get_file(name)))
            parsed += 1
        except Exception as exc:  # noqa: BLE001 — one unreadable dex, not the APK
            skipped.append({"name": name, "error": str(exc)[:200]})
    if not parsed:
        raise ValueError(
            "no dex in this APK could be parsed: "
            + "; ".join(f"{s['name']}: {s['error']}" for s in skipped)
        )
    dx.create_xref()
    return dx, skipped


def _is_dangerous(perm: str) -> bool:
    """npm permissions-checker semantics: the short name decides.

    ``android.permission.`` is stripped before the set lookup, so a bare
    ``READ_SMS`` in a manifest counts too; custom namespaces
    (``com.example.PERM``) never match.
    """
    return perm.removeprefix("android.permission.") in _DANGEROUS_PERMS


def _categorize_permissions(permissions: list[str]) -> dict:
    """Dangerous/normal split with reasons (npm permissions-checker port).

    The risk-summary lines keep npm's wording, keyed the same way npm
    keys them: substring checks over the full permission strings.
    """
    dangerous: list[dict] = []
    normal: list[str] = []
    for perm in permissions:
        reason = _PERMISSION_REASONS.get(perm.removeprefix("android.permission."))
        if reason is not None:
            dangerous.append({"permission": perm, "reason": reason})
        else:
            normal.append(perm)

    joined = " | ".join(permissions)
    risk_summary: list[str] = []
    if any(m in joined for m in ("READ_SMS", "SEND_SMS", "RECEIVE_SMS")):
        risk_summary.append("SMS permissions can enable toll fraud and message interception.")
    if "LOCATION" in joined:
        risk_summary.append("Location permissions enable user tracking.")
    if "RECORD_AUDIO" in joined or "CAMERA" in joined:
        risk_summary.append("Microphone/Camera permissions allow covert recording.")
    if "INSTALL_PACKAGES" in joined:
        risk_summary.append("INSTALL_PACKAGES allows the app to install arbitrary APKs — high risk.")

    return {
        "total": len(permissions),
        "dangerous_count": len(dangerous),
        "dangerous": dangerous,
        "normal_count": len(normal),
        "normal": normal,
        "risk_summary": risk_summary,
    }


def _as_bool(value: object) -> bool | None:
    """Manifest 'true'/'false'/bool into Python bool; None stays None."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1")


def manifest_flag(apk, value: object) -> bool | None:
    """A manifest boolean, with a resource reference (``@7F010001``) resolved through resources.arsc.

    A value that differs per configuration counts as true when any of them is true. None means the
    attribute is absent, or is a reference that does not resolve.
    """
    text = str(value).strip()
    if value is None or not text.startswith("@"):
        return _as_bool(value)
    try:
        found = apk.get_android_resources().get_resolved_res_configs(int(text[1:], 16))
    except Exception:  # noqa: BLE001 — no resource table, or a framework reference
        return None
    return any(str(item[1]).strip().lower() == "true" for item in found) if found else None


def sdk23_permissions(apk) -> list[str]:
    """Permission names declared with ``<uses-permission-sdk-23>``.

    Androguard's ``get_permissions()`` reads ``<uses-permission>`` only, so a
    permission the app really requests on API 23+ is otherwise invisible to
    every caller. Read the tag straight off the manifest instead.
    """
    try:
        root = apk.get_android_manifest_xml()
    except Exception:  # noqa: BLE001 — an unreadable manifest is the caller's problem
        return []
    if root is None:
        return []
    names: list[str] = []
    for element in root.iter("uses-permission-sdk-23"):
        name = element.get(_ANDROID_NS + "name")
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names


def sdk_level(value: object, default: int = 0) -> int:
    """An SDK level for comparisons; a preview codename is above every released level."""
    text = str(value or "").strip()
    if not text:
        return default
    return int(text) if text.isdigit() else 10000  # Build.VERSION_CODES.CUR_DEVELOPMENT


def _as_int(value: object) -> int | None:
    """SDK levels arrive as ints on 3.x and strings on 4.x — normalise."""
    try:
        return int(str(value)) if value is not None else None
    except (TypeError, ValueError):
        return None


def _clean_class_name(lform: object) -> str:
    """'Lcom/example/Foo;' → 'com.example.Foo' (L-prefix form tolerated).

    Exactly one leading 'L' and one trailing ';' — lstrip("L") used to eat
    every leading L ('LLambda;' → 'ambda', 'Lcom/x/Lib;' → fine by luck).
    """
    s = str(lform).replace("/", ".")
    if s.startswith("L"):
        s = s[1:]
    if s.endswith(";"):
        s = s[:-1]
    return s


def _format_dex_ref(ref: str) -> str:
    """'Lcom/x/A;->run(I)V' → 'com.x.A.run', the shape _format_ref gives."""
    owner, _, member = ref.partition("->")
    element = owner.lstrip("[")  # an enum's values() calls clone() on its array type
    dims = "[]" * (len(owner) - len(element))
    return _format_ref(_clean_class_name(element) + dims, member.partition("(")[0])


def _unexamined(scan: dict) -> dict:
    """What the jar could not read, when there is any."""
    return {key: scan[key] for key in ("skipped", "unreadable_classes") if scan.get(key)}


def _calls_in_scan(scan: dict):
    """(caller class, caller method, called class) of every method call dexfile-cli found."""
    for ref in scan["refs"]:
        owner, _, member = str(ref["target"]).partition("->")
        if "(" in member and "method" in ref:
            yield ref["class"], ref["method"].partition("(")[0], owner


def _calls_in_analysis(dx):
    """The same from androguard's analysis."""
    for cls in dx.get_classes():
        class_name = _clean_class_name(getattr(cls, "name", cls))
        for method in cls.get_methods():
            for ref in method.get_xref_to():
                yield class_name, str(method.name), _xref_names(ref)[0]


def _format_ref(cls_name: object, meth_name: object) -> str:
    """One xref record → 'com.example.Caller.caller' style string."""
    class_name = _clean_class_name(cls_name) if cls_name is not None else ""
    method_name = str(meth_name) if meth_name is not None else ""
    if class_name and method_name:
        return f"{class_name}.{method_name}"
    return class_name or method_name


def _obj_name(obj: object) -> str:
    """Best-effort name of an androguard analysis object (or plain string)."""
    if obj is None:
        return ""
    if isinstance(obj, str):
        return obj
    name = getattr(obj, "name", None)
    if name is None:
        name = getattr(obj, "class_name", None)
    return str(name) if name is not None else str(obj)


def _xref_names(item: object) -> tuple[str, str]:
    """One call-graph record → (owner_class_Lform, owner_method_name).

    androguard changed the shape of ``get_xref_from()``/``get_xref_to()``
    between versions:

    * 4.x: set of ``(ClassAnalysis, MethodAnalysis, offset)`` 3-tuples,
      where the ``from`` items name the *caller* and ``to`` items the
      *callee*.
    * 3.x minors: ``(cls, meth)`` 2-tuples or plain method-analysis objects
      carrying ``class_name``/``name`` attributes.

    This shim understands all of them, so the tools work with either.
    """
    if isinstance(item, (tuple, list)):
        cls = item[0] if len(item) > 0 else None
        meth = item[1] if len(item) > 1 else None
        return _obj_name(cls), _obj_name(meth)
    cls = getattr(item, "class_name", None)
    if cls is None and hasattr(item, "get_class_name"):
        try:
            cls = item.get_class_name()
        except Exception:  # noqa: BLE001
            cls = None
    return _obj_name(cls), _obj_name(item)


def _resolve_component_name(name: object, package: str) -> str:
    """Android component-name shorthand → fully-qualified name."""
    name = str(name or "")
    if not name:
        return ""
    if name.startswith("."):
        return f"{package}{name}"
    if "." not in name:
        return f"{package}.{name}"
    return name


# android:launchMode and android:foregroundServiceType values, from the platform's attr table
# (aapt2 dump resources android-36/android.jar; tests/fixtures/platform_manifest_attrs.txt).
_LAUNCH_MODES = {0: "standard", 1: "singleTop", 2: "singleTask", 3: "singleInstance", 4: "singleInstancePerTask"}
_FOREGROUND_SERVICE_TYPES = {
    0x1: "dataSync", 0x2: "mediaPlayback", 0x4: "phoneCall", 0x8: "location", 0x10: "connectedDevice",
    0x20: "mediaProjection", 0x40: "camera", 0x80: "microphone", 0x100: "health", 0x200: "remoteMessaging",
    0x400: "systemExempted", 0x800: "shortService", 0x2000: "mediaProcessing", 0x40000000: "specialUse",
}
_DATA_ATTRS = ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "pathAdvancedPattern",
               "pathSuffix", "mimeType")


def _manifest_text(apk, raw: object) -> str | None:
    """A manifest string attribute, with a resource reference (@7F...) resolved to its default value."""
    if raw is None:
        return None
    text = str(raw)
    if not text.startswith("@"):
        return text
    try:
        configs = apk.get_android_resources().get_resolved_res_configs(int(text[1:], 16))
    except Exception:  # noqa: BLE001 — no resource table, or a framework reference
        return text
    values = [(config, value) for config, value in configs if isinstance(value, str)]
    for config, value in values:  # the default configuration first
        try:
            if not config.get_qualifier():
                return value
        except Exception:  # noqa: BLE001
            continue
    return values[0][1] if values else text


def _manifest_int(raw: object) -> int | None:
    """An integer attribute as androguard prints it: decimal (launchMode) or 0x-hex (flags)."""
    try:
        return int(str(raw), 0)
    except (TypeError, ValueError):
        return None


def _flag_names(value: int, names: dict[int, str]) -> list[str]:
    out = [name for bit, name in names.items() if value & bit]
    rest = value & ~sum(names)
    if rest:
        out.append(hex(rest))
    return out


def _intent_filters(apk, element) -> list[dict]:
    """Each <intent-filter> of a component: actions, categories, <data> entries, BROWSABLE, autoVerify."""
    out = []
    for flt in element.findall("intent-filter"):
        actions = [a.get(_ANDROID_NS + "name") for a in flt.findall("action") if a.get(_ANDROID_NS + "name")]
        categories = [c.get(_ANDROID_NS + "name") for c in flt.findall("category")
                      if c.get(_ANDROID_NS + "name")]
        data = []
        for d in flt.findall("data"):
            entry = {attr: _manifest_text(apk, d.get(_ANDROID_NS + attr))
                     for attr in _DATA_ATTRS if d.get(_ANDROID_NS + attr) is not None}
            if entry:
                data.append(entry)
        browsable = "android.intent.category.BROWSABLE" in categories
        row = {"actions": actions, "categories": categories, "data": data, "browsable": browsable,
               "auto_verify": manifest_flag(apk, flt.get(_ANDROID_NS + "autoVerify")) or False}
        schemes = sorted({d["scheme"] for d in data if d.get("scheme")})
        # <data> elements of one filter combine: every scheme goes with every host and path
        if browsable and schemes and "android.intent.action.VIEW" in actions:
            row["deep_link"] = True
            row["schemes"] = schemes
            row["hosts"] = sorted({d["host"] for d in data if d.get("host")})
        out.append(row)
    return out


def manifest_surface(apk) -> dict:
    """The manifest's attack surface: deep links, custom permissions, <queries>, and the attributes
    that widen exposure (sharedUserId, testOnly, requestLegacyExternalStorage, launchMode with
    taskAffinity, foregroundServiceType, <profileable android:shell>, directBootAware)."""
    from android_re_mcp.handlers.sweep import _protection_text, _protection_value

    root = apk.get_android_manifest_xml()
    package = str(apk.get_package() or "")
    app = root.find("application")
    permissions = []
    for element in root.findall("permission"):
        level = _protection_value(element.get(_ANDROID_NS + "protectionLevel"))
        permissions.append({
            "name": element.get(_ANDROID_NS + "name"),
            "protection_level": _protection_text(level) if level is not None else None,
            "group": element.get(_ANDROID_NS + "permissionGroup"),
        })
    queries: dict[str, list] = {"packages": [], "intents": [], "providers": []}
    for q in root.findall("queries"):
        queries["packages"] += [p.get(_ANDROID_NS + "name") for p in q.findall("package")]
        queries["providers"] += [p.get(_ANDROID_NS + "authorities") for p in q.findall("provider")]
        for intent in q.findall("intent"):
            queries["intents"].append({
                "actions": [a.get(_ANDROID_NS + "name") for a in intent.findall("action")],
                "categories": [c.get(_ANDROID_NS + "name") for c in intent.findall("category")],
                "data": [{attr: _manifest_text(apk, d.get(_ANDROID_NS + attr)) for attr in _DATA_ATTRS
                          if d.get(_ANDROID_NS + attr) is not None} for d in intent.findall("data")],
            })
    out: dict = {
        "shared_user_id": _manifest_text(apk, root.get(_ANDROID_NS + "sharedUserId")),
        "test_only": None, "request_legacy_external_storage": None, "profileable": None,
        "permissions_defined": permissions, "queries": queries, "components": [], "deep_links": [],
    }
    if app is None:
        return out
    out["test_only"] = manifest_flag(apk, app.get(_ANDROID_NS + "testOnly"))
    app_affinity = app.get(_ANDROID_NS + "taskAffinity")
    if app_affinity is not None:
        out["task_affinity"] = _manifest_text(apk, app_affinity)
    app_reparent = manifest_flag(apk, app.get(_ANDROID_NS + "allowTaskReparenting"))
    if app_reparent is not None:
        out["allow_task_reparenting"] = app_reparent
    out["request_legacy_external_storage"] = manifest_flag(apk, app.get(_ANDROID_NS + "requestLegacyExternalStorage"))
    profileable = app.find("profileable")
    if profileable is not None:
        enabled = manifest_flag(apk, profileable.get(_ANDROID_NS + "enabled"))
        out["profileable"] = {"shell": manifest_flag(apk, profileable.get(_ANDROID_NS + "shell")) or False,
                              "enabled": True if enabled is None else enabled}
    exported = {(c["type"], c["name"]): c["exported"] for c in _component_entries(apk)}
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for element in app.findall(tag):
            name = _resolve_component_name(element.get(_ANDROID_NS + "name"), package)
            if not name:
                continue
            row: dict = {"name": name, "type": tag, "exported": exported.get((tag, name), False)}
            launch = _manifest_int(element.get(_ANDROID_NS + "launchMode"))
            if launch is not None:
                row["launch_mode"] = _LAUNCH_MODES.get(launch, str(launch))
            affinity = element.get(_ANDROID_NS + "taskAffinity")
            if affinity is not None:
                row["task_affinity"] = _manifest_text(apk, affinity)
            reparent = manifest_flag(apk, element.get(_ANDROID_NS + "allowTaskReparenting"))
            if reparent is not None:
                row["allow_task_reparenting"] = reparent
            fgs = _manifest_int(element.get(_ANDROID_NS + "foregroundServiceType"))
            if fgs is not None:
                row["foreground_service_type"] = _flag_names(fgs, _FOREGROUND_SERVICE_TYPES)
            boot = manifest_flag(apk, element.get(_ANDROID_NS + "directBootAware"))
            if boot is not None:
                row["direct_boot_aware"] = boot
            filters = _intent_filters(apk, element)
            if filters:
                row["intent_filters"] = filters
            out["components"].append(row)
            for flt in filters:
                if flt.get("deep_link"):
                    out["deep_links"].append({"component": name, "exported": row["exported"],
                                              "schemes": flt["schemes"], "hosts": flt["hosts"],
                                              "auto_verify": flt["auto_verify"]})
    return out


def _component_entries(apk) -> list[dict]:
    """All manifest components with their resolved exported state.

    ``exported`` is authoritative; ``exported_mode`` explains *why*:

    * ``explicit``            — android:exported given, value wins
    * ``auto-intent-filter``  — no attribute, has intent filter, targetSdk < 31
    * ``auto-pre-17``         — provider with targetSdk < 17 (targetSdk defaults to minSdk when unset)
    * ``default-false``       — no attribute and no default that makes it exported
    """
    try:
        root = apk.get_android_manifest_xml()
        package = str(apk.get_package())
        min_sdk = sdk_level(apk.get_min_sdk_version())
        target_sdk = sdk_level(apk.get_target_sdk_version(), min_sdk)  # Android's own default
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"cannot read manifest: {exc}") from exc

    app_el = root.find("application")
    if app_el is None:
        return []

    entries: list[dict] = []
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in app_el.findall(tag):
            name = _resolve_component_name(el.get(_ANDROID_NS + "name"), package)
            if not name:
                continue
            has_filter = el.find("intent-filter") is not None
            explicit = el.get(_ANDROID_NS + "exported")
            if explicit is not None:
                exported, mode = manifest_flag(apk, explicit) or False, "explicit"
            elif tag == "provider":
                exported = target_sdk < 17
                mode = "auto-pre-17" if exported else "default-false"
            else:
                exported = has_filter and target_sdk < 31
                mode = "auto-intent-filter" if exported else "default-false"
            entries.append({
                "name": name,
                "type": tag,
                "exported": exported,
                "exported_mode": mode,
                "has_intent_filter": has_filter,
            })
    return entries


def _top_findings(stage_outputs: dict) -> list[str]:
    """Short, human-readable summary lines from whichever stages succeeded."""
    findings: list[str] = []
    manifest_out = stage_outputs.get("manifest", {})
    if manifest_out:
        if manifest_out.get("debuggable"):
            findings.append("App is debuggable")
        exported = manifest_out.get("exported_components", [])
        if exported:
            findings.append(f"{len(exported)} exported component(s)")
        dangerous = manifest_out.get("dangerous_permissions", [])
        if dangerous:
            findings.append(f"{len(dangerous)} dangerous permission(s)")
    secrets_out = stage_outputs.get("secrets", {})
    findings_dict = secrets_out.get("findings", {})
    if isinstance(findings_dict, dict):
        # {"package": ..., "results": [{"name", "matches"}]}; LinkFinder lists URLs and paths, not secrets
        count = sum(len(item.get("matches") or []) for item in findings_dict.get("results") or []
                    if isinstance(item, dict) and str(item.get("name")).lower() != "linkfinder")
        if count:
            findings.append(f"{count} hardcoded secret(s)")
    quark_out = stage_outputs.get("quark", {})
    quark_matches = quark_out.get("matches", []) if isinstance(quark_out, dict) else []
    if quark_matches:
        crimes = sorted({str(m.get("crime", "unknown")) for m in quark_matches})
        findings.append("quark: " + "; ".join(crimes[:3]))
    return findings


def _apkid_matches(apkid_output: dict) -> str:
    """What apkid matched, lower-cased; its file names carry the APK's path, which says nothing."""
    files = apkid_output.get("files") if isinstance(apkid_output, dict) else None
    return str([entry.get("matches") for entry in files or [] if isinstance(entry, dict)]).lower()


def _apk_entry_names(apk_path: str) -> list[str]:
    """The APK's entry names, or none when it does not open as a zip."""
    try:
        with open_apk(apk_path) as zf:
            return zf.namelist()
    except Exception:  # noqa: BLE001 - the framework guess is best effort; the stages report a bad APK
        return []


def _derive_framework(apkid_output: dict, entries: list[str] | None = None) -> str | None:
    """Best-effort framework identification; None when neither the APK's files nor apkid said anything.

    apkid has no rules for Flutter, React Native or Unity apps (it reported "dexguard"/"r8" for the
    FreeRASP Flutter and React Native demos and a Unity il2cpp game), so the engine files in the APK
    (libflutter.so, index.android.bundle, global-metadata.dat, ...) decide first.
    """
    from android_re_mcp.handlers.framework_strings import _framework_guess

    if entries:
        guess = _framework_guess(entries)
        if guess != ["Native (Java/Kotlin)"]:
            return " + ".join(guess)
    if not apkid_output:
        return None  # no engine file and no apkid run: nothing identified it
    raw = _apkid_matches(apkid_output)
    if "flutter" in raw:
        return "Flutter"
    if "react native" in raw or "libreactnativejni" in raw:
        return "React Native"
    if "unity" in raw:
        return "Unity"
    if "xamarin" in raw:
        return "Xamarin"
    return "Native (Java/Kotlin)"


def _derive_protection_tier(apkid_output: dict, manifest_result: dict | None = None) -> str:
    """Estimate protection tier from apkid + manifest analysis; "unknown" without apkid output."""
    del manifest_result  # kept for future manifest-based signals
    if not apkid_output:
        return "unknown"
    raw = _apkid_matches(apkid_output)
    if any(k in raw for k in ["guardsquare", "dexguard", "arxan", "promon", "zimperium"]):
        return "enterprise"
    if any(k in raw for k in ["proguard", "r8", "obfuscator", "packer", "protector"]):
        return "standard"
    return "none"


# ── quark_scan helpers ─────────────────────────────────────────────────────

# freshquark clones quark-rules into ~/.quark-engine/quark-rules; older
# layouts nested a further rules/ inside it. Both are tolerated.
_QUARK_RULES_CANDIDATES = (
    "~/.quark-engine/quark-rules/rules",
    "~/.quark-engine/quark-rules/rules/rules",
)


def _quark_rules_dir(explicit: object) -> Path | None:
    """Resolve the quark rule directory: explicit arg, else freshquark's location."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(str(explicit)).expanduser())
    candidates.extend(Path(p).expanduser() for p in _QUARK_RULES_CANDIDATES)
    for candidate in candidates:
        if candidate.is_dir() and any(candidate.glob("*.json")):
            return candidate
    return None


def _quark_log_into_logs_dir() -> None:
    """Keep quark-engine's log file out of the server's working directory.

    quark/utils/logger.py builds ``logging.FileHandler(f"{date}.quark.log", mode="w")`` the moment it is
    imported, so the file landed in whatever directory the MCP client started the server from (a repo
    checkout, the user's home), truncated by every new process. Import that module first with
    ``logging.FileHandler`` swapped for a subclass that opens a relative ``*.quark.log`` under logs_dir()
    in append mode. If quark was imported before this ran, the handler it built is re-pointed instead (the
    file it already opened stays where it is). Best effort: a quark layout change never blocks a scan.
    """
    import importlib
    import os
    import sys

    try:
        target = logs_dir()
        module = sys.modules.get("quark.utils.logger")
        if module is None:
            real = logging.FileHandler

            class _InLogsDir(real):  # type: ignore[valid-type, misc]
                def __init__(self, filename, mode="a", encoding=None, delay=False, errors=None):
                    name = os.fspath(filename)
                    if name.endswith(".quark.log") and not os.path.isabs(name):
                        filename, mode = target / os.path.basename(name), "a"
                    super().__init__(filename, mode, encoding, delay, errors)

            logging.FileHandler = _InLogsDir  # type: ignore[misc]
            try:
                module = importlib.import_module("quark.utils.logger")
            finally:
                logging.FileHandler = real  # type: ignore[misc]
        handler = getattr(module, "defaultHandler", None)
        if isinstance(handler, logging.FileHandler) and Path(handler.baseFilename).parent != target:
            handler.acquire()
            try:
                handler.close()
                handler.baseFilename = str(target / Path(handler.baseFilename).name)
                handler.mode = "a"
            finally:
                handler.release()
    except Exception:  # noqa: BLE001 — never block the scan over where quark logs
        logger.debug("could not move quark's log into the logs directory", exc_info=True)


def _quark_run_scan(
    apk_path: str,
    rules_dir: Path,
    keywords: list[str],
    min_score: int,
    max_results: int,
) -> dict:
    """Run quark rules over the APK. Engine-level work; quark must be importable."""
    import warnings as _warnings

    with _warnings.catch_warnings():
        _warnings.simplefilter("ignore")
        try:
            # quark logs to stderr via loguru; MCP stdio needs stderr quiet.
            from loguru import logger as _quark_logger

            _quark_logger.remove()
        except Exception:  # noqa: BLE001 — loguru may be absent or already detached
            pass
        _quark_log_into_logs_dir()
        from quark.script import Rule, runQuarkAnalysis

        rule_files = sorted(rules_dir.glob("*.json"))
        matches: list[dict] = []
        rule_errors: list[str] = []
        evaluated = 0

        for path in rule_files:
            try:
                rule = Rule(str(path))
            except Exception as exc:  # noqa: BLE001 — skip malformed rules
                rule_errors.append(f"{path.name}: {exc}")
                continue

            # Cheap filters before the expensive per-rule analysis.
            label_text = " ".join(str(label) for label in rule.label).lower()
            crime_text = str(rule.crime).lower()
            if keywords and not any(
                k in crime_text or k in label_text for k in keywords
            ):
                continue
            if min_score and (rule.score or 0) < min_score:
                continue

            evaluated += 1
            try:
                analysis = runQuarkAnalysis(apk_path, rule)
                behaviors = analysis.behaviorOccurList
            except Exception as exc:  # noqa: BLE001 — one bad rule, not the scan
                rule_errors.append(f"{path.name}: analysis failed: {exc}")
                continue

            if not behaviors:
                continue

            # check_item is quark's five-stage checklist; behaviours exist
            # only once the sequence check (stage 4) passed.
            level = sum(1 for flag in rule.check_item if flag)
            for behavior in behaviors:
                matches.append(
                    {
                        "rule": path.stem,
                        "crime": rule.crime,
                        "level": level,
                        "score": rule.score,
                        "permission": list(rule.permission),
                        "caller": _format_ref(
                            behavior.methodCaller.className,
                            behavior.methodCaller.methodName,
                        ),
                        "first_api": _format_ref(
                            behavior.firstAPI.className, behavior.firstAPI.methodName
                        ),
                        "second_api": _format_ref(
                            behavior.secondAPI.className, behavior.secondAPI.methodName
                        ),
                    }
                )

        matches.sort(key=lambda m: (m["level"], m["score"]), reverse=True)
        match_count = len(matches)
        return {
            "apk": apk_path,
            "rules_dir": str(rules_dir),
            "rules_total": len(rule_files),
            "rules_evaluated": evaluated,
            "keywords": keywords,
            "min_score": min_score,
            "match_count": match_count,
            "matches": matches[:max_results],
            "rule_errors": rule_errors[:5],
            "rule_error_count": len(rule_errors),
        }


def _quark_report(apk_path: str, rules_dir: Path, scan: dict) -> str:
    lines = ["=== Quark Behaviour Scan ===", f"APK: {apk_path}"]
    lines.append(
        f"Rules: {scan['rules_evaluated']} evaluated of {scan['rules_total']} "
        f"from {scan['rules_dir']}"
    )
    if scan["keywords"]:
        lines.append(f"Keyword filter: {', '.join(scan['keywords'])}")
    if scan["rule_error_count"]:
        lines.append(
            f"Note: {scan['rule_error_count']} rule(s) failed to load or analyse "
            f"(first: {scan['rule_errors'][0]})"
        )
    if not scan["matches"]:
        lines.append("No behaviour matched the scanned rules.")
        return "\n".join(lines)

    lines.append(f"--- Matches ({scan['match_count']}) ---")
    for m in scan["matches"]:
        lines.append(f"[Level {m['level']}/5 | score {m['score']}] {m['crime']} ({m['rule']})")
        if m["permission"]:
            lines.append(f"  permission: {', '.join(m['permission'])}")
        lines.append(f"  caller: {m['caller']}")
        lines.append(f"  first: {m['first_api']}")
        lines.append(f"  second: {m['second_api']}")
    if scan["match_count"] > len(scan["matches"]):
        lines.append(f"… +{scan['match_count'] - len(scan['matches'])} more (raise max_results)")
    return "\n".join(lines)
