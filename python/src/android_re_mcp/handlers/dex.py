"""
handlers/dex.py — DEX surgery via the pinned dexfile-cli jar (E-PY-17).

dexfile-cli (https://github.com/FlyPhantomFly/dexfile-cli, MIT) wraps
com.v7878.dex (DexFile; the vendored build is the 5f12c35 snapshot —
see dexfile-cli vendor/README.md, which adds milestone dex007–013) — read, convert, patch, assemble and
split dex files, including dex 041 containers, odex variants, hidden-API
flags and (read-side) cdex inside packer-shuffled blobs. The jar is a
pinned SHA-256 ``--setup`` download into ~/tools, invoked exactly like
apktool.

Every call is one subprocess; one JSON object comes back on stdout, with
exit codes 0 ok / 1 unexpected / 2 usage / 3 not-a-dex / 4 invalid-dex /
5 ambiguous-odex mapped to honest statuses (the CLI has emitted 5 for an
ambiguous-odex refusal since 0.2.2). List outputs ride the E-PY-15
caps; this wrapper caps each call at _TIMEOUT (the CLI has no internal
time cap of its own). The dex-patch fast loop is: dex_extract →
dex_patch → zipfile swap → apk_sign (no apktool resource rebuild); the
smali_patch → apk_rebuild_sign loop stays the general path.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from android_re_mcp.clitools import find_cli, jvm_text, zip_flag_hint
from android_re_mcp.handlers import mapping as mapping_mod
import zipfile
from pathlib import Path

from android_re_mcp.handlers.caps import cap_items
from android_re_mcp.handlers.apkops import ApkOpsHandler, _coerce_int
from android_re_mcp import guard
from android_re_mcp.handlers.apkscan import (
    open_apk,
    _read_entry,
    entry_cap_mb,
    read_file_capped,
    sha256_file,
)
from android_re_mcp.paths import artifact_key, data_dir, tools_dir

_JAR_NAME = "dexfile-cli.jar"
_TIMEOUT = 600  # dex surgery on huge packs; the wrapper's own cap — the CLI has none

_VALID_OPS = ("replace-const-string", "rename", "retarget-invoke", "flip-flags", "replace-method-body")
_VALID_FLAGS = {"PUBLIC", "PRIVATE", "PROTECTED", "STATIC", "FINAL", "SYNCHRONIZED",
                "VOLATILE", "BRIDGE", "TRANSIENT", "VARARGS", "NATIVE", "INTERFACE",
                "ABSTRACT", "STRICT", "SYNTHETIC", "ANNOTATION", "ENUM", "CONSTRUCTOR",
                "DECLARED_SYNCHRONIZED"}

# B5: the JVM itself rejects the jar's classes before the CLI's main() runs.
# OpenJDK prints e.g. "UnsupportedClassVersionError: ... class file version
# 61.0" (Java 17 bytecode); older JVMs may print just the exception name.
_OLD_JVM_PATTERN = re.compile(
    r"UnsupportedClassVersionError|class file version (?:5[5-9]|6[0-9]|7[0-9])\.\d"
)

_OP_REQUIREMENTS = {
    "replace-const-string": ("old", "new"),
    "rename": ("target", "new_name"),
    "retarget-invoke": ("class", "name", "to_class"),
    "flip-flags": ("class",),
    "replace-method-body": ("class", "method", "smali"),
}


class DexHandler:
    """Stateless dex surgery over the dexfile-cli jar (asyncio.to_thread pool)."""

    # ── plumbing ──────────────────────────────────────────────────────────

    def _require(self, tool: str) -> dict | tuple[str, str]:
        jar = tools_dir() / _JAR_NAME
        java = find_cli("java")
        if not jar.is_file():
            return {
                "status": "missing_tool",
                "tool": tool,
                "error": "dexfile-cli.jar not found in the tools dir.",
                "hint": "Run android-re-mcp --setup, or install_tool dexfile-cli "
                        "(https://github.com/FlyPhantomFly/dexfile-cli/releases).",
            }
        if java is None:
            return {
                "status": "missing_tool",
                "tool": tool,
                "error": "java not found on PATH (java 17+ required).",
                "hint": "Install a JDK/JRE 17+ (e.g. sudo apt install default-jre).",
            }
        return str(jar), java

    # B1: the CLI prints UTF-8 always (0.3.x re-binds stdout/stderr to
    # UTF-8 PrintStreams), but under a C-locale host the JVM launcher
    # decodes ARGV and encodes FILE NAMES with sun.jnu.encoding
    # (ANSI_X3.4-1968) — non-ASCII paths and args get mangled or rejected
    # before main() runs. Two mitigations, in order of preference:
    #   1. if the system has any UTF-8 locale, hand it to the child via
    #      LC_ALL/LANG — that fixes args AND paths in one step;
    #   2. otherwise route non-ASCII ARGUMENTS through --args-file (a
    #      UTF-8 JSON array file; the file PATH itself stays ASCII via
    #      mkstemp). Non-ASCII file PATHS are not repairable this way —
    #      the CLI reports that honestly as a usage error with the
    #      locale hint, and the wrapper passes it through.

    def _detect_utf8_locale(self) -> str | None:
        """First UTF-8 locale from `locale -a`, or None. Mockable in tests."""
        try:
            proc = subprocess.run(["locale", "-a"], capture_output=True, text=True, errors="replace",
                                  timeout=5, stdin=subprocess.DEVNULL)
        except Exception:  # noqa: BLE001 — no locale binary, odd OSError
            return None
        for line in (proc.stdout or "").splitlines():
            name = line.strip().strip('"')
            norm = name.replace("-", "_").lower()
            if norm.endswith(".utf8") or norm.endswith(".utf_8"):
                return name
        return None

    def _prepare_run(self, cli_args: list[str]) -> tuple[dict, list[str], bool]:
        """Build the child environment and decide on --args-file routing.

        Returns (env, argv_cli_args, route_through_args_file).
        """
        env = os.environ.copy()
        try:
            utf8_locale = self._detect_utf8_locale()
        except Exception:  # noqa: BLE001 — a broken probe must not break the run
            utf8_locale = None
        if utf8_locale:
            env["LC_ALL"] = utf8_locale
            env["LANG"] = utf8_locale
            return env, cli_args, False
        # no UTF-8 locale on the system: the launcher will mangle non-ASCII
        # argv — route through --args-file when there is any
        route = any(not arg.isascii() for arg in cli_args)
        return env, cli_args, route

    def _run(self, tool: str, cli_args: list[str]) -> dict:
        required = self._require(tool)
        if isinstance(required, dict):
            return required
        jar, java = required
        env, cli_args, route_args_file = self._prepare_run(cli_args)

        args_file: str | None = None
        try:
            if route_args_file:
                fd, name = tempfile.mkstemp(prefix="dex-args-", suffix=".json", dir=data_dir())
                with os.fdopen(fd, "w", encoding="ascii") as fh:
                    # ensure_ascii keeps the FILE pure ASCII (json escapes the
                    # non-ASCII code points); the CLI reads it back as UTF-8
                    json.dump(cli_args, fh, ensure_ascii=True)
                args_file = name
                call_args = [java, "-jar", jar, "--args-file", name]
            else:
                call_args = [java, "-jar", jar, *cli_args]
            try:
                proc = subprocess.run(
                    call_args,
                    capture_output=True, timeout=_TIMEOUT,
                    encoding="utf-8", errors="replace",  # B1: decode the CLI's UTF-8 output
                    env=env,
                    stdin=subprocess.DEVNULL,
                )
            except subprocess.TimeoutExpired:
                return {"status": "error", "tool": tool,
                        "error": f"dexfile-cli timed out after {_TIMEOUT}s"}
            except Exception as exc:  # noqa: BLE001
                return {"status": "error", "tool": tool, "error": str(exc)}

            if route_args_file and proc.returncode == 2:
                text = (proc.stdout or "") + (proc.stderr or "")
                if "unknown flag '--args-file'" in text:
                    # pre-0.3.x jar without --args-file: retry with direct argv
                    # (the non-ASCII args will mangle, but the pre-existing
                    # behavior is the honest fallback)
                    try:
                        proc = subprocess.run(
                            [java, "-jar", jar, *cli_args],
                            capture_output=True, timeout=_TIMEOUT,
                            encoding="utf-8", errors="replace",
                            env=env,
                            stdin=subprocess.DEVNULL,
                        )
                    except subprocess.TimeoutExpired:
                        return {"status": "error", "tool": tool,
                                "error": f"dexfile-cli timed out after {_TIMEOUT}s"}
                    except Exception as exc:  # noqa: BLE001
                        return {"status": "error", "tool": tool, "error": str(exc)}
        finally:
            if args_file is not None:
                Path(args_file).unlink(missing_ok=True)

        stdout = proc.stdout.strip()
        if proc.returncode == 0 and stdout and not stdout.startswith(("{", "[")):
            # a 1.10.0 'ok' whose result was an error dict: the CLI printed
            # something else — report it honestly instead
            return {"status": "error", "tool": tool,
                    "error": f"dexfile-cli printed non-JSON output: {stdout[:300]}"}
        try:
            parsed = json.loads(stdout) if stdout else {}
        except json.JSONDecodeError:
            parsed = {"error": (stdout or jvm_text(proc.stderr))[:800]}
        if isinstance(parsed, list):  # parsed.get would raise on an array
            parsed = {"error": "unexpected JSON-array output from dexfile-cli",
                      "raw": json.dumps(parsed)[:400]}
        if proc.returncode == 0:
            return {"status": "ok", "tool": tool, "result": parsed}
        # B5: a JVM too old for the jar's classes dies before the CLI's main()
        # runs — stdout is empty and stderr carries the UnsupportedClassVersion-
        # Error. That is a tool-harness problem, not an unexpected CLI error:
        # report it missing_tool-style with the JDK 17+ hint. No extra
        # `java -version` call per invocation — the stderr pattern is enough.
        stderr_text = jvm_text(proc.stderr)
        if _OLD_JVM_PATTERN.search(stderr_text):
            return {"status": "missing_tool", "tool": tool,
                    "error": "the java on PATH is too old for dexfile-cli: "
                             + stderr_text[:300],
                    "hint": "Install JDK 17+ and make sure it is the java on PATH "
                            "(the jar's classes are Java 17 bytecode, class major 61)"}
        kind = parsed.get("kind", "unexpected")
        message = str(parsed.get("error") or stderr_text or "jvm error")[:800]
        result = {"status": "error", "tool": tool, "error": message, "kind": kind}
        hint = zip_flag_hint(message)
        if hint:
            result["hint"] = hint
        return result

    def _default_dir(self, input_path: str, suffix: str) -> str:
        # stem+path/size/mtime key: two different base.apk files must not
        # share results (1.10.0 keyed by stem alone — R7-12)
        return str(data_dir() / "dex" / artifact_key(input_path, suffix))

    # ── dex_info ──────────────────────────────────────────────────────────

    def dex_info(self, args: dict) -> dict:
        """[TOOL] Read-only dex metadata: version, target API, counts."""
        dex_path = args.get("dex_path", "")
        cli_args = ["info", dex_path]
        if args.get("api"):
            cli_args += ["--api", str(args["api"])]
        if args.get("era"):
            cli_args += ["--era", str(args["era"])]
        if args.get("scan"):
            cli_args += ["--scan"]
        if args.get("classes"):
            limit = _coerce_int(args.get("limit"), 200, lo=1, hi=2000)
            cli_args += ["--classes", "--limit", str(limit)]
        result = self._run("dex_info", cli_args)
        if result.get("status") != "ok":
            return result
        out = result["result"]
        if isinstance(out.get("classes_list"), list):
            shown, info = cap_items(out["classes_list"], "raise the limit or narrow with dex_extract")
            out["classes_list"] = shown
            out["total"] = out.get("classes_list_total", info["total"])
            if info["truncated"]:
                out["truncated"] = True
                out["hint"] = info["hint"]
        return result

    # ── dex_extract ───────────────────────────────────────────────────────

    def dex_extract(self, args: dict) -> dict:
        """[TOOL] Pull every .dex entry out of an APK (041 containers split)."""
        input_path = args.get("apk_path") or args.get("dex_path") or ""
        out_dir = args.get("output_dir") or self._default_dir(input_path, "_extract")
        cli_args = ["extract", input_path, "--out", out_dir]
        if args.get("api"):
            cli_args += ["--api", str(args["api"])]
        if args.get("era"):
            cli_args += ["--era", str(args["era"])]
        # Duplicate entry names are the CLI's business since 0.4.0: each
        # copy is written under its own `.dupN` name with a
        # `duplicate_entry` warning, which passes through in the result.
        # The old wrapper-side refusal contradicted the pinned CLI.
        return self._refuse_when_nothing_is_dex(self._run("dex_extract", cli_args), input_path)

    @staticmethod
    def _refuse_when_nothing_is_dex(result: dict, input_path: str) -> dict:
        """pass-6 F-95: an extract in which no written file is a readable dex is an error.

        dexfile-cli 0.4.0 and older copy a bare input that is not a dex to `<name>.dex` and answer
        ok, with only `info.version: unreadable` on the entry (0.5.0+ refuses it with `not_a_dex`, rc 3).
        The copies are removed, never the input itself; the guard stays for older installs.
        """
        if result.get("status") != "ok":
            return result
        files = (result.get("result") or {}).get("dex_files") or []
        if not files or not all(
            isinstance(f, dict) and (f.get("info") or {}).get("version") == "unreadable" for f in files
        ):
            return result
        try:
            source = Path(input_path).resolve()
        except OSError:
            source = None
        for entry in files:
            written = Path(str(entry.get("path") or ""))
            try:
                if entry.get("path") and written.is_file() and written.resolve() != source:
                    written.unlink()
            except OSError:
                pass
        reason = (files[0].get("info") or {}).get("error") or "no readable dex magic"
        return {"status": "error", "tool": "dex_extract", "kind": "not_a_dex",
                "error": f"nothing in '{input_path}' reads as a dex: {reason}"}

    # ── dex_convert ───────────────────────────────────────────────────────

    def dex_convert(self, args: dict) -> dict:
        """[TOOL] Convert between dex versions (vdex/cdex → 037 by default, flat dex → 035)."""
        in_path = args.get("in_path") or ""
        version = args.get("target_version")
        if version == "cdex001" and not args.get("allow_unloadable"):
            return {"status": "error", "tool": "dex_convert",
                    "error": "cdex write requires allow_unloadable=true — the output is a "
                             "standalone/analysis artifact, not PathClassLoader-loadable on-device"}
        allow_note = None
        if version == "cdex001" and args.get("allow_unloadable"):
            allow_note = ("cdex output written by opt-in: standalone/analysis artifact — "
                          "not PathClassLoader-loadable on-device")
        default_note = None
        if not version:
            version, default_note = self._default_target(in_path)
        cli_args = ["convert", in_path, "--to", version]
        if args.get("api"):
            cli_args += ["--api", str(args["api"])]
        if args.get("era"):
            cli_args += ["--era", str(args["era"])]
        if args.get("allow_ambiguous"):
            cli_args += ["--allow-ambiguous-odex"]
        if args.get("output_path"):
            cli_args += ["--out", args["output_path"]]
        result = self._run("dex_convert", cli_args)
        if result.get("status") == "ok":
            notes = []
            if allow_note:
                notes.append(allow_note)
            if default_note:
                notes.append(default_note)
            notes.append("round-trips re-serialize: semantic content survives, layout does not")
            result["note"] = "; ".join(notes)
        return result

    @staticmethod
    def _default_target(in_path: str) -> tuple[str, str | None]:
        """Pick the convert target when the caller doesn't force one.

        Legacy-ART inputs (vdex wrapper or bare cdex) carry Android 9 (API 28)
        era code, so the closest standard target is DEX037, not 035 — writing
        035 would mislabel content that legitimately needs 26+ semantics.
        Flat dex (the jadx-decompile case) stays 035 for maximum reader
        compatibility. Returns (version, note).
        """
        try:
            with open(in_path, "rb") as fh:
                magic = fh.read(4)
        except OSError:
            return "035", None
        if magic in (b"vdex", b"cdex"):
            return "037", (f"legacy-ART input ({magic.decode(errors='replace')}…): target "
                           "defaulted to 037 (API 28+ era) — pass target_version to override")
        return "035", None

    # ── dex_patch ─────────────────────────────────────────────────────────

    def dex_patch(self, args: dict) -> dict:
        """[TOOL] Targeted dex-model edits (const-string, rename, flags, method bodies)."""
        dex_path = args.get("dex_path", "")
        ops = args.get("ops")
        error = self._validate_ops(ops)
        if error:
            return {"status": "error", "tool": "dex_patch", "error": error}

        out_path = args.get("output_path")
        # Check the jar/java before any side effect: a missing-tool call must
        # not leave a .bak next to the input.
        if out_path is None:
            required = self._require("dex_patch")
            if isinstance(required, dict):
                return required
            # smali_patch discipline: back up the input before an in-place modify
            bak = Path(dex_path + ".bak")
            if not bak.exists() and Path(dex_path).is_file():
                shutil.copy2(dex_path, bak)

        ops_file = None
        try:
            fd, ops_name = tempfile.mkstemp(prefix="dex-ops-", suffix=".json", dir=data_dir())
            ops_file = Path(ops_name)
            with os.fdopen(fd, "w") as fh:
                json.dump(ops, fh)
            cli_args = ["patch", dex_path, "--ops", str(ops_file)]
            if args.get("api"):
                cli_args += ["--api", str(args["api"])]
            if args.get("era"):
                cli_args += ["--era", str(args["era"])]
            if args.get("allow_ambiguous"):
                cli_args += ["--allow-ambiguous-odex"]
            if out_path:
                cli_args += ["--out", out_path]
            result = self._run("dex_patch", cli_args)
        finally:
            if ops_file is not None:
                ops_file.unlink(missing_ok=True)
        if result.get("status") == "ok":
            payload = {**result.get("result", {})}
            ops = payload.get("ops")
            if isinstance(ops, list) and ops:
                zero = [op.get("op") for op in ops
                        if isinstance(op, dict) and not (op.get("matched") or 0)]
                if zero and len(zero) == len(ops):
                    # every op matched nothing: the CLI still exits 0, but a
                    # plain ok-with-next-step would read as success
                    payload["unmatched_ops"] = zero
                    payload["unmatched_op_indexes"] = list(range(len(ops)))
                    result["status"] = "warning"
                elif zero:
                    payload["unmatched_ops"] = zero
                    # F-16 wrapper round: per-op counts (dexfile-cli with the
                    # matched-per-op counting) make two same-type ops differ;
                    # the 0-based indexes name the failed ones. Older jars
                    # report per-type counts — the same shape, coarser values.
                    payload["unmatched_op_indexes"] = [
                        i for i, op in enumerate(ops)
                        if isinstance(op, dict) and not (op.get("matched") or 0)]
                    payload["next_step"] = ("zip the patched dex back into an APK copy, "
                                            "then apk_sign")
                else:
                    # the CLI's note explains matched=0; do not present it as if
                    # something failed when every op matched
                    payload["note"] = "all requested operations matched"
                    payload["next_step"] = ("zip the patched dex back into an APK copy, "
                                            "then apk_sign")
            else:
                payload["next_step"] = ("zip the patched dex back into an APK copy, "
                                        "then apk_sign")
            result["result"] = payload
        return result

    @staticmethod
    def _validate_ops(ops) -> str | None:
        if not isinstance(ops, list) or not ops:
            return ("ops must be a non-empty JSON array of operations (supported: "
                    + ", ".join(_VALID_OPS) + ")")
        for op in ops:
            if not isinstance(op, dict):
                return "each operation must be a JSON object"
            op_type = op.get("op")
            if op_type not in _VALID_OPS:
                return (f"unknown op '{op_type}' — supported: " + ", ".join(_VALID_OPS))
            for key in _OP_REQUIREMENTS[op_type]:
                if key not in op or op[key] in ("", None):
                    return f"op '{op_type}' is missing required field '{key}'"
            # C2 (wrapper half): mirror the CLI's per-op validation so a bad
            # op is refused with a wrapper-side message instead of a CLI
            # usage error after the temp file round-trip.
            if op_type == "rename" and op.get("target") in ("method", "field"):
                if "name" not in op or op["name"] in ("", None):
                    return (f"rename op with target '{op['target']}' is missing "
                            f"required field 'name'")
            if op_type == "rename" and op.get("target") not in ("class", "method", "field"):
                return "rename op needs target: class|method|field"
            if op_type == "flip-flags":
                if "method" in op and "field" in op:
                    return "flip-flags takes 'method' or 'field', not both"
                if "set" not in op and "clear" not in op:
                    return "flip-flags needs 'set' or 'clear' (a list of flag names)"
                for direction in ("set", "clear"):
                    flags = op.get(direction, [])
                    if not isinstance(flags, list):
                        return f"flip-flags '{direction}' must be a list"
                    for flag in flags:
                        name = str(flag).upper()
                        if not (name in _VALID_FLAGS
                                or (name.startswith("0X") and len(name) <= 10
                                    and all(c in "0123456789ABCDEF" for c in name[2:]))):
                            return (f"unknown access flag '{flag}' — use standard dex flag "
                                    f"names or 0x… hex (supported: {', '.join(sorted(_VALID_FLAGS))})")
            if op_type == "replace-method-body" and not str(op.get("smali", "")).strip():
                return "replace-method-body needs non-empty smali text (it must carry .locals and the method body)"
        return None

    # ── dex_assemble ──────────────────────────────────────────────────────

    def dex_assemble(self, args: dict) -> dict:
        """[TOOL] One smali class → dex (SmaliIO)."""
        smali_text = args.get("smali_text", "")
        smali_path = args.get("path", "")
        if not smali_text and not smali_path:
            return {"status": "error", "tool": "dex_assemble",
                    "error": "provide smali_text or path (a .smali file)"}
        out_path = args.get("output_path") or str(
            data_dir() / "dex" / f"assemble-{time.time_ns()}.dex")  # ns: no same-second collision

        cli_args = ["assemble"]
        if args.get("api"):
            cli_args += ["--api", str(args["api"])]
        if args.get("era"):
            cli_args += ["--era", str(args["era"])]
        if smali_path:
            cli_args.append(smali_path)
        else:
            scratch = Path(data_dir())
            fd, tmp_name = tempfile.mkstemp(prefix="dex-assemble-", suffix=".smali", dir=scratch)
            os.close(fd)  # the descriptor leaked in 1.10.0; the write path re-opens by name
            Path(tmp_name).write_text(smali_text, encoding="utf-8")
            cli_args.append(tmp_name)

        try:
            result = self._run("dex_assemble", [*cli_args, "--out", out_path])
        finally:
            if not smali_path:
                Path(cli_args[-1]).unlink(missing_ok=True)
        if result.get("status") == "ok" and isinstance(result.get("result"), dict):
            result["result"]["note"] = ("smali text must carry .locals/.registers and "
                                        ".end method — the Smali grammar requires them")
        return result

    # ── dex_split ─────────────────────────────────────────────────────────

    def dex_split(self, args: dict) -> dict:
        """[TOOL] Shard a class list across dex files under the 64K-reference limit."""
        dex_path = args.get("dex_path", "")
        out_dir = args.get("output_dir") or self._default_dir(dex_path, "_split")
        cli_args = ["split", dex_path, "--out", out_dir]
        if args.get("api"):
            cli_args += ["--api", str(args["api"])]
        if args.get("era"):
            cli_args += ["--era", str(args["era"])]
        if args.get("allow_ambiguous"):
            cli_args += ["--allow-ambiguous-odex"]
        return self._run("dex_split", cli_args)

    # ── dex_read_class_outline ────────────────────────────────────────────

    def dex_read_class_outline(self, args: dict) -> dict:
        """[TOOL] Per-class dex outline without decompiling (dexfile-cli outline)."""
        required = self._require("dex_read_class_outline")
        if isinstance(required, dict):
            return required
        class_name = args.get("class_name", "")
        if not class_name:
            return {"status": "error", "tool": "dex_read_class_outline",
                    "error": "class_name is required (dotted, e.g. com.example.Foo)"}
        dex_path = args.get("dex_path", "")
        apk_path = args.get("apk_path", "")

        targets: list[str] = []
        skipped_entries: list[str] = []
        if dex_path:
            targets.append(dex_path)
        elif apk_path and Path(apk_path).is_file():
            # try every classes*.dex inside the APK until the class is found
            scratch = Path(data_dir()) / "outline" / artifact_key(apk_path)
            scratch_resolved = scratch.resolve()
            try:
                with open_apk(apk_path) as z:
                    for name in sorted(n for n in z.namelist()
                                       if n.startswith("classes") and n.endswith(".dex")):
                        # C6: a hostile entry name ("classes/../../x.dex")
                        # resolved outside the per-APK scratch dir (reproduced:
                        # a crafted APK wrote escape.dex outside the intended
                        # subdir, and a deeper ".." run resolves to a
                        # host-controlled path). The entry-name rule is the
                        # same one zip_update writes with; a resolved-path
                        # check is the backstop.
                        problem = ApkOpsHandler._entry_name_problem(name)
                        target = scratch / Path(apk_path).stem / name
                        if problem or not target.resolve().is_relative_to(scratch_resolved):
                            skipped_entries.append(name)
                            continue
                        p = target
                        p.parent.mkdir(parents=True, exist_ok=True)
                        if not p.exists():
                            data = _read_entry(z, z.getinfo(name), entry_cap_mb())
                            if data is None:
                                continue
                            p.write_bytes(data)
                        targets.append(str(p))
            except (zipfile.BadZipFile, OSError) as exc:
                return {"status": "error", "tool": "dex_read_class_outline", "error": str(exc)}
        else:
            return {"status": "error", "tool": "dex_read_class_outline",
                    "error": "provide dex_path or apk_path"}

        if not targets and skipped_entries:
            return {"status": "error", "tool": "dex_read_class_outline",
                    "error": (f"the APK's classes*.dex entries are all unusable "
                              f"({len(skipped_entries)} skipped with unsafe names); "
                              f"entry names: {', '.join(skipped_entries[:5])}")}

        last = None
        for target in targets:
            cli_args = ["outline", target, "--class", class_name]
            if args.get("api"):
                cli_args += ["--api", str(args["api"])]
            if args.get("era"):
                cli_args += ["--era", str(args["era"])]
            result = self._run("dex_read_class_outline", cli_args)
            if result.get("status") == "ok":
                mapping_path = args.get("mapping_path")
                if mapping_path:
                    annotated = mapping_mod.annotate_result(result, mapping_path, class_name)
                    if annotated.get("status") == "error":
                        result["mapping_error"] = annotated
                    else:
                        result = annotated
                return result
            last = result
        return last or {"status": "error", "tool": "dex_read_class_outline",
                        "error": "no dex targets to search"}

    # ── dex_read_pseudocode ───────────────────────────────────────────────

    def dex_read_pseudocode(self, args: dict) -> dict:
        """[TOOL] Targeted Java pseudocode for one class via an incremental jadx cache."""
        apk_path = args.get("apk_path", "")
        class_name = args.get("class_name", "")
        method = args.get("method")
        if not apk_path or not Path(apk_path).is_file():
            return {"status": "error", "tool": "dex_read_pseudocode",
                    "error": f"apk_path '{apk_path}' not found"}
        if not class_name:
            return {"status": "error", "tool": "dex_read_pseudocode",
                    "error": "class_name is required (dotted, e.g. com.example.Foo)"}
        try:
            guard.check_class_name(class_name)
        except guard.GuardError as exc:
            return {"status": "error", "tool": "dex_read_pseudocode", "error": str(exc)}
        jadx = find_cli("jadx")
        if jadx is None:
            return {"status": "missing_tool", "tool": "dex_read_pseudocode",
                    "error": "jadx not found on PATH.",
                    "hint": "Run android-re-mcp --setup"}

        cache_dir = Path(args.get("cache_dir") or (data_dir() / "jadx-cache" / artifact_key(apk_path)))
        # jadx --single-class writes <out>/sources/<path>/<Class>.java
        # An INNER class (a$b) is the exception: jadx decompiles the outer class as a unit and
        # writes the OUTER file, sources/com/x/a.java (pass-2 F-55: the handler looked only for
        # a$b.java and reported "no source" although the outer file holding the inner class was
        # right there). The inner simple name must appear in the text for the outer file to count.
        rel = class_name.replace(".", "/")
        candidates = [cache_dir / "sources" / f"{rel}.java",
                      cache_dir / f"{rel}.java"]
        if "$" in class_name:
            outer_rel = rel.split("$", 1)[0]
            candidates.insert(0, cache_dir / "sources" / f"{outer_rel}.java")
            candidates.insert(1, cache_dir / f"{outer_rel}.java")
        source_file = next((c for c in candidates if c.is_file()), None)
        if source_file is not None and "$" in class_name and not self._mentions_inner(source_file, class_name):
            source_file = None
        if source_file is not None:
            try:
                guard.resolve_inside(cache_dir, source_file, "the class source file")
            except guard.GuardError as exc:
                return {"status": "error", "tool": "dex_read_pseudocode", "error": str(exc)}

        if source_file is None:
            cache_dir.mkdir(parents=True, exist_ok=True)
            try:
                proc = subprocess.run(
                    [jadx, "--single-class", class_name, "--no-res",
                     "-d", str(cache_dir), apk_path],
                           stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, errors="replace", timeout=600)
            except subprocess.TimeoutExpired:
                return {"status": "error", "tool": "dex_read_pseudocode",
                        "error": "jadx --single-class timed out after 600s"}
            # jadx writes <out>/sources/<pkg path>/<Class>.java, so the exact path is the answer
            # (pass-2 F-30: the same-SimpleName rglob below found two files whenever another
            # package's `a.java` was already cached, discarded both, and reported "no source"
            # although sources/<pkg>/a.java existed — obfuscated apps hit that on most first reads)
            source_file = next((c for c in candidates if c.is_file()), None)
            if source_file is not None and "$" in class_name and not self._mentions_inner(source_file, class_name):
                source_file = None
            hits = [] if source_file is not None else sorted(
                cache_dir.rglob(f"{rel.rsplit('/', 1)[-1]}.java"))
            if source_file is None and not hits and proc.returncode != 0:
                return {"status": "error", "tool": "dex_read_pseudocode",
                        "error": f"jadx failed on '{class_name}': "
                                 f"{(jvm_text(proc.stderr) or proc.stdout.strip())[:400]}",
                        "hint": "use dex_read_class_outline for the structure (smali-level)"}
            # A13: for an output layout this code does not know, a same-SimpleName rglob hit
            # is only the class's file when exactly one exists; several hits are ambiguous
            # (the wrong package's file was returned as ok in 1.10.0)
            if source_file is None:
                source_file = hits[0] if len(hits) == 1 else None
            if source_file is not None:
                try:
                    guard.resolve_inside(cache_dir, source_file, "the class source file")
                except guard.GuardError as exc:
                    return {"status": "error", "tool": "dex_read_pseudocode", "error": str(exc)}
            if source_file is None:
                return {"status": "error", "tool": "dex_read_pseudocode",
                        "error": f"jadx produced no source for '{class_name}'",
                        "hint": "use dex_read_class_outline for the structure"}

        text = source_file.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        total = len(lines)
        if method:
            lines = self._extract_method(lines, method)
            if lines is None:
                return {"status": "error", "tool": "dex_read_pseudocode",
                        "error": f"method '{method}' not found in '{class_name}' (brace-matched slice)"}

        offset = _coerce_int(args.get("offset_lines"), 0, lo=0, hi=2**31 - 1)
        max_lines = _coerce_int(args.get("max_lines"), 400, lo=1, hi=2000)
        window = lines[offset:offset + max_lines]
        numbered = "\n".join(f"{i:>4}| {line}" for i, line in
                            enumerate(window, start=offset + 1))
        out: dict = {"class": class_name, "source": str(source_file),
                     "total_lines": total, "offset_lines": offset,
                     "lines": len(window), "code": numbered,
                     "note": "jadx pseudocode from the incremental single-class cache"}
        if method:
            out["method"] = method
        if offset + len(window) < total:
            out["truncated"] = True
            out["hint"] = f"offset_lines={offset + len(window)} for the next page"
        # mapping_path: attach the clearly-marked deobfuscation block (the
        # code text keeps jadx's raw names; the block carries the originals)
        mapping_path = args.get("mapping_path")
        if mapping_path:
            annotated = mapping_mod.annotate_result(out, mapping_path, class_name,
                                                    method, args.get("descriptor"))
            if annotated.get("status") == "error":
                annotated["tool"] = "dex_read_pseudocode"
                annotated["note"] = "the pseudocode above is unchanged; the mapping could not be applied"
                return {"status": "ok", "tool": "dex_read_pseudocode",
                        "output": out, "mapping_error": annotated}
            out = annotated
        return {"status": "ok", "tool": "dex_read_pseudocode", "output": out}

    @staticmethod
    def _mentions_inner(source_file: Path, class_name: str) -> bool:
        """Does the outer class's file hold the inner class ``class_name`` (``Outer$Inner``)?

        The simple name appearing in the text is the test, so a one-letter name is weak evidence, but a
        wrong yes only hands back the outer file jadx wrote and a wrong no turns a real class into an error.
        An unreadable file is a no, on both the cached path and the one after jadx has run.
        """
        simple = class_name.rsplit("$", 1)[-1]
        try:
            return simple in source_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False

    @staticmethod
    def _extract_method(lines: list[str], method: str) -> list[str] | None:
        """Brace-matched slice of one method from Java pseudocode."""
        start = None
        for i, line in enumerate(lines):
            if re.search(rf"\b{re.escape(method)}\s*\(", line):
                start = i
                break
        if start is None:
            return None
        depth = 0
        started = False
        out = []
        for j in range(start, len(lines)):
            out.append(lines[j])
            for ch in lines[j]:
                if ch == "{":
                    depth += 1
                    started = True
                elif ch == "}":
                    depth -= 1
            if started and depth <= 0:
                return out
        return out

    # ── dex_validate ──────────────────────────────────────────────────────

    def dex_validate(self, args: dict) -> dict:
        """[TOOL] Dex-level diagnostics: linkage + method-body analysis (DexFile ClassPath)."""
        dex_path = args.get("dex_path") or ""
        cli_args = ["validate", dex_path]
        if args.get("api"):
            cli_args += ["--api", str(args["api"])]
        if args.get("era"):
            cli_args += ["--era", str(args["era"])]
        if args.get("max_issues"):
            cli_args += ["--max-issues", str(max(1, int(args["max_issues"] or 200)))]
        result = self._run("dex_validate", cli_args)
        if result.get("status") == "ok" and isinstance(result.get("result"), dict):
            out = result["result"]
            if isinstance(out.get("issues"), list) and out["issues"]:
                shown, info = cap_items(out["issues"], "raise max_issues for more")
                out["issues"] = shown
                if info["truncated"]:
                    out["truncated"] = True
                    out["hint"] = info["hint"]
                elif out.get("truncated"):
                    out["hint"] = "issue list capped by max_issues; raise max_issues for more"
        return result

    # ── dex_merge ─────────────────────────────────────────────────────────

    def dex_merge(self, args: dict) -> dict:
        """[TOOL] Merge multiple dex files into one (reverse of dex_split)."""
        from android_re_mcp import guard

        dex_paths = args.get("dex_paths") or []
        if not isinstance(dex_paths, list) or len(dex_paths) < 2:
            return {"status": "error", "tool": "dex_merge",
                    "error": "dex_paths must be a list of at least two dex file paths"}
        for path in dex_paths:
            try:
                guard.check_path(str(path), "dex_path", "dex_merge")
            except guard.GuardError as exc:
                return {"status": "error", "tool": "dex_merge", "error": str(exc)}
        cli_args = ["merge", *[str(p) for p in dex_paths]]
        if args.get("output_path"):
            cli_args += ["--out", args["output_path"]]
        if args.get("api"):
            cli_args += ["--api", str(args["api"])]
        if args.get("era"):
            cli_args += ["--era", str(args["era"])]
        if args.get("allow_ambiguous"):
            cli_args += ["--allow-ambiguous-odex"]
        if args.get("allow_cdex"):
            cli_args += ["--allow-cdex"]
        result = self._run("dex_merge", cli_args)
        if result.get("status") == "ok" and isinstance(result.get("result"), dict):
            result["result"]["next_step"] = ("dex_info on the merged file; if a section "
                                             "hits the 64K limit, split the inputs first "
                                             "and merge each shard")
        return result

    # ── dex_swap (pure Python — the fast loop's zip step) ─────────────────

    def dex_swap(self, args: dict) -> dict:
        """[TOOL] Swap a patched dex back into an APK copy, other entries intact.

        Pure-Python zipfile rewrite (stdlib only — no jar needed). Sign the
        result afterwards with apk_sign (zipaligns + signs). The first
        in-place swap writes an .apk.bak next to the input, mirroring
        dex_patch's discipline.
        """
        import zipfile

        apk_path = args.get("apk_path", "")
        dex_path = args.get("dex_path", "")
        if not apk_path or not Path(apk_path).is_file():
            return {"status": "error", "tool": "dex_swap", "error": f"apk_path '{apk_path}' not found"}
        if not dex_path or not Path(dex_path).is_file():
            return {"status": "error", "tool": "dex_swap", "error": f"dex_path '{dex_path}' not found"}

        entry = args.get("entry_name") or self._find_dex_entry(apk_path, dex_path)
        if not entry:
            with zipfile.ZipFile(apk_path) as z:
                dexes = sorted(n for n in z.namelist()
                               if n.startswith("classes") and n.endswith(".dex"))
            return {"status": "error", "tool": "dex_swap",
                    "error": (f"could not match {Path(dex_path).name} to a dex entry by name, "
                              f"bytes or size; dex entries: {', '.join(dexes) or 'none'} — "
                              "pass entry_name explicitly (e.g. 'classes.dex')")}
        # C6: the entry name becomes a zip entry name — either replaced in
        # place or APPENDED as a new entry by the no-match path (writestr).
        # "../slipped.dex" was accepted and appended verbatim (reproduced):
        # a landmine for any extractor of the output APK, and any entry
        # (AndroidManifest.xml) could be overwritten with dex bytes. The
        # rule is the same one zip_update writes with; this tool is
        # dex-specific, so the name must also end with .dex (zip_update
        # handles arbitrary entries).
        if args.get("entry_name"):
            problem = ApkOpsHandler._entry_name_problem(entry)
            if problem:
                return {"status": "error", "tool": "dex_swap",
                        "error": f"entry_name refused: {problem} — pass a plain "
                                 "entry name like 'classes2.dex'"}
            if not entry.endswith(".dex"):
                return {"status": "error", "tool": "dex_swap",
                        "error": f"entry_name '{entry}' must end with .dex — this tool "
                                 "swaps a dex entry; use zip_update for other entries"}
        elif problem := ApkOpsHandler._entry_name_problem(entry):
            # auto-matched against a hostile APK ("classes/../evil.dex" matches
            # the classes*.dex filter) — refuse instead of writing the name
            return {"status": "error", "tool": "dex_swap",
                    "error": f"the matched entry name is refused ({problem}); "
                             "pass entry_name explicitly"}

        out_path = args.get("output_apk")
        bak_note = None
        if out_path is None:
            out_path = apk_path
            bak = Path(apk_path + ".bak")
            if not bak.exists():
                shutil.copy2(apk_path, bak)
                bak_note = str(bak)

        dex_bytes = read_file_capped(dex_path)  # R7-12: capped, same rule as opening an archive
        tmp = Path(str(out_path) + ".tmp")
        replaced = False
        try:
            with zipfile.ZipFile(apk_path) as src, \
                    zipfile.ZipFile(tmp, "w") as dst:
                for info in src.infolist():
                    if info.filename == entry:
                        # the swap target's own bytes are never read (the entry
                        # cap does not apply to it); matching, when it has to
                        # guess, goes through the capped _find_dex_entry
                        dst.writestr(info, dex_bytes)
                        replaced = True
                    else:
                        # untouched entry: stream source → destination, never
                        # held in memory (R5-1); ZipInfo preserved, so
                        # resources.arsc stays STORED
                        with src.open(info) as fsrc, dst.open(info, "w") as fdst:
                            shutil.copyfileobj(fsrc, fdst)
            if not replaced:
                with zipfile.ZipFile(tmp, "a") as dst:
                    dst.writestr(entry, dex_bytes)
            tmp.replace(out_path)
        except zipfile.BadZipFile as exc:
            tmp.unlink(missing_ok=True)
            return {"status": "error", "tool": "dex_swap", "error": f"bad zip: {exc}"}
        except Exception as exc:  # noqa: BLE001
            tmp.unlink(missing_ok=True)
            return {"status": "error", "tool": "dex_swap", "error": str(exc)}

        out: dict = {"status": "ok", "tool": "dex_swap", "output": {
            "apk": str(out_path), "entry": entry, "dex_bytes": len(dex_bytes),
            "next_step": "apk_sign (zipaligns + signs), then adb_install",
        }}
        if bak_note:
            out["output"]["backup"] = bak_note
        return out

    @staticmethod
    def _find_dex_entry(apk_path: str, dex_path: str) -> str:
        """Match: the dex file's basename as an entry name, then identical
        bytes, then size (classes*.dex only).

        An archive with more than one dex entry and no match gets NO
        default — the caller refuses and asks for entry_name (R7-6: the
        old dexes[0] fallback overwrote the primary dex). Only an
        archive with exactly one dex entry may default.
        """
        import hashlib

        dex_sha = sha256_file(dex_path)
        dex_size = Path(dex_path).stat().st_size
        base = Path(dex_path).name
        with open_apk(apk_path) as z:
            # only the dex entries are candidates — hashing every entry of a
            # 100 MB APK would be pure waste
            dexes = sorted(n for n in z.namelist()
                           if n.startswith("classes") and n.endswith(".dex"))
            if base in dexes:
                return base
            cap = entry_cap_mb()
            for name in dexes:
                data = _read_entry(z, z.getinfo(name), cap)
                if data is None:
                    continue
                if hashlib.sha256(data).hexdigest() == dex_sha:
                    return name
            for name in dexes:
                data = _read_entry(z, z.getinfo(name), cap)
                if data is None:
                    continue
                if len(data) == dex_size:
                    return name
            if len(dexes) == 1:
                return dexes[0]
            return ""

