"""
handlers/dex.py — DEX surgery via the pinned dexfile-cli jar (E-PY-17).

dexfile-cli (https://github.com/FlyPhantomFly/dexfile-cli, MIT) wraps
com.v7878.dex (DexFile) — read, search, disassemble, convert, patch, assemble and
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

from android_re_mcp.handlers.caps import cap_items, output_cap
from android_re_mcp.handlers.apkops import ApkOpsHandler, _coerce_int
from android_re_mcp import guard
from android_re_mcp.handlers.apkscan import (
    clear_encryption_flags,
    open_apk,
    _read_entry,
    entry_cap_mb,
    entry_over_cap,
    read_file_capped,
    sha256_file,
)
from android_re_mcp.paths import artifact_key, data_dir, tools_dir

_JAR_NAME = "dexfile-cli.jar"
_TIMEOUT = 600  # dex surgery on huge packs; the wrapper's own cap — the CLI has none

_VALID_OPS = ("replace-const-string", "rename", "retarget-invoke", "flip-flags", "replace-method-body",
              "return-constant", "add-method", "add-class", "delete-class")
# Ops and commands the jar gained in 0.8.0. The version is read from the jar, not assumed from the pin.
_OPS_SINCE_0_8 = {"return-constant", "add-method", "add-class", "delete-class"}
WHOLE_APK = (0, 8, 0)
# repair, coverage, recover and xrefs --reflections came with dexfile-cli 0.9.0
RECOVERY = (0, 9, 0)
_RENAME_FIXES = (0, 6, 3)
_VERSION_FILE = "io/github/flyphantomfly/dexfilecli/build.properties"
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
    "rename": ("target", "new_name", "class"),
    "retarget-invoke": ("class", "name", "to_class"),
    "flip-flags": ("class",),
    "replace-method-body": ("class", "method", "smali"),
    "return-constant": ("class", "method"),
    "add-method": ("class", "smali"),
    "add-class": ("smali",),
    "delete-class": ("class",),
}


def jar_version(jar: str | Path | None = None) -> tuple[int, ...]:
    """The version of the dexfile-cli jar, () when absent, (0,) for the ones before 0.6.3.

    Read from the jar's own properties file, which costs no JVM start.
    """
    path = Path(jar) if jar is not None else tools_dir() / _JAR_NAME
    if not path.is_file():
        return ()
    try:
        with zipfile.ZipFile(path) as z:
            text = (_read_entry(z, z.getinfo(_VERSION_FILE), 1) or b"").decode("utf-8", "replace")
    except (KeyError, OSError, zipfile.BadZipFile):
        return (0,)
    match = re.search(r"^version=(\d+)\.(\d+)\.(\d+)", text, re.MULTILINE)
    return tuple(int(part) for part in match.groups()) if match else (0,)


# The hierarchy subcommand and xrefs --args (DXF-4, DXF-1) are in dexfile-cli master and not yet in a
# release with its own version number, so they are found by the classes that implement them.
_CAPABILITY_CLASSES = {
    "hierarchy": "io/github/flyphantomfly/dexfilecli/HierarchyCommand.class",
    "args": "io/github/flyphantomfly/dexfilecli/ArgsScan.class",
}


def jar_capabilities(jar: str | Path | None = None) -> set[str]:
    """Which of ``hierarchy`` and ``args`` the dexfile-cli jar has; empty when the jar is absent.

    Read from the jar's class list, which costs no JVM start.
    """
    path = Path(jar) if jar is not None else tools_dir() / _JAR_NAME
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
    except (OSError, zipfile.BadZipFile):
        return set()
    return {name for name, cls in _CAPABILITY_CLASSES.items() if cls in names}


def _flag(name: str, value: object) -> str:
    """``--flag=value``: a value that starts with '-' stays a value."""
    return f"{name}={value}"


_JAVA_LITERALS = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])+\'|/\*.*?\*/|//.*')


def _strip_java_literals(line: str) -> str:
    """*line* without string and char literals and comments, so their braces do not count."""
    return _JAVA_LITERALS.sub(lambda m: " " if m.group(0).startswith("/") else '""', line)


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

    def _require_whole_apk(self, tool: str, what: str | None = None,
                           minimum: tuple[int, ...] = WHOLE_APK) -> dict | None:
        """The error for a call the installed jar is too old for, else None."""
        required = self._require(tool)
        if isinstance(required, dict):
            return required
        version = jar_version(required[0])
        if version >= minimum:
            return None
        have = ".".join(map(str, version)) if len(version) == 3 else "0.6.2 or older"
        need = ".".join(map(str, minimum))
        return {"status": "missing_tool", "tool": tool,
                "error": f"{what or tool} needs dexfile-cli {need} or newer; the installed jar is {have}.",
                "hint": "Run install_tool dexfile-cli, or android-re-mcp --setup, to get the pinned version."}

    @staticmethod
    def _input(tool: str, dex_path: str | None, apk_path: str | None) -> str | dict:
        """The one input path of a tool that takes dex_path or apk_path."""
        if bool(dex_path) == bool(apk_path):
            return {"status": "error", "tool": tool, "error": "provide dex_path or apk_path, one of them"}
        return str(dex_path or apk_path)

    @staticmethod
    def _pins(api: object, era: object) -> list[str]:
        return (["--api", str(api)] if api else []) + (["--era", str(era)] if era else [])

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
        source = cli_args[1] if len(cli_args) > 1 else ""
        if zipfile.is_zipfile(source):
            # Java's zip reader refuses the encryption flag packers fake; Android and open_apk ignore it
            with tempfile.TemporaryDirectory(prefix="dex-in-", dir=data_dir()) as scratch:
                plain = str(Path(scratch) / Path(source).name)
                if clear_encryption_flags(source, plain):
                    return self._run_jar(tool, required, [cli_args[0], plain, *cli_args[2:]],
                                         shown=(plain, source))
        return self._run_jar(tool, required, cli_args)

    def _run_jar(self, tool: str, required: tuple[str, str], cli_args: list[str],
                 shown: tuple[str, str] | None = None) -> dict:
        """One jar call. *shown*: a path in the answer to replace, and the caller's own path for it."""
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
        if shown:
            stdout = stdout.replace(shown[0], json.dumps(shown[1], ensure_ascii=False)[1:-1])
        if proc.returncode == 0 and stdout and not stdout.startswith(("{", "[")):
            # a 1.10.0 'ok' whose result was an error dict: the CLI printed
            # something else — report it honestly instead
            return {"status": "error", "tool": tool,
                    "error": f"dexfile-cli printed non-JSON output: {stdout[:300]}"}
        try:
            parsed = json.loads(stdout) if stdout else {}
        except json.JSONDecodeError:
            if proc.returncode == 0:
                return {"status": "error", "tool": tool,
                        "error": f"dexfile-cli printed broken JSON: {stdout[:300]}"}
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
        """[TOOL] Targeted dex-model edits on one dex, or on every dex of an APK."""
        apk_path = args.get("apk_path", "")
        dex_path = args.get("dex_path", "")
        dry_run = bool(args.get("dry_run"))
        ops = args.get("ops")
        error = self._validate_ops(ops)
        if not error and bool(apk_path) == bool(dex_path):
            error = "provide dex_path or apk_path, one of them"
        if not error and apk_path and args.get("output_path"):
            error = "output_path is for dex_path; the changed dexes of an APK go into output_dir"
        if error:
            return {"status": "error", "tool": "dex_patch", "error": error}
        new = sorted({op["op"] for op in ops} & _OPS_SINCE_0_8)
        what = ("patching a whole APK" if apk_path else "dry_run" if dry_run
                else f"op '{new[0]}'" if new else "'descriptor' or 'annotations' in an op"
                if any("descriptor" in op or "annotations" in op for op in ops) else None)
        if what:
            too_old = self._require_whole_apk("dex_patch", what)
            if too_old:
                return too_old
        old_rename = any(op["op"] == "rename" and op["target"] == "class" for op in ops) \
            and jar_version() < _RENAME_FIXES
        if old_rename:
            error = self._unsafe_class_renames(ops)
            if error:
                return {"status": "error", "tool": "dex_patch", "error": error}

        out_path = args.get("output_path")
        if apk_path:
            out_path = args.get("output_dir") or self._default_dir(apk_path, "_patched")
            dex_path = apk_path
        # Check the jar/java before any side effect: a missing-tool call must
        # not leave a .bak next to the input.
        in_place = out_path is None or (
            not apk_path and Path(out_path).exists() and Path(dex_path).is_file() and Path(out_path).samefile(dex_path))
        if in_place and not dry_run:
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
            if dry_run:
                cli_args += ["--dry-run"]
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
            if "next_step" in payload:
                if dry_run:
                    payload["next_step"] = "nothing was written; run again without dry_run to apply"
                elif apk_path:
                    payload["next_step"] = ("dex_swap each file in 'changed' into one APK copy (its 'dex' is the "
                                            "entry_name), then apk_sign")
            broken = []
            if payload.get("new_unresolved_references"):
                broken.append("refers to members its classes no longer have (new_unresolved_references)")
            if payload.get("references_to_deleted_classes"):
                # dexfile-cli 0.8.3+: a deletion may be meant (dead code), but code that reaches it fails
                broken.append("still refers to classes the ops deleted (references_to_deleted_classes), "
                              "which fails at run time unless that code is never reached")
            if payload.get("references_to_renamed_classes"):
                # dexfile-cli 0.8.4+: smali an op added still names a class another op renamed
                broken.append("has added code naming a class the ops renamed (references_to_renamed_classes); "
                              "write the new name in the smali")
            if broken:
                result["status"] = "warning"
                payload["next_step"] = f"the result {' and '.join(broken)}; fix the ops before using it"
            if old_rename:
                payload["warning"] = ("this dexfile-cli is older than 0.6.3: a class rename can leave the old type "
                                      "in method signatures and field references. Run dex_xrefs or decompile the "
                                      "result before using it, or update the jar")
            result["result"] = payload
        return result

    @staticmethod
    def _unsafe_class_renames(ops: list[dict]) -> str | None:
        """Class renames that jars before 0.6.3 hang on (swap, same name) or apply twice (chain)."""
        renames = {op.get("class"): op["new_name"] for op in ops
                   if op["op"] == "rename" and op["target"] == "class"}
        for old, new in renames.items():
            if new in renames:
                return (f"renaming class '{old}' to '{new}' while '{new}' is itself renamed needs dexfile-cli "
                        "0.6.3 or newer: older jars hang or send calls to the wrong class. Use separate "
                        "dex_patch calls, last name first")
        return None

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
            for key in ("old", "new", "class", "name", "to_class", "smali"):
                if key in op and (not isinstance(op[key], str) or op[key] == ""):
                    return f"op '{op_type}': '{key}' must be a non-empty string"
            if op_type == "return-constant":
                method = op.get("method")
                if isinstance(method, str) and ")" in method:
                    ret_desc = method.split(")", 1)[1].strip()
                    if ret_desc == "V" and op.get("value") is not None:
                        return "return-constant on a void method (V) returns no value"
                    if ret_desc != "V" and ("value" not in op or op["value"] is None):
                        return "return-constant on a non-void method needs 'value'"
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
                                or re.fullmatch(r"0X[0-9A-F]{1,8}", name)):
                            return (f"unknown access flag '{flag}' — use standard dex flag "
                                    f"names or 0x… hex (supported: {', '.join(sorted(_VALID_FLAGS))})")
            if op_type == "replace-method-body" and not str(op.get("smali", "")).strip():
                return "replace-method-body needs non-empty smali text (it must carry .locals and the method body)"
            for key in ("descriptor", "dex"):
                if key in op and (not isinstance(op[key], str) or not op[key]):
                    return f"op '{op_type}': '{key}' must be a non-empty string"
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
        elif apk_path and Path(apk_path).is_file() and jar_version() >= WHOLE_APK:
            targets.append(apk_path)  # the jar searches every classes*.dex in one JVM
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

    # ── dex_disassemble / dex_xrefs / dex_strings ─────────────────────────

    def _read(self, tool: str, command: str, source: str | dict, flags: list[str]) -> dict:
        """One of the jar's whole-input reads; *source* is what _input answered."""
        if isinstance(source, dict):
            return source
        too_old = self._require_whole_apk(tool)
        if too_old:
            return too_old
        return self._run(tool, [command, source, *flags])

    def dex_disassemble(self, args: dict) -> dict:
        """[TOOL] Smali of one class or method, paged by line."""
        tool = "dex_disassemble"
        if not args.get("class_name"):
            return {"status": "error", "tool": tool,
                    "error": "class_name is required (dotted, e.g. com.example.Foo)"}
        if args.get("descriptor") and not args.get("method"):
            return {"status": "error", "tool": tool, "error": "descriptor needs method"}
        flags = [*self._pins(args.get("api"), args.get("era")), _flag("--class", args["class_name"])]
        if args.get("method"):
            flags.append(_flag("--method", args["method"]))
        if args.get("descriptor"):
            flags.append(_flag("--descriptor", args["descriptor"]))
        result = self._read(tool, "disassemble", self._input(tool, args.get("dex_path"), args.get("apk_path")), flags)
        if result.get("status") != "ok":
            return result
        out = result["result"]
        lines = str(out.pop("smali", "")).splitlines()
        offset = _coerce_int(args.get("offset_lines"), 0, lo=0, hi=2**31 - 1)
        window = lines[offset:offset + _coerce_int(args.get("max_lines"), 400, lo=1, hi=2000)]
        out.update({"lines": len(window), "total_lines": len(lines), "offset_lines": offset,
                    "smali": "\n".join(window)})
        if offset + len(window) < len(lines):
            out["truncated"] = True
            out["hint"] = f"offset_lines={offset + len(window)} for the next page, or pass method"
        return result

    def _capped(self, result: dict, key: str, hint: str) -> dict:
        """The jar already stopped at the limit; say how to see the rest."""
        out = result.get("result")
        if result.get("status") == "ok" and isinstance(out, dict) and out.get("truncated"):
            out["hint"] = f"{out['total'] - len(out[key])} more omitted. {hint}"
        return result

    @staticmethod
    def _limit(value: object) -> str:
        limit = _coerce_int(value, 100, lo=1, hi=5000)
        return str(min(limit, output_cap() or limit))

    def dex_xrefs(self, args: dict) -> dict:
        """[TOOL] Where bytecode refers to a class, member or string."""
        tool = "dex_xrefs"
        class_name, string = args.get("class_name"), args.get("string")
        method, field, descriptor = args.get("method"), args.get("field"), args.get("descriptor")
        if args.get("reflections"):
            if class_name or string or method or field or descriptor:
                return {"status": "error", "tool": tool,
                        "error": "reflections does not go with class_name, string, method, field or descriptor"}
            flags = [*self._pins(args.get("api"), args.get("era")), "--limit", self._limit(args.get("limit")),
                     "--reflections"]
            source = self._input(tool, args.get("dex_path"), args.get("apk_path"))
            if isinstance(source, dict):
                return source
            too_old = self._require_whole_apk(tool, "reflections", RECOVERY)
            if too_old:
                return too_old
            return self._capped(self._run(tool, ["xrefs", source, *flags]), "calls", "raise limit")
        if args.get("args"):
            if not class_name or not method:
                return {"status": "error", "tool": tool, "error": "args needs class_name and method"}
            if field or string:
                return {"status": "error", "tool": tool, "error": "args does not go with field or string"}
            source = self._input(tool, args.get("dex_path"), args.get("apk_path"))
            if isinstance(source, dict):
                return source
            required = self._require(tool)
            if isinstance(required, dict):
                return required
            if "args" not in jar_capabilities(required[0]):
                return {"status": "missing_tool", "tool": tool,
                        "error": "args needs a dexfile-cli jar with xrefs --args (dexfile-cli master after 0.10.1); "
                                 "the installed jar does not have it.",
                        "hint": "Build dexfile-cli from master, or wait for the release after 0.10.1."}
            flags = [*self._pins(args.get("api"), args.get("era")), "--limit", self._limit(args.get("limit")),
                     _flag("--class", class_name), _flag("--method", method), "--args"]
            if descriptor:
                flags.append(_flag("--descriptor", descriptor))
            return self._capped(self._run(tool, ["xrefs", source, *flags]), "calls", "raise limit")
        error = None
        if bool(class_name) == bool(string):
            error = "provide class_name (with method or field for one member) or string, one of them"
        elif string and (method or field or descriptor):
            error = "string does not go with method, field or descriptor"
        elif method and field:
            error = "provide method or field, not both"
        elif descriptor and not (method or field):
            error = "descriptor needs method or field"
        if error:
            return {"status": "error", "tool": tool, "error": error}
        flags = [*self._pins(args.get("api"), args.get("era")), "--limit", self._limit(args.get("limit"))]
        for name, value in (("--class", class_name), ("--method", method), ("--field", field),
                            ("--descriptor", descriptor), ("--string", string)):
            if value:
                flags.append(_flag(name, value))
        source = self._input(tool, args.get("dex_path"), args.get("apk_path"))
        return self._capped(self._read(tool, "xrefs", source, flags), "refs",
                            "narrow with method, field or descriptor, or raise limit")

    def dex_strings(self, args: dict) -> dict:
        """[TOOL] DEX strings by regex, with the methods that use them on request."""
        flags = [*self._pins(args.get("api"), args.get("era")), "--limit", self._limit(args.get("limit"))]
        if args.get("pattern"):
            flags.append(_flag("--regex", args["pattern"]))
        if args.get("usage"):
            flags.append("--usage")
        source = self._input("dex_strings", args.get("dex_path"), args.get("apk_path"))
        return self._capped(self._read("dex_strings", "strings", source, flags), "strings",
                            "narrow with pattern, or raise limit")

    # ── method-body recovery (dexfile-cli 0.9.0+) ─────────────────────────

    @staticmethod
    def _same_file(a: Path, b: Path) -> bool:
        try:
            return a.resolve() == b.resolve() or (a.exists() and b.exists() and os.path.samefile(a, b))
        except OSError:
            return False

    def _written(self, tool: str, inputs: list[str], output: str | None, suffix: str) -> str | dict:
        """Where the jar will write: output_path, else <stem><suffix> beside the first input; never an input."""
        out = Path(output) if output else Path(inputs[0]).with_name(Path(inputs[0]).stem + suffix)
        if any(self._same_file(out, Path(p)) for p in inputs):
            return {"status": "error", "tool": tool,
                    "error": f"output_path '{out}' is an input; refusing to overwrite it"}
        return str(out)

    def dex_repair(self, args: dict) -> dict:
        """[TOOL] Make a flat dex's header describe its bytes again (size, checksum, signature)."""
        tool = "dex_repair"
        source = args.get("dex_path") or ""
        too_old = self._require_whole_apk(tool, minimum=RECOVERY)
        if too_old:
            return too_old
        out = self._written(tool, [source], args.get("output_path"), ".repaired.dex")
        if isinstance(out, dict):
            return out
        result = self._run(tool, ["repair", source, "--out", out])
        res = result.get("result")
        if result.get("status") == "ok" and isinstance(res, dict) and res.get("reads_back") is False:
            res["next_step"] = ("the header is fixed but the dex still does not read; if read_error says a "
                                "method has no code, dex_coverage lists them and dex_recover fills them "
                                "from a later dump")
        return result

    def dex_coverage(self, args: dict) -> dict:
        """[TOOL] Which concrete methods still have their code (extracted-method packers)."""
        tool = "dex_coverage"
        flags = [*self._pins(args.get("api"), args.get("era")), "--limit", self._limit(args.get("limit"))]
        source = self._input(tool, args.get("dex_path"), args.get("apk_path"))
        if isinstance(source, dict):
            return source
        too_old = self._require_whole_apk(tool, minimum=RECOVERY)
        if too_old:
            return too_old
        result = self._run(tool, ["coverage", source, *flags])
        out = result.get("result")
        if result.get("status") == "ok" and isinstance(out, dict) and out.get("truncated"):
            shown = len(out.get("without_code") or [])
            out["hint"] = f"{out.get('without_code_total', shown) - shown} more omitted. raise limit"
        return result

    def dex_recover(self, args: dict) -> dict:
        """[TOOL] Copy missing method bodies into a stripped dex from a later, restored dump."""
        tool = "dex_recover"
        base, restored = args.get("dex_path") or "", args.get("restored_path") or ""
        if not base or not restored:
            return {"status": "error", "tool": tool, "error": "dex_path and restored_path are both required"}
        if self._same_file(Path(base), Path(restored)):
            return {"status": "error", "tool": tool, "error": "dex_path and restored_path are the same file"}
        too_old = self._require_whole_apk(tool, minimum=RECOVERY)
        if too_old:
            return too_old
        out = self._written(tool, [base, restored], args.get("output_path"), ".recovered.dex")
        if isinstance(out, dict):
            return out
        flags = [*self._pins(args.get("api"), None), "--limit", self._limit(args.get("limit"))]
        result = self._run(tool, ["recover", base, restored, "--out", out, *flags])
        res = result.get("result")
        if result.get("status") == "ok" and isinstance(res, dict) and res.get("truncated"):
            # the jar caps both lists at limit; recovered and still_without_code count them all
            res["hint"] = (f"lists capped at limit: {res.get('recovered')} recovered, "
                           f"{res.get('still_without_code')} still without code. raise limit")
        return result

    # ── whole-APK scans other handlers build on ───────────────────────────

    def scan_apk(self, command: str, apk_path: str, flags: list[str]) -> dict | None:
        """The jar's answer over every dex of an APK, or None when the caller must use androguard.

        None when the jar is absent, too old or failed, and for an APK the jar would read
        differently: a classes*.dex name the runtime does not load, a duplicate entry, or
        an entry above the server's cap.
        """
        if jar_version() < WHOLE_APK or find_cli("java") is None:
            return None
        try:
            with open_apk(apk_path) as z:
                infos = [i for i in z.infolist()
                         if i.filename.startswith("classes") and i.filename.endswith(".dex")]
        except (OSError, ValueError, zipfile.BadZipFile):
            return None
        names = [i.filename for i in infos]
        cap = entry_cap_mb()
        if (not names or len(set(names)) != len(names) or any(entry_over_cap(i, cap) for i in infos)
                or not all(re.fullmatch(r"classes(?:[2-9]|[1-9]\d+)?\.dex", n) for n in names)):
            return None
        result = self._run(command, [command, apk_path, *flags])
        return result["result"] if result.get("status") == "ok" else None

    def methods_with_calls(self, apk_path: str, class_filter: str, method_filter: str, limit: int) -> dict | None:
        flags = ["--calls", "--limit", str(limit)]
        if class_filter:
            flags.append(_flag("--class-filter", class_filter))
        if method_filter:
            flags.append(_flag("--method-filter", method_filter))
        return self.scan_apk("methods", apk_path, flags)

    def native_methods(self, apk_path: str) -> dict | None:
        return self.scan_apk("methods", apk_path, ["--flag", "NATIVE", "--limit", str(2**31 - 1)])

    def class_references(self, apk_path: str, classes: list[str]) -> dict | None:
        return self.scan_apk("xrefs", apk_path, [_flag("--class", ",".join(classes)), "--limit", str(2**31 - 1)])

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

        identity = artifact_key(apk_path)
        cache_dir = Path(args.get("cache_dir") or (data_dir() / "jadx-cache" / identity))
        marker = cache_dir / ".android-re-mcp-cache.json"
        if args.get("cache_dir") and marker.is_file():
            try:
                owner = json.loads(marker.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                owner = None
            if isinstance(owner, dict) and owner.get("apk_key") and owner["apk_key"] != identity:
                # An explicit cache_dir already bound to another APK must not
                # serve that APK's cached class source as this APK's code.
                cache_dir = cache_dir / "by-apk" / identity
                marker = cache_dir / ".android-re-mcp-cache.json"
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
            try:
                marker.write_text(json.dumps({"apk_key": identity,
                                              "apk_path": str(Path(apk_path).resolve())}),
                                  encoding="utf-8")
            except OSError:
                pass  # a read-only cache still works for this call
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
        file_lines = len(lines)
        declared: list[int] = []
        if method:
            declared = self._method_declarations(lines, method)
            if not declared:
                return {"status": "error", "tool": "dex_read_pseudocode",
                        "error": f"method '{method}' not found in '{class_name}' (no declaration in the pseudocode)"}
            lines = self._extract_method(lines, declared[0])
        total = len(lines)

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
            out["file_lines"] = file_lines
            out["method_line"] = declared[0] + 1
            if len(declared) > 1:
                out["other_overloads_at_lines"] = [i + 1 for i in declared[1:]]
                out["overloads_hint"] = ("only the first overload is shown; read the others without "
                                         "method, using offset_lines")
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
    def _method_declarations(lines: list[str], method: str) -> list[int]:
        """Indexes of the lines that declare *method* (jadx puts a declaration on one line).

        A call (`super.foo(x);`, `return foo(x);`, `if (foo()) {`) names the method too and often
        comes first in the file, so only a line shaped like a declaration counts.
        """
        declaration = re.compile(
            rf"^\s*(?P<head>(?:[\w$@.<>\[\],?&]+\s+)*){re.escape(method)}\s*\(.*(?P<end>[{{;]|\}})\s*$")
        is_constructor = re.search(rf"\b(?:class|enum|record)\s+{re.escape(method)}\b", "\n".join(lines)) is not None
        found = []
        for i, line in enumerate(lines):
            code = _strip_java_literals(line)
            match = declaration.match(code)
            if match is None:
                continue
            head = match.group("head").split()
            if not head and not is_constructor:
                continue  # `foo(new Runnable() {` is a call; only a constructor has nothing in front
            if head and head[0] in ("return", "new", "throw", "else", "case", "assert", "do"):
                continue
            # without a body it is an abstract, native or interface method, which has at least a return type
            if match.group("end") == ";" and not head:
                continue
            found.append(i)
        return found

    @staticmethod
    def _extract_method(lines: list[str], start: int) -> list[str]:
        """Brace-matched slice of the method declared on line *start* (string literals ignored)."""
        if _strip_java_literals(lines[start]).rstrip().endswith(";"):
            return [lines[start]]
        depth = 0
        started = False
        out = []
        for j in range(start, len(lines)):
            out.append(lines[j])
            for ch in _strip_java_literals(lines[j]):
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
        if args.get("apk_path"):
            source = self._input("dex_validate", args.get("dex_path"), args.get("apk_path"))
            if isinstance(source, dict):
                return source
            too_old = self._require_whole_apk("dex_validate", "validating a whole APK")
            if too_old:
                return too_old
        else:
            source = args.get("dex_path") or ""
        cli_args = ["validate", source]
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
                cli_capped = bool(out.get("truncated"))
                shown, info = cap_items(out["issues"], "narrow or raise the server cap")
                out["issues"] = shown
                out["issues_shown"] = len(shown)
                if info["truncated"]:
                    out["truncated"] = True
                    out["hint"] = (f"{info['total'] - len(shown)} more omitted by the server output cap "
                                   "(ANDROID_RE_MCP_MAX_OUTPUT_LINES); raise that cap for more")
                elif cli_capped or out.get("truncated"):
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
        explicit_out = args.get("output_path")

        def _same_file(a: Path, b: Path) -> bool:
            try:
                return a.resolve() == b.resolve() or (a.exists() and b.exists() and os.path.samefile(a, b))
            except OSError:
                return False

        input_paths = [Path(str(p)) for p in dex_paths]
        if explicit_out:
            if any(_same_file(Path(str(explicit_out)), inp) for inp in input_paths):
                return {"status": "error", "tool": "dex_merge",
                        "error": f"output_path '{explicit_out}' is also an input dex; refusing to overwrite an input"}
            cli_args += ["--out", str(explicit_out)]
        else:
            # The jar defaults to <first-stem>.merged.dex next to the first input — which
            # is itself an input when a second input has that name. Never clobber an input.
            default_out = input_paths[0].with_name(f"{input_paths[0].stem}.merged.dex")
            if any(_same_file(default_out, inp) for inp in input_paths):
                n = 1
                candidate = default_out
                while any(_same_file(candidate, inp) for inp in input_paths):
                    candidate = default_out.with_name(f"{default_out.stem}-{n}{default_out.suffix}")
                    n += 1
                cli_args += ["--out", str(candidate)]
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
        # Swapping a non-dex in produced an APK that cannot load, reported as a
        # success whose next step was to sign and install it. Check the magic
        # the way the other dex tools do.
        magic = Path(dex_path).read_bytes()[:8]
        if not (magic[:4] == b"dex\n" and magic[7:8] == b"\x00"):
            return {"status": "error", "tool": "dex_swap",
                    "reason": "not_a_dex",
                    "error": (f"dex_path '{dex_path}' is not a dex file: expected the "
                              f"magic 'dex\\n0NN\\0', found {magic[:8]!r}. Swapping it in "
                              "would produce an APK that cannot load.")}

        try:
            entry = args.get("entry_name") or self._find_dex_entry(apk_path, dex_path)
        except (zipfile.BadZipFile, OSError) as exc:
            return {"status": "error", "tool": "dex_swap", "error": f"cannot read apk_path: {exc}"}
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
        if out_path is None or (Path(out_path).exists() and Path(out_path).samefile(apk_path)):
            out_path = apk_path
            bak = Path(apk_path + ".bak")
            if not bak.exists():
                shutil.copy2(apk_path, bak)
                bak_note = str(bak)

        import stat as _stat

        dex_bytes = read_file_capped(dex_path)  # R7-12: capped, same rule as opening an archive
        out_file = Path(out_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(out_file.parent),
                                        prefix=f".{out_file.name}.", suffix=".tmp")
        os.close(fd)
        tmp = Path(tmp_name)
        replaced = False
        try:
            with open_apk(apk_path) as src, \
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
            mode_from = out_file if out_file.exists() else Path(apk_path)
            os.chmod(tmp, _stat.S_IMODE(mode_from.stat().st_mode))
            tmp.replace(out_file)
        except zipfile.BadZipFile as exc:
            return {"status": "error", "tool": "dex_swap", "error": f"bad zip: {exc}"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "tool": "dex_swap", "error": str(exc)}
        finally:
            tmp.unlink(missing_ok=True)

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
            same_size = [n for n in dexes if z.getinfo(n).file_size == dex_size]
            if len(same_size) == 1:
                return same_size[0]
            if len(dexes) == 1:
                return dexes[0]
            return ""

