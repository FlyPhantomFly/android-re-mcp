"""
setup/check_tools.py — Verify all required tools are available.

Can be run standalone:
    python -m android_re_mcp.setup.check_tools

Returns structured JSON per tool so the MCP check_tools() tool
and the TUI dashboard both use identical data.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
import subprocess
import sys
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from android_re_mcp.clitools import AdbResolutionError, adb_resolution, find_cli


@dataclass
class ToolStatus:
    name: str
    kind: str                   # "binary" | "python" | "java_jar" | "npm" | "config"
    available: bool
    version: Optional[str] = None
    path: Optional[str] = None
    error: Optional[str] = None
    install_hint: str = ""
    used_by: Optional[list[str]] = None   # MCP tool names that invoke this entry
    java_version: Optional[str] = None    # JVM running a java_jar entry
    optional: bool = False                # no tool needs it: missing does not degrade the status

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "available": self.available,
            "version": self.version,
            "path": self.path,
            "error": self.error,
            "install_hint": self.install_hint,
            "used_by": self.used_by or [],
            "java_version": self.java_version,
            "optional": self.optional,
        }


# Every MCP tool whose handler needs dexfile-cli.jar. dex_swap is pure Python
# and dex_read_pseudocode uses jadx, so neither belongs here.
_DEXFILE_CLI_TOOLS = [
    "dex_info",
    "dex_extract",
    "dex_convert",
    "dex_patch",
    "dex_assemble",
    "dex_split",
    "dex_read_class_outline",
    "dex_validate",
    "dex_disassemble",
    "dex_xrefs",
    "dex_strings",
    "dex_repair",
    "dex_coverage",
    "dex_recover",
    # androguard answers when the jar is older than 0.8.0
    "analyze_code",
    "find_crypto_usage",
    "jni_bindings",
    "vuln_sweep",
    "dex_merge",
]
# The jars the handlers start with `java -jar`, and so the tools that need a JVM (pass-2 F-39: the java row
# listed blutter_extract, which never runs java, and missed every dex, apktool and APKEditor tool).
# apk_decompile_java reaches apktool as its fallback when jadx is absent.
_SIGNER_TOOLS = ["apk_sign", "apk_rebuild_sign", "inject_gadget"]
_APKTOOL_TOOLS = ["apk_decompile", "apk_decompile_java", "android_api_extractor", "inject_gadget",
                  "apk_rebuild_sign"]
_APKEDITOR_TOOLS = ["apk_merge_splits", "adb_app_pull"]
# Flat literal list (dedup of the four families above) so AST-based audit scripts can read it.
_JAVA_TOOLS = [
    "apk_sign", "apk_rebuild_sign", "inject_gadget", "apk_decompile", "apk_decompile_java",
    "android_api_extractor", "apk_merge_splits", "adb_app_pull", "dex_info", "dex_extract",
    "dex_convert", "dex_patch", "dex_assemble", "dex_split", "dex_read_class_outline",
    "dex_validate", "dex_disassemble", "dex_xrefs", "dex_strings", "analyze_code",
    "find_crypto_usage", "jni_bindings", "vuln_sweep", "dex_merge",
    "dex_repair", "dex_coverage", "dex_recover",
]


# ---------------------------------------------------------------------------
# Individual checkers
# ---------------------------------------------------------------------------

# False during --setup --plan: resolve files but never execute a tool or
# import a module. A ContextVar keeps concurrent MCP check_tools calls
# independent (the CLI plan run is the only writer).
_PROBE: ContextVar[bool] = ContextVar("check_tools_probe", default=True)


def _check_binary(
    name: str,
    version_flag: str = "--version",
    hint: str = "",
    kind: str = "binary",
    used_by: Optional[list[str]] = None,
    probe: Optional[bool] = None,
    binary_name: Optional[str] = None,
    dist: Optional[str] = None,
) -> ToolStatus:
    """Check a CLI by running it with a version flag.

    ``dist`` names the pip distribution for a console script whose own flag is no version source
    (apkid answers ``--version`` with its argparse usage, apkleaks with an ASCII-art banner); its
    version then comes from the installed metadata and the tool is not run.

    Resolution goes through android_re_mcp.clitools.find_cli — the exact
    lookup the handlers use — so a console script living next to the
    interpreter counts just as much as one on PATH. ``probe=False`` is the
    side-effect-free mode used by ``--setup --plan``: it resolves the binary
    but never executes it (some ``--version`` flags write caches or make
    network calls).
    """
    from android_re_mcp.clitools import find_cli

    used_by = used_by or []
    executable = binary_name or name
    path = find_cli(executable)
    if path is None:
        return ToolStatus(
            name=name, kind=kind, available=False, used_by=used_by,
            error=f"'{executable}' not found on PATH (or next to the interpreter)",
            install_hint=hint,
        )
    probe = _PROBE.get() if probe is None else probe
    if not probe:
        return ToolStatus(name=name, kind=kind, available=True, version=None,
                          path=path, used_by=used_by)
    if dist is not None:
        return ToolStatus(name=name, kind=kind, available=True, version=_dist_version(dist), path=path,
                          used_by=used_by)
    try:
        result = subprocess.run(
            [path, version_flag], capture_output=True, text=True, errors="replace", timeout=10,
                     stdin=subprocess.DEVNULL,
        )
        # A JVM prints "Picked up JAVA_TOOL_OPTIONS: ..." before anything else when that variable is set,
        # and that line is not a version (pass-2 F-39: java reported it, proxy settings included).
        lines = [ln for ln in ((result.stdout or "") + "\n" + (result.stderr or "")).strip().splitlines()
                 if ln.strip() and not ln.lower().startswith("picked up ")]
        if result.returncode != 0:
            detail = " | ".join(ln.strip() for ln in lines)[:300] or f"exited {result.returncode}"
            return ToolStatus(name=name, kind=kind, available=False, path=path, used_by=used_by,
                              error=f"{version_flag} exited {result.returncode}: {detail}",
                              install_hint=hint)
        version = lines[0].strip() if lines else "unknown"
        return ToolStatus(name=name, kind=kind, available=True, version=version, path=path, used_by=used_by)
    except subprocess.TimeoutExpired:
        return ToolStatus(name=name, kind=kind, available=True, version="timeout", path=path, used_by=used_by)
    except Exception as exc:  # noqa: BLE001
        return ToolStatus(name=name, kind=kind, available=False, path=path, error=str(exc),
                          install_hint=hint, used_by=used_by)


def _dist_version(dist: str) -> str:
    """The installed version of pip distribution *dist*, from metadata (nothing is imported or run)."""
    from importlib import metadata

    try:
        return metadata.version(dist)
    except metadata.PackageNotFoundError:
        return "unknown (installed outside this interpreter)"


_DOTNET_RUNTIME = re.compile(r"^Microsoft\.NETCore\.App\s+(\d+)\.(\d+)\.(\d+)", re.MULTILINE)


def _check_il2cpp_dumper() -> ToolStatus:
    """Il2CppDumper, found by file and never executed (pass-2 F-28).

    The pinned release ships ``Il2CppDumper.dll`` and a Windows-only
    ``Il2CppDumper.exe`` and no plain ``Il2CppDumper``, so the generic by-name probe
    reported it missing on Linux and macOS right after a good install (and ``--setup``
    downloaded it again every run), while on Windows running the apphost with a version
    flag opens its file-picker dialog. The lookup is the one ``il2cpp_dump`` runs; a
    missing .NET runtime is the ``dotnet`` row's business, not an uninstalled dumper.
    """
    from android_re_mcp.clitools import resolve_il2cpp_dumper

    used_by = ["il2cpp_dump"]
    plan = resolve_il2cpp_dumper()
    if plan.argv is not None or plan.problem == "no_dotnet":
        return ToolStatus(name="Il2CppDumper", kind="binary", available=True, path=plan.path,
                          used_by=used_by)
    error = ("only Il2CppDumper.exe (the Windows apphost) is installed; the managed Il2CppDumper.dll is missing"
             if plan.problem == "apphost_only"
             else "Il2CppDumper not found in the tools directory's il2cppdumper folder or on PATH")
    return ToolStatus(name="Il2CppDumper", kind="binary", available=False, used_by=used_by, error=error,
                      install_hint="Run android-re-mcp --setup, or extract Il2CppDumper-net8 into "
                                   "<tools dir>/il2cppdumper yourself")


def _check_dotnet(used_by: Optional[list[str]] = None, probe: Optional[bool] = None) -> ToolStatus:
    """dotnet, judged by the runtimes it lists.

    Il2CppDumper v108.0 targets net8.0 and il2cpp_dump lets a newer runtime run it
    (DOTNET_ROLL_FORWARD=Major), so any Microsoft.NETCore.App 8 or newer will do. A
    dotnet host with no runtime, or only an older one, cannot. ``probe=False`` (plan
    mode) resolves the host and does not run it.
    """
    used_by = used_by or []
    hint = "Install a .NET runtime, 8.0 or newer (https://dotnet.microsoft.com/download/dotnet); the runtime alone is enough"
    path = find_cli("dotnet")
    if path is None:
        return ToolStatus(name="dotnet", kind="binary", available=False, used_by=used_by,
                          error="'dotnet' not found on PATH (or next to the interpreter)", install_hint=hint)
    probe = _PROBE.get() if probe is None else probe
    if not probe:
        return ToolStatus(name="dotnet", kind="binary", available=True, path=path, used_by=used_by)
    try:
        result = subprocess.run([path, "--list-runtimes"], capture_output=True, text=True, errors="replace",
                                timeout=10, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return ToolStatus(name="dotnet", kind="binary", available=True, version="timeout", path=path, used_by=used_by)
    except Exception as exc:  # noqa: BLE001
        return ToolStatus(name="dotnet", kind="binary", available=False, path=path, error=str(exc),
                          used_by=used_by, install_hint=hint)
    runtimes = sorted((tuple(int(g) for g in m.groups()) for m in _DOTNET_RUNTIME.finditer(result.stdout or "")),
                      reverse=True)
    if runtimes and runtimes[0][0] >= 8:
        return ToolStatus(name="dotnet", kind="binary", available=True,
                          version="Microsoft.NETCore.App " + ".".join(map(str, runtimes[0])),
                          path=path, used_by=used_by)
    seen = ("Microsoft.NETCore.App " + ".".join(map(str, runtimes[0]))) if runtimes else "no Microsoft.NETCore.App runtime"
    return ToolStatus(name="dotnet", kind="binary", available=False, path=path, used_by=used_by,
                      error=f"dotnet --list-runtimes shows {seen}; Il2CppDumper needs 8.0 or newer",
                      install_hint=hint)


def _check_python_module(
    name: str,
    import_name: Optional[str] = None,
    hint: str = "",
    used_by: Optional[list[str]] = None,
    probe: Optional[bool] = None,
) -> ToolStatus:
    """Check a Python importable module.

    ``probe=False`` uses ``find_spec`` (no module execution), so a plan run
    cannot trigger import-time file or network side effects.
    """
    used_by = used_by or []
    mod_name = import_name or name.replace("-", "_")
    probe = _PROBE.get() if probe is None else probe
    try:
        if not probe:
            from importlib import util as importlib_util

            found = importlib_util.find_spec(mod_name) is not None
            if not found:
                raise ImportError(f"No module named '{mod_name}'")
            return ToolStatus(name=name, kind="python", available=True,
                              version=None, used_by=used_by)
        mod = importlib.import_module(mod_name)
        version = getattr(mod, "__version__", None) or getattr(mod, "VERSION", "installed")
        return ToolStatus(name=name, kind="python", available=True, version=str(version), used_by=used_by)
    except Exception as exc:  # noqa: BLE001 — OSError (missing .so) or module-level errors belong to this row
        return ToolStatus(
            name=name, kind="python", available=False, used_by=used_by,
            error=str(exc), install_hint=hint or f"pip install {name}",
        )


def _blutter_candidates() -> list[Path]:
    from android_re_mcp.handlers.flutter import blutter_candidates

    return blutter_candidates()


def _check_aapt2() -> ToolStatus:
    """aapt2 as the handlers find it: PATH first, then an SDK's build-tools/<ver>/aapt2."""
    from android_re_mcp.handlers.apkops import ApkOpsHandler

    used_by = ["resource_table_list", "apk_build_check", "apk_merge_splits"]
    found = ApkOpsHandler._find_aapt2()
    if found:
        return ToolStatus(name="aapt2", kind="binary", available=True, path=found, used_by=used_by)
    return ToolStatus(
        name="aapt2", kind="binary", available=False, used_by=used_by,
        error="aapt2 not on PATH and no build-tools/<ver>/aapt2 under ANDROID_HOME, ANDROID_SDK_ROOT or ~/Android/Sdk",
        install_hint="Install Android build-tools (resource_table_list needs it; apk_build_check and "
                     "apk_merge_splits use it when present)",
    )


def _check_zipalign() -> ToolStatus:
    """A zipalign with -P (build-tools 35.0.0+): PATH first, then an SDK's build-tools, newest first.

    Optional: without it apk_sign and inject_gadget align stored libraries to 16 KB in Python.
    """
    from android_re_mcp.handlers.signing import zipalign_16k

    used_by = ["apk_sign", "inject_gadget", "apk_rebuild_sign"]
    found = zipalign_16k()
    if found:
        return ToolStatus(name="zipalign", kind="binary", available=True, path=found, used_by=used_by,
                          optional=True)
    return ToolStatus(
        name="zipalign", kind="binary", available=False, used_by=used_by, optional=True,
        error="no zipalign with -P (build-tools 35.0.0 or newer) on PATH or under the SDK's build-tools",
        install_hint="Install Android build-tools 35.0.0 or newer (optional: without it signing aligns stored "
                     "native libraries to 16 KB in Python)",
    )


def _check_hermes_decoder() -> ToolStatus:
    """hermes_decode tries hermes-decomp first, then hbc-decompiler (hermes-dec), then hbctool."""
    used_by = ["hermes_decode"]
    for name in ("hermes-decomp", "hbc-decompiler", "hbctool"):
        found = find_cli(name)
        if found:
            kind = "binary" if name == "hermes-decomp" else "python"
            return ToolStatus(name="hermes decoder", kind=kind, available=True, path=found, used_by=used_by)
    return ToolStatus(
        name="hermes decoder", kind="binary", available=False, used_by=used_by,
        error="none of hermes-decomp, hbc-decompiler or hbctool is on PATH",
        install_hint="install hermes-decomp (https://github.com/SymbioticSec/hermes-decomp) or "
                     "pip install hermes-dec (installs hbc-decompiler) into the server's environment",
    )


def _optional(row: ToolStatus) -> ToolStatus:
    """Mark a row no MCP tool needs: its absence does not degrade check_tools."""
    row.optional = True
    return row


def _check_medusa(used_by: Optional[list[str]] = None, probe: bool = True) -> ToolStatus:
    """Check for the Medusa RE framework, refusing the SSH-cracker namesake.

    Two unrelated tools are called 'medusa': the well-known SSH login
    cracker from foofus.net (the one usually on PATH) and Ch0pin's Frida
    script framework. The cracker's banner always identifies itself, so a
    run is the reliable disambiguator.
    """
    used_by = used_by or []
    from android_re_mcp.clitools import find_cli

    cli = find_cli("medusa")
    if cli is None:
        return ToolStatus(
            name="medusa", kind="binary", available=False, used_by=used_by,
            error="'medusa' not found on PATH",
            install_hint="RE framework: pip install 'git+https://github.com/Ch0pin/medusa' "
            "(do NOT install the SSH cracker of the same name)",
        )
    probe = _PROBE.get() if probe is None else probe
    if not probe:
        return ToolStatus(name="medusa", kind="binary", available=True,
                          path=cli, used_by=used_by)
    try:
        proc = subprocess.run([cli, "--version"], capture_output=True, text=True, errors="replace",
                              timeout=10, stdin=subprocess.DEVNULL)
        banner = (proc.stdout or proc.stderr).strip().lower()
    except Exception:  # noqa: BLE001
        banner = ""
    if "foofus" in banner:
        return ToolStatus(
            name="medusa", kind="binary", available=False, path=cli, used_by=used_by,
            error="the 'medusa' on PATH is the SSH login cracker from foofus.net, "
            "not the Medusa RE framework this suite expects",
            install_hint="Get the framework from https://github.com/Ch0pin/medusa, "
            "or remove/rename the cracker to stop the name collision",
        )
    version = (banner or "installed").splitlines()[0]
    return ToolStatus(
        name="medusa", kind="binary", available=True, version=version, path=cli, used_by=used_by,
    )


def _dexfile_pin_sha() -> Optional[str]:
    """The pinned jar's sha256, or None when the pin cannot be read."""
    try:
        from android_re_mcp.setup.install_tool import _PINNED
        return _PINNED["dexfile-cli.jar"][1]
    except Exception:  # noqa: BLE001 — a missing pin must not break the check
        return None


def _apkeditor_pin_sha() -> Optional[str]:
    """The pinned APKEditor jar's sha256, or None when the pin cannot be read."""
    try:
        from android_re_mcp.setup.install_tool import _PINNED
        return _PINNED["apkeditor.jar"][1]
    except Exception:  # noqa: BLE001 — a missing pin must not break the check
        return None


def _apktool_pin_sha() -> Optional[str]:
    """The pinned apktool jar's sha256, or None when the pin cannot be read."""
    try:
        from android_re_mcp.setup.install_tool import _PINNED
        return _PINNED["apktool.jar"][1]
    except Exception:  # noqa: BLE001 — a missing pin must not break the check
        return None


def _signer_pin_sha() -> Optional[str]:
    """The pinned uber-apk-signer sha256, or None when the pin cannot be read."""
    try:
        from android_re_mcp.setup.install_tool import _PINNED
        return _PINNED["uber-apk-signer.jar"][1]
    except Exception:  # noqa: BLE001 — a missing pin must not break the check
        return None


def _pinned_version(constant: str) -> Optional[str]:
    """A version constant from install_tool, or None when it cannot be read."""
    try:
        from android_re_mcp.setup import install_tool
        return str(getattr(install_tool, constant))
    except Exception:  # noqa: BLE001 — metadata must not break the check
        return None


def _check_java_jar(
    display_name: str,
    jar_path_str: str,
    used_by: Optional[list[str]] = None,
    hint: str = "",
    java_hint: str = "",
    min_java: Optional[tuple[int, int]] = None,
    pin_sha: Optional[str] = None,
    tool_version: Optional[str] = None,
    probe: Optional[bool] = None,
) -> ToolStatus:
    """Check a Java JAR is present and java is available.

    ``hint`` and ``java_hint`` let each jar describe its own download and Java
    requirement; the uber-apk-signer defaults are not correct for every jar
    (dexfile-cli needs Java 17+, not 11+).

    ``min_java`` (e.g. ``(17, 0)``) additionally verifies the java on PATH is
    at least that version by parsing ``java -version``. dexfile-cli is compiled
    to Java 17 bytecode (class major 61) — an older JVM dies with
    UnsupportedClassVersionError on every invocation, which reads as a broken
    tool; catching it here names the real cause. An unparseable ``java
    -version`` output fails OPEN (the tool stays available, version unknown):
    odd JVM vendors print non-standard banners and this check must not break
    them.
    """
    used_by = used_by or []
    java_path = find_cli("java")
    if java_path is None:
        return ToolStatus(
            name=display_name, kind="java_jar", available=False, used_by=used_by,
            error="java not found on PATH — required to run the jar",
            install_hint=java_hint or "Install JDK 11+ and ensure java is on PATH",
        )
    probe = _PROBE.get() if probe is None else probe
    version_note = ""
    if min_java is not None and probe:
        parsed = _probe_java_version(java_path)
        if parsed is not None and parsed < min_java:
            found = f"{parsed[0]}.{parsed[1]}"
            required = f"{min_java[0]}.{min_java[1]}"
            return ToolStatus(
                name=display_name, kind="java_jar", available=False, used_by=used_by,
                error=f"java {found} on PATH is too old for {display_name} "
                      f"(requires Java {required}+; the jar's classes are Java "
                      f"{min_java[0]} bytecode, class major {min_java[0] + 44})",
                install_hint=java_hint or f"Install JDK {required}+ and ensure java is on PATH",
            )
        version_note = f"{parsed[0]}.{parsed[1]}" if parsed else "unknown (java -version unparseable)"
    jar_path = Path(jar_path_str)
    if jar_path.is_file():
        if pin_sha:
            # an existing jar is not necessarily the PINNED jar: after a pin
            # bump, --setup must reinstall a stale file, not skip it because
            # the path exists (round 10 upgrade-path fix)
            try:
                digest = hashlib.sha256(jar_path.read_bytes()).hexdigest()
            except OSError as exc:
                digest = f"unreadable ({exc})"
            if digest != pin_sha.lower():
                return ToolStatus(
                    name=display_name, kind="java_jar", available=False, used_by=used_by,
                    error=(f"installed jar is stale: sha256={digest} "
                           f"does not match the pinned {pin_sha.lower()}"),
                    install_hint=hint or (
                        "Run android-re-mcp --setup or install_tool dexfile-cli to "
                        "replace the stale jar"),
                )
        # `version` is the artifact's own release (the pinned release, when the
        # caller knows it); the JVM is reported separately so an apktool row
        # cannot say "21.0" as if that were the apktool version.
        return ToolStatus(name=display_name, kind="java_jar", available=True,
                          version=tool_version or None, java_version=version_note or None,
                          path=str(jar_path), used_by=used_by)
    return ToolStatus(
        name=display_name, kind="java_jar", available=False, used_by=used_by,
        error=f"JAR not found at '{jar_path_str}'",
        install_hint=hint or (
            "Download from https://github.com/patrickfav/uber-apk-signer/releases "
            "and update [signing].jar_path in config.toml, or run android-re-mcp --setup"
        ),
    )


# `openjdk version "17.0.5" 2024-...` / `java version "1.8.0_392"`
_JAVA_VERSION_RE = re.compile(r'version "([0-9]+(?:\.[0-9]+)*)')
# lines some JVMs print before the banner (JAVA_TOOL_OPTIONS injection notice)
_JAVA_BANNER_NOISE = ("picked up", "note:", "warning:", "java_tool_options", "jre_home", "java_home")


def _probe_java_version(java_path: str) -> Optional[tuple[int, int]]:
    """Parse `java -version` into (major, minor); None when unparseable.

    Fails open by design: callers treat None as 'unknown' and stay available.
    The stderr may start with a JAVA_TOOL_OPTIONS notice line — banner noise
    is skipped before the version regex looks for the real `openjdk version`
    line.
    """
    try:
        proc = subprocess.run(
            [java_path, "-version"], capture_output=True, text=True, errors="replace",
            timeout=30, stdin=subprocess.DEVNULL,
        )
    except Exception:  # noqa: BLE001 — probe failure is not an availability verdict
        return None
    text = f"{proc.stderr or ''}\n{proc.stdout or ''}"
    for line in text.splitlines():
        s = line.strip()
        if not s or s.lower().startswith(_JAVA_BANNER_NOISE):
            continue
        match = _JAVA_VERSION_RE.search(s)
        if not match:
            continue
        parts = match.group(1).split(".")
        try:
            nums = [int(p) for p in parts[:3]]
        except ValueError:
            return None
        if len(nums) == 1:
            return nums[0], 0
        if nums[0] == 1 and len(nums) >= 2:
            # legacy scheme: 1.8.0_392 → Java 8
            return nums[1], nums[2] if len(nums) > 2 else 0
        return nums[0], nums[1]
    return None


def _check_file(display_name: str, paths: list[str], kind: str = "binary", hint: str = "",
                used_by: Optional[list[str]] = None) -> ToolStatus:
    """Check that at least one file path from *paths* exists."""
    used_by = used_by or []
    for p in paths:
        if Path(p).is_file():
            return ToolStatus(name=display_name, kind=kind, available=True, path=p, used_by=used_by)
    return ToolStatus(
        name=display_name, kind=kind, available=False, used_by=used_by,
        error=f"Not found at: {paths[0]}",
        install_hint=hint,
    )


# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------


def _get_config_signing() -> dict:
    from android_re_mcp.config import load_config, signer_jar

    cfg = dict(load_config().get("signing", {}))
    cfg["jar_path"] = str(signer_jar())
    return cfg


# ---------------------------------------------------------------------------
# Tool registry
# ---------------------------------------------------------------------------


def check_all_tools(read_only: bool = False) -> dict:
    """
    Check all required / optional tools.

    ``read_only=True`` resolves binaries/files and verifies jar hashes but
    never executes a tool or imports a module — the mode behind
    ``--setup --plan``, whose contract is no side effects.

    Return shape:
    {
        "status": "ok" | "degraded" | "error",
        "summary": {"total": N, "available": N, "missing": N, "missing_optional": N},
        "tools": { "<name>": { ToolStatus dict } }
    }
    """
    probe_token = _PROBE.set(not read_only)
    try:
        return _check_all_tools(read_only)
    finally:
        _PROBE.reset(probe_token)  # a check that raised must not leave plan mode switched on for the next caller


def _same_path(a: str | Path, b: str | Path) -> bool:
    try:
        return Path(a).resolve() == Path(b).resolve()
    except OSError:
        return Path(a) == Path(b)


def _adb_tool_row() -> ToolStatus:
    """The adb check_tools row: probes the adb `adb_resolution()` actually selects (WP5.7)."""
    used_by = ["adb_devices", "adb_transport", "adb_shell", "adb_install",
               "adb_pull", "adb_push",
               "adb_logcat_start", "adb_logcat_read", "adb_logcat_stop",
               "adb_shell_start", "adb_shell_output", "adb_shell_kill",
               "adb_ui_dump", "scrcpy_screenshot", "ui_tap", "ui_swipe",
               "ui_text", "ui_key", "ui_tap_text", "ui_tap_id",
               "ui_tap_selector", "ui_wait_for", "ui_wait_idle", "ui_scroll_to",
               "adb_send_intent", "adb_app_launch", "adb_app_stop",
               "adb_app_clear", "adb_app_foreground", "adb_app_pull", "adb_app_data", "adb_crash_log", "content_query",
               "frida_server_push", "frida_server", "frida_spawn_hluda", "mitm_install_ca", "traffic_diagnose",
               "proxypin_connect", "proxypin_status", "proxypin_tools",
               "proxypin_call", "runtime_monitor", "ui_scroll", "ui_long_press",
               "ui_double_tap", "ui_drag", "adb_open_uri", "adb_apps", "ui_open_panel",
               "ui_dismiss_keyboard", "adb_power", "ui_screenshot_annotated",
               "ui_node_screenshot", "ui_node_action", "ui_node_info", "ui_find", "adb_connect",
               "adb_disconnect", "adb_mdns_connect", "adb_switch_transport"]
    hint = "Run android-re-mcp --setup, or install adb yourself"
    try:
        adb_path, source = adb_resolution()
    except AdbResolutionError as exc:
        return ToolStatus(name="adb", kind="binary", available=False, used_by=used_by,
                          error=str(exc), install_hint="Fix or unset ANDROID_RE_MCP_ADB_PATH")
    if adb_path is None:
        return ToolStatus(name="adb", kind="binary", available=False, used_by=used_by,
                          error="adb not found on PATH or in the Android SDK platform-tools",
                          install_hint=hint)
    if not _PROBE.get():
        return ToolStatus(name="adb", kind="binary", available=True, version=None,
                          path=adb_path, used_by=used_by)
    try:
        r = subprocess.run([adb_path, "version"], capture_output=True, text=True,
                           errors="replace", timeout=10, stdin=subprocess.DEVNULL)
    except Exception as exc:  # noqa: BLE001
        return ToolStatus(name="adb", kind="binary", available=False, path=adb_path,
                          error=str(exc), install_hint=hint, used_by=used_by)
    if r.returncode != 0:
        detail = (r.stderr or r.stdout or "").strip()[:300] or f"exited {r.returncode}"
        return ToolStatus(name="adb", kind="binary", available=False, path=adb_path,
                          error=f"adb version exited {r.returncode}: {detail}",
                          install_hint=hint, used_by=used_by)
    lines = [ln.strip() for ln in (r.stdout or r.stderr or "").splitlines() if ln.strip()]
    version = lines[0] if lines else "unknown"
    if source != "path":
        version = f"{version} (adb resolved via {source})"
    return ToolStatus(name="adb", kind="binary", available=True, version=version,
                      path=adb_path, used_by=used_by)


def _check_all_tools(read_only: bool) -> dict:
    cfg = _get_config_signing()
    jar_path = cfg.get("jar_path", "uber-apk-signer.jar")

    from android_re_mcp.config import apkeditor_jar, apktool_jar
    from android_re_mcp.paths import tools_dir as _tools_dir

    tools_dir = _tools_dir()
    apktool_path = apktool_jar()
    apkeditor_path = apkeditor_jar()
    default_apktool = tools_dir / "apktool.jar"
    default_apkeditor = tools_dir / "apkeditor.jar"
    default_signer = tools_dir / "signing" / "uber-apk-signer.jar"

    # Frida version for device binary paths
    frida_version: str | None = None
    _frida_cli = find_cli("frida")
    if _frida_cli and not read_only:
        try:
            r = subprocess.run([_frida_cli, "--version"], capture_output=True, text=True, errors="replace", timeout=5, stdin=subprocess.DEVNULL)
            frida_version = r.stdout.strip()
        except Exception:  # noqa: BLE001
            pass

    from android_re_mcp.handlers.dynamic import find_frida_server

    # the file frida_server_push would push (any ABI: there is no device here)
    frida_server = find_frida_server(frida_version)
    frida_gadget_paths = list(tools_dir.glob("gadgets/frida-gadget-*.so")) if tools_dir.exists() else []

    checks: list[ToolStatus] = [
        # ── Core static analysis ───────────────────────────────────────────
        _check_java_jar(
            "apktool",
            str(apktool_path),
            pin_sha=_apktool_pin_sha() if _same_path(apktool_path, default_apktool) else None,
            tool_version=(_pinned_version("_APKTOOL")
                          if _same_path(apktool_path, default_apktool) else None),
            min_java=(8, 0),
            used_by=_APKTOOL_TOOLS,
            hint=(
                "Run android-re-mcp --setup, or install_tool apktool; handlers invoke "
                "this jar directly (java -jar), so a system apktool on PATH does not "
                "change what runs. To use a different jar set [apktool] jar_path in "
                "the user config.toml"
            ),
            java_hint="Install JDK 8+ (apktool targets Java 8) and ensure java is on PATH",
        ),
        # apkleaks decompiles with jadx, so the secrets scan depends on it too
        _check_binary("jadx", "--version", hint="Run android-re-mcp --setup, or install jadx yourself",
                      used_by=["apk_decompile_java", "dex_read_pseudocode", "apk_scan_secrets",
                               "apk_analyze_full", "vuln_sweep"]),
        _check_binary("apkid", "--version", kind="python", dist="apkid",
                      hint="Run android-re-mcp --setup, or install apkid yourself",
                      used_by=["apk_identify", "apk_analyze_full", "rasp_identify", "vuln_sweep"]),
        _check_binary("apkleaks", "--version", kind="python", dist="apkleaks",
                      hint="Run android-re-mcp --setup, or install apkleaks yourself",
                      used_by=["apk_scan_secrets", "apk_analyze_full", "vuln_sweep"]),
        _check_python_module("androguard", hint="Run android-re-mcp --setup, or install androguard yourself",
                             used_by=["manifest_parse", "analyze_code", "find_crypto_usage",
                                      "apk_analyze_full", "jni_bindings", "apk_diff", "resource_xref",
                                      "resource_read", "vuln_sweep", "supply_chain_audit"]),
        _check_python_module("quark-engine", "quark", hint="Run android-re-mcp --setup, or install quark-engine yourself",
                             used_by=["quark_scan", "apk_analyze_full", "vuln_sweep"]),
        _check_binary("rg", "--version", hint="Manual install required (ripgrep)",
                      used_by=["search_strings"]),
        _check_python_module("Pillow", "PIL", hint="pip install Pillow (the android-re-mcp[ui] extra)",
                             used_by=["ui_screenshot_annotated", "ui_node_screenshot", "scrcpy_screenshot"]),
        _check_python_module("capstone", hint="pip install capstone (the android-re-mcp[native] extra)",
                             used_by=["so_xrefs", "rop_gadgets"]),
        _check_python_module("keystone-engine", "keystone",
                             hint="pip install keystone-engine (the android-re-mcp[native] extra)",
                             used_by=["native_patch_instructions"]),
        _check_aapt2(),
        _check_zipalign(),
        _check_binary("apksigner", "--version",
                      hint="Install Android build-tools and put apksigner on PATH (optional: without it the "
                           "signature read has no scheme matrix and cannot verify v2+ signatures)",
                      used_by=["apk_read_signature", "vuln_sweep"]),
        _check_binary("openssl", "version", hint="Install openssl from your package manager",
                      used_by=["apk_read_signature", "mitm_install_ca", "traffic_diagnose", "vuln_sweep"]),
        _check_hermes_decoder(),
        _check_file("blutter", [str(p) for p in _blutter_candidates()],
                    hint="git clone https://github.com/worawit/blutter into ~/tools/blutter and run its setup",
                    used_by=["blutter_extract"]),

        # ── Dynamic instrumentation ────────────────────────────────────────
        _check_python_module("frida (python module)", import_name="frida",
                             hint="Run android-re-mcp --setup, or install frida yourself",
                             used_by=["frida_spawn", "frida_attach", "frida_inject", "frida_detach",
                                      "frida_status", "frida_server", "frida_memdump", "frida_find_bytes",
                                      "ssl_kill_switch", "frida_run_script", "frida_spawn_hluda",
                                      "runtime_monitor"]),
        _check_binary("frida (CLI)", "--version", binary_name="frida",
                      hint="Run android-re-mcp --setup, or install frida-tools yourself",
                      used_by=["frida_server_push", "frida_spawn_hluda"]),
        _check_binary("objection", "--version", kind="python", dist="objection",
                      hint="Run android-re-mcp --setup, or install objection yourself",
                      used_by=["objection_run"]),

        # ── Device binaries on device (optional — need to be pushed) ──────
        ToolStatus(
            name="frida-server (host binary)",
            kind="binary",
            available=frida_server is not None,
            path=str(frida_server) if frida_server else None,
            error=None if frida_server else (
                f"No frida-server-{frida_version or '<ver>'}-android-<abi>[.xz] in {tools_dir}/ or /opt/frida/"),
            install_hint=(f"Save frida-server-{frida_version or '<ver>'}-android-<abi>.xz from "
                          "https://github.com/frida/frida/releases into ~/tools/ (frida_server_push "
                          "decompresses it)"),
            used_by=["frida_server_push", "frida_spawn_hluda"],
        ),
        ToolStatus(
            name="frida-gadget",
            kind="binary",
            available=bool(frida_gadget_paths),
            path=str(frida_gadget_paths[0]) if frida_gadget_paths else None,
            error=None if frida_gadget_paths else f"No frida-gadget .so found in {tools_dir}/gadgets/",
            install_hint="Manual frida-gadget download required",
            used_by=["inject_gadget"],
        ),

        # ── Device control ─────────────────────────────────────────────────
        # adb resolves through adb_resolution (override → PATH → SDK
        # platform-tools), the same order the device handlers use; the row
        # reports which resolution won.
        _adb_tool_row(),
        _check_binary("scrcpy", "--version", hint="Install scrcpy from your package manager",
                      used_by=["scrcpy_start"]),

        # ── Network ────────────────────────────────────────────────────────
        _check_binary("mitmdump", "--version", hint="Run android-re-mcp --setup, or install mitmproxy yourself",
                      used_by=["mitm_start", "mitm_stop", "mitm_read_flows", "mitm_export_har"]),
        _check_python_module("mitmproxy", "mitmproxy",
                             hint="Run android-re-mcp --setup, or pip install mitmproxy into the server's Python environment",
                             used_by=["mitm_read_flows", "mitm_export_har"]),

        # ── Binary analysis / RE (optional) ───────────────────────────────
        _check_binary("r2", "-v", hint="Manual install required",
                      used_by=["native_disasm"]),

        # ── Signing & JAR tools ────────────────────────────────────────────
        _check_java_jar(
            "uber-apk-signer",
            jar_path,
            hint="Run android-re-mcp --setup, or install_tool uber-apk-signer",
            # a configured [signing].jar_path may be any build; only the
            # default location is the artifact the pin describes
            pin_sha=_signer_pin_sha() if _same_path(jar_path, default_signer) else None,
            tool_version=(
                _pinned_version("_UBER_APK_SIGNER_VERSION")
                if _same_path(jar_path, default_signer) else None
            ),
            used_by=_SIGNER_TOOLS,
        ),
        _check_java_jar(
            "dexfile-cli",
            str(tools_dir / "dexfile-cli.jar"),
            min_java=(17, 0),  # the jar's classes are major 61 (Java 17)
            pin_sha=_dexfile_pin_sha(),
            tool_version=_pinned_version("_DEXFILE_CLI_VERSION"),
            used_by=[*_DEXFILE_CLI_TOOLS, "apk_build_check"],
            hint=(
                "Run android-re-mcp --setup, or install_tool dexfile-cli "
                "(https://github.com/FlyPhantomFly/dexfile-cli/releases); Java 17+ required"
            ),
            java_hint="Install JDK 17+ (dexfile-cli requires Java 17+) and ensure java is on PATH",
        ),
        _check_java_jar(
            "apkeditor",
            str(apkeditor_path),
            pin_sha=_apkeditor_pin_sha() if _same_path(apkeditor_path, default_apkeditor) else None,
            tool_version=(_pinned_version("_APKEDITOR_VERSION")
                          if _same_path(apkeditor_path, default_apkeditor) else None),
            min_java=(8, 0),
            used_by=_APKEDITOR_TOOLS,
            hint=(
                "Run install_tool apkeditor "
                "(https://github.com/REAndroid/APKEditor/releases); Java 8+ required; "
                "the released jar bundles ARSCLib 1.3.9"
            ),
            java_hint="Install JDK 8+ (APKEditor targets Java 8) and ensure java is on PATH",
        ),
        # smali/baksmali are deliberately absent: no tool invokes standalone
        # jars. apktool bundles both internally (apk_decompile's smali tree,
        # apk_rebuild_sign's rebuild), the pinned dexfile-cli covers smali-level
        # dex surgery (dex_assemble, dex_read_class_outline, dex_patch), and
        # smali_patch is a pure-Python worker. An operator who wants the
        # standalone jars for their own use gets the pointer from
        # install_tool("smali") / ("baksmali") — Maven Central, or the apktool
        # bundle — and that is guidance, not a check row that would always
        # report missing.
        _check_il2cpp_dumper(),

        # ── Test keystore ──────────────────────────────────────────────────
        _check_file(
            "test keystore",
            [str(tools_dir / "signing" / "test.jks"), str(tools_dir / "signing" / "test.keystore")],
            hint="keytool -genkey ...",
            used_by=["apk_sign", "apk_rebuild_sign"],
        ),

        # ── Dynamic frameworks (optional) ─────────────────────────────────
        _optional(_check_medusa()),  # no tool runs it

        # ── MCP SDK ────────────────────────────────────────────────────────
        _check_python_module("mcp", hint="pip install 'mcp>=2.4,<3'"),

        # ── Runtimes ───────────────────────────────────────────────────────
        _check_binary("java", "-version",
                      hint="Install JDK 17 or newer from https://adoptium.net/ (dexfile-cli needs 17; the other jars run on 8)",
                      used_by=[*_JAVA_TOOLS, "apk_build_check"]),
        _check_dotnet(used_by=["il2cpp_dump"]),
        # No node/npm rows: _NPM_TOOLS in install_tool.py is empty since the npm retirement, so nothing
        # needs them, and a host without Node read as "degraded" for nothing (pass-2 F-39).
    ]

    from android_re_mcp.config import config_problem
    from android_re_mcp.paths import user_config_path

    broken_config = config_problem()
    if broken_config is not None:
        # A config.toml that exists but cannot be loaded is silently replaced by the packaged defaults
        # (debug-key signing, auto Frida endpoint, ...); report it as a missing piece (pass-2 F-33).
        checks.append(ToolStatus(
            name="config.toml", kind="config", available=False, path=str(user_config_path()),
            error=broken_config,
            install_hint="fix the file or move it aside; apk_sign and inject_gadget refuse to run until then",
            used_by=["apk_sign", "apk_rebuild_sign", "inject_gadget", "frida_*", "proxypin_*"],
        ))

    return _rollup(checks)


def _rollup(checks: list[ToolStatus]) -> dict:
    """The check_tools answer for these rows; a missing optional row is listed but does not degrade it."""
    available = sum(1 for s in checks if s.available)
    missing = len(checks) - available
    missing_required = sum(1 for s in checks if not s.available and not s.optional)
    overall = "ok" if missing_required == 0 else ("degraded" if available > 0 else "error")
    return {
        "status": overall,
        "summary": {"total": len(checks), "available": available, "missing": missing,
                    "missing_optional": missing - missing_required},
        "tools": {s.name: s.to_dict() for s in checks},
    }


# ---------------------------------------------------------------------------
# Standalone entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    result = check_all_tools()
    print(json.dumps(result, indent=2))

    summary = result["summary"]
    print(
        f"\n[check_tools] {summary['available']}/{summary['total']} tools available "
        f"({summary['missing']} missing)",
        file=sys.stderr,
    )
    if result["status"] != "ok":
        missing_tools = [name for name, info in result["tools"].items() if not info["available"]]
        print(f"[check_tools] Missing: {', '.join(missing_tools)}", file=sys.stderr)
        print("[check_tools] Run android-re-mcp --setup to install the pinned set in one step.", file=sys.stderr)
