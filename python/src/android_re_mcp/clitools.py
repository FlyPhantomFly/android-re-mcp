"""Locate the CLI executables the handlers actually invoke.

PATH is checked first, then the console-script directory that lives next
to the running interpreter (venv installs), which PATH often misses when
the server is started from an unactivated virtualenv — exactly the case
where `pip show apkleaks` said available while the handler said
missing_tool.

check_tools and the handlers that run Python console scripts and downloaded
tools (apkid, apkleaks, jadx, frida, objection, mitmdump, dotnet, the
Il2CppDumper family) resolve through this module, so what the inventory reports
is what those tools execute. A few handlers still start a system binary by its
bare name once ``find_cli`` has found it: ``java`` in the signer command,
``readelf``, ``nm``, ``strings`` and ``r2`` in the native tools. For those the
two lookups agree whenever the binary is on PATH, which is where such tools
live.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import NamedTuple

from android_re_mcp.paths import tools_dir


def jvm_text(text: str | None) -> str:
    """A JVM's stderr/stdout without the ``Picked up ...`` notices (pass-5 F-86).

    A JVM prints ``Picked up JAVA_TOOL_OPTIONS: ...`` (or ``_JAVA_OPTIONS``,
    ``JDK_JAVA_OPTIONS``) before anything else when one of those variables is set,
    and proxy or IDE setups set them. An error built from the first few hundred
    characters of stderr then showed only that notice and cut the real cause off.
    """
    return "\n".join(line for line in (text or "").splitlines()
                     if not line.startswith("Picked up ")).strip()


# Java's zip reader refuses an entry that carries the zip encryption flag; Android does not.
ZIP_FLAG_HINT = ("The archive's entries carry the zip encryption flag, which Java's zip reader refuses "
                 "(\"invalid CEN header (encrypted entry)\") and Android ignores. zip_test says whether "
                 "the encryption is fake; zip_extract and apk_decompile_java (jadx) read such an APK.")


def zip_flag_hint(text: str | None) -> str | None:
    """ZIP_FLAG_HINT when a Java tool's output shows it refused a flagged entry (pass-5 F-85)."""
    return ZIP_FLAG_HINT if "(encrypted entry)" in (text or "") else None


def find_cli(name: str) -> str | None:
    """Absolute path of *name* as the handlers would invoke it, or None."""
    if not name or os.path.basename(name) != name:
        # Only plain tool names are expected; anything else is a caller bug.
        return None
    hit = shutil.which(name)
    if hit:
        return hit
    candidates: list[Path] = []
    # NB: absolute(), not resolve() — a venv interpreter is usually a symlink;
    # resolving it would leave the venv's script directory entirely.
    candidates.append(Path(sys.executable).absolute().parent)
    scripts_name = "Scripts" if os.name == "nt" else "bin"
    candidates.append(Path(sys.prefix) / scripts_name)
    suffixes = (".exe", ".cmd", ".bat", "") if os.name == "nt" else ("",)
    seen: set[Path] = set()
    for directory in candidates:
        if directory in seen:
            continue
        seen.add(directory)
        for suffix in suffixes:
            candidate = directory / f"{name}{suffix}"
            try:
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate)
            except OSError:  # pragma: no cover - defensive
                continue
    return None


class AdbResolutionError(RuntimeError):
    """``ANDROID_RE_MCP_ADB_PATH`` is set but unusable (a typo must fail visibly)."""


def _adb_sdk_platform_tools() -> list[Path]:
    """Platform-tools directories of the known Android SDK locations."""
    home = Path.home()
    bases = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        str(home / "Android" / "Sdk"),
        str(home / "Library" / "Android" / "sdk"),
    ]
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            bases.append(str(Path(local) / "Android" / "Sdk"))
    dirs: list[Path] = []
    for base in bases:
        if base:
            dirs.append(Path(base).expanduser() / "platform-tools")
    return dirs


def adb_resolution() -> tuple[str | None, str]:
    """Resolve adb the device handlers and check_tools use.

    Order: the ``ANDROID_RE_MCP_ADB_PATH`` override (an unusable override is
    an error, never a silent fallback), then ``find_cli("adb")``, then the
    SDK platform-tools directories. Returns ``(path, source)`` where source
    is ``override`` | ``path`` | ``sdk`` | ``missing``; a bad override raises
    :class:`AdbResolutionError`.
    """
    override = os.environ.get("ANDROID_RE_MCP_ADB_PATH")
    if override:
        candidate = Path(override).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return os.path.abspath(candidate), "override"
        raise AdbResolutionError(
            f"ANDROID_RE_MCP_ADB_PATH={override} is not an executable file"
        )
    hit = find_cli("adb")
    if hit:
        return hit, "path"
    for directory in _adb_sdk_platform_tools():
        binary = directory / ("adb.exe" if os.name == "nt" else "adb")
        try:
            if binary.is_file() and os.access(binary, os.X_OK):
                return str(binary), "sdk"
        except OSError:  # pragma: no cover - defensive
            continue
    return None, "missing"


def find_adb() -> str | None:
    """The adb binary the device handlers run, or None (see :func:`adb_resolution`)."""
    return adb_resolution()[0]


def adb_resolution_problem(exc: AdbResolutionError) -> str:
    """The override text for a missing_tool report."""
    return str(exc)


class Il2CppDumperPlan(NamedTuple):
    """How Il2CppDumper can be started on this machine (:func:`resolve_il2cpp_dumper`)."""

    argv: list[str] | None   # the command prefix to run, None when it cannot be started
    problem: str | None      # "not_installed" | "no_dotnet" | "apphost_only" when argv is None
    path: str | None         # the installed dumper file, even when argv is None


def resolve_il2cpp_dumper(windows: bool | None = None) -> Il2CppDumperPlan:
    """Find Il2CppDumper by file and say how to start it. Nothing is executed.

    ``il2cpp_dump`` and ``check_tools`` both resolve through this, so the inventory
    reports what the tool will really run. The pinned release (v108.0, net8, c01ns
    fork) is a managed ``Il2CppDumper.dll`` plus a Windows-only apphost ``Il2CppDumper.exe`` and
    nothing named plain ``Il2CppDumper``, so a PATH lookup of that name never finds it
    on Linux or macOS and running ``dotnet Il2CppDumper.exe`` cannot work anywhere
    (pass-2 F-28). Order: a plain ``Il2CppDumper`` (wrapper script, native build or a
    PATH install) runs directly on any OS; the apphost runs directly on Windows; the
    dll runs under ``dotnet`` everywhere else.
    """
    windows = (os.name == "nt") if windows is None else windows
    roots = [tools_dir() / "il2cppdumper", Path("/opt/il2cppdumper")]

    def first(name: str) -> Path | None:
        return next((r / name for r in roots if (r / name).is_file()), None)

    plain = first("Il2CppDumper")
    if plain is not None and not (windows or os.access(plain, os.X_OK)):
        # A non-executable file named Il2CppDumper cannot run directly; do not let
        # it shadow a runnable .dll+dotnet install.
        plain = None
    if plain is None:
        on_path = find_cli("Il2CppDumper")
        plain = Path(on_path) if on_path else None
    if plain is not None:
        abs_plain = os.path.abspath(plain)
        return Il2CppDumperPlan([abs_plain], None, abs_plain)
    dll, exe = first("Il2CppDumper.dll"), first("Il2CppDumper.exe")
    if windows and exe is not None:
        abs_exe = os.path.abspath(exe)
        return Il2CppDumperPlan([abs_exe], None, abs_exe)
    if dll is not None:
        dotnet = find_cli("dotnet")
        abs_dll = os.path.abspath(dll)
        if dotnet is None:
            return Il2CppDumperPlan(None, "no_dotnet", abs_dll)
        return Il2CppDumperPlan([os.path.abspath(dotnet), abs_dll], None, abs_dll)
    if exe is not None:
        return Il2CppDumperPlan(None, "apphost_only", os.path.abspath(exe))
    return Il2CppDumperPlan(None, "not_installed", None)
