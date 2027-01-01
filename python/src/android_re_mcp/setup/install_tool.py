"""
setup/install_tool.py — Downloads helper tools into ~/tools (or $ANDROID_RE_MCP_TOOLS_DIR).

Every downloaded release artifact is pinned to a URL and checked against a
SHA-256 before it is used. pip installs are not hash-pinned (Frida is held
to the installed versions with a constraints file); the tool prints what pip
resolved. The install_tool MCP tool is off unless
ANDROID_RE_MCP_ALLOW_INSTALL=1; `android-re-mcp --setup` always works.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
import shutil
import subprocess
import sys
import tempfile

from android_re_mcp.clitools import find_cli
import urllib.request
import zipfile
from pathlib import Path

from android_re_mcp.paths import tools_dir

# apktool 2.12.1 is pinned deliberately: 3.0.3 was evaluated on 2026-12-01 and
# its BUILD path aborts on valid inputs — it passes `--rename-resources-package ""`
# (an empty value) to aapt2's link step, and aapt2 aborts with
# `CHECK failed: !package->name.empty()` (exit 134) with its bundled aapt2 as
# well as external aapt2 34.0.0 and 37.0.0. The decode surface is compatible
# (identical smali/res trees; the pinned dexfile-cli assembles 3.0.3's smali
# fine), so a future upgrade only needs the build path fixed upstream.
_APKTOOL = "2.12.1"

# One shared pin constant for dexfile-cli: the release URL and the installer
# message must agree, so bump both together.
_DEXFILE_CLI_VERSION = "0.10.1"

# Release versions for the other pinned tools, shared by the pin URLs and the
# check_tools rows so a bump cannot leave a stale version in one place.
_UBER_APK_SIGNER_VERSION = "1.3.0"
_APKEDITOR_VERSION = "1.4.9"
_SCRCPY_VERSION = "5.2"
_JADX_VERSION = "1.5.7"
_IL2CPP_DUMPER_VERSION = "108.0"

# name -> (url, sha256). Hashes come from the upstream release files (the dexfile-cli 0.10.1 hash on 2026-12-28 — built from the tagged commit, reproducible with JDK 17 on Linux; the jadx 1.5.7 and scrcpy 5.2 hashes on 2026-12-31, each matching the GitHub asset digest and, for scrcpy, upstream SHA256SUMS.txt; the Il2CppDumper v108.0 c01ns-fork hash on 2026-12-18; the rest on 2026-11-02).
_PINNED: dict[str, tuple[str, str]] = {
    "apktool.jar": (
        f"https://github.com/iBotPeaches/Apktool/releases/download/v{_APKTOOL}/apktool_{_APKTOOL}.jar",
        "66cf4524a4a45a7f56567d08b2c9b6ec237bcdd78cee69fd4a59c8a0243aeafa",
    ),
    "apktool.sh": (
        f"https://raw.githubusercontent.com/iBotPeaches/Apktool/v{_APKTOOL}/scripts/linux/apktool",
        "493a9c98df968a25c373ca9df871ca77730c82954be4959b74e90adaf91a0e77",
    ),
    "apktool.bat": (
        f"https://raw.githubusercontent.com/iBotPeaches/Apktool/v{_APKTOOL}/scripts/windows/apktool.bat",
        "b27150908edde47533463e4a3cc518541b253b2a7bf16f21d0df33646afce8d3",
    ),
    "jadx.zip": (
        f"https://github.com/skylot/jadx/releases/download/v{_JADX_VERSION}/jadx-{_JADX_VERSION}.zip",
        "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3",
    ),
    "uber-apk-signer.jar": (
        f"https://github.com/patrickfav/uber-apk-signer/releases/download/"
        f"v{_UBER_APK_SIGNER_VERSION}/uber-apk-signer-{_UBER_APK_SIGNER_VERSION}.jar",
        "e1299fd6fcf4da527dd53735b56127e8ea922a321128123b9c32d619bba1d835",
    ),
    "il2cppdumper.zip": (
        f"https://github.com/c01ns/Il2CppDumper/releases/download/"
        f"v{_IL2CPP_DUMPER_VERSION}/Il2CppDumper-net8.0.zip",
        "4c47399ab14ca7260418bd272b9b94af36dbaf4fee34a60bdf05bbd4fe6e7364",
    ),
    "scrcpy-win.zip": (
        f"https://github.com/Genymobile/scrcpy/releases/download/"
        f"v{_SCRCPY_VERSION}/scrcpy-win64-v{_SCRCPY_VERSION}.zip",
        "f5f70ed1f7fa09577f1b6d79743623bfd52f325c5e4d3c37eec6771d8234e0fa",
    ),
    "dexfile-cli.jar": (
        f"https://github.com/FlyPhantomFly/dexfile-cli/releases/download/"
        f"v{_DEXFILE_CLI_VERSION}/dexfile-cli.jar",
        "6e27b676b3e960716a0f357522e9ccd2749ed5ade1b3a1644a0f627dc11b8cb8",
    ),
    # APKEditor 1.4.9 (REAndroid, Apache-2.0): the released fat jar bundles
    # ARSCLib 1.3.9 while the repo HEAD ships ARSCLib 1.4.1 — the pin is the
    # release artifact, hash-verified, and the ARSCLib split is documented in
    # the handler. Used only by apk_merge_splits.
    "apkeditor.jar": (
        f"https://github.com/REAndroid/APKEditor/releases/download/"
        f"V{_APKEDITOR_VERSION}/APKEditor-{_APKEDITOR_VERSION}.jar",
        "a9cd40df818845456be6d696de6110c89edf4b0a0580cb83438ed6b25a366e67",
    ),
}

_PIP_TOOLS: dict[str, str] = {
    "frida": "frida",
    "frida-tools": "frida-tools",
    "objection": "objection",
    "androguard": "androguard",
    "apkid": "apkid",
    "apkleaks": "apkleaks",
    "quark-engine": "quark-engine",
    "mitmproxy": "mitmproxy",
    "capstone": "capstone",
    "keystone-engine": "keystone-engine",
    "Pillow": "Pillow",
    "hermes-dec": "hermes-dec",
}

_NPM_TOOLS: dict[str, str] = {}  # empty since the 1.4.0 npm retirement; kept as an explicit marker

# Tools with no automated recipe — the assistant must run the manual steps.
# 'medusa' is deliberately absent from _PIP_TOOLS: the PyPI package 'medusa'
# is the foofus.net SSH login cracker, NOT the Medusa RE framework.
_MANUAL_TOOLS: dict[str, str] = {
    "medusa": "Medusa RE framework — see https://github.com/Ch0pin/medusa "
    "(the PyPI 'medusa' package is an unrelated SSH cracker; do not install it)",
    "medusa-framework": "Medusa RE framework — see https://github.com/Ch0pin/medusa "
    "(the PyPI 'medusa' package is an unrelated SSH cracker; do not install it)",
    "fridump": "fridump was dropped from the setup recipes: frida_memdump does "
    "not use it (it walks memory maps through its own Frida session)",
}


class DownloadError(RuntimeError):
    pass


def _fetch(url: str):
    if not url.startswith("https://"):
        raise DownloadError(f"refusing non-https URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "android-re-mcp"})
    return urllib.request.urlopen(req, timeout=120)  # noqa: S310 (https enforced above)


def _download(key: str, dest: Path) -> None:
    """Download a pinned file to *dest*, keeping it only if the SHA-256 matches."""
    url, expected = _PINNED[key]
    dest.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=".download-")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out, _fetch(url) as resp:
            final_url = resp.geturl()
            if not final_url.startswith("https://"):
                raise DownloadError(
                    f"HTTPS download redirected to a non-HTTPS URL: {final_url}")
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != expected:
            raise DownloadError(
                f"SHA-256 mismatch for {url}: expected {expected}, got {digest.hexdigest()}"
            )
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


def _extract_zip(zip_path: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    root = dest_dir.resolve()
    with zipfile.ZipFile(zip_path) as z:
        for member in z.infolist():
            target = (root / member.filename).resolve()
            if root != target and root not in target.parents:
                raise DownloadError(f"unsafe path in archive: {member.filename}")
        z.extractall(root)


def _download_zip(key: str, dest_dir: Path, strip_single_root: bool = False) -> None:
    """Download + extract into a private staging dir, then swap it in.

    Extracting straight into dest_dir left a partial tool tree after an
    interrupted run; the next --setup then re-downloaded into a mixed tree.
    A unique work dir per call keeps concurrent installs from deleting each
    other's staging. ``strip_single_root`` unwraps archives that wrap their
    files in one top folder (e.g. scrcpy-win64-v5.2/).
    """
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".{dest_dir.name}.dl-", dir=str(dest_dir.parent)))
    zip_path = work / "archive.zip"
    staging = work / "staging"
    try:
        _download(key, zip_path)
        _extract_zip(zip_path, staging)
        source = staging
        if strip_single_root:
            entries = list(staging.iterdir())
            if len(entries) == 1 and entries[0].is_dir():
                source = entries[0]
        old = work / "previous"
        had_old = dest_dir.exists()
        if had_old:
            dest_dir.rename(old)
        try:
            source.rename(dest_dir)
        except BaseException:
            if had_old and old.exists() and not dest_dir.exists():
                old.rename(dest_dir)
            raise
        if old.exists():
            shutil.rmtree(old, ignore_errors=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _make_executable(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o755)


def _result(fn) -> dict:
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": str(exc)}


# ---------------------------------------------------------------------------
# Binary downloaders
# ---------------------------------------------------------------------------

def _install_apktool() -> dict:
    def run() -> dict:
        td = tools_dir()
        _download("apktool.jar", td / "apktool.jar")
        if os.name == "nt":
            _download("apktool.bat", td / "apktool.bat")
        else:
            _download("apktool.sh", td / "apktool")
            _make_executable(td / "apktool")
        return {"status": "ok", "message": f"apktool {_APKTOOL} installed and verified"}

    return _result(run)


def _install_jadx() -> dict:
    def run() -> dict:
        target = tools_dir() / "jadx"
        # download FIRST, then swap: 1.10.0 removed the working install
        # before the download, so a failed download left nothing behind
        staging = tools_dir() / "jadx.staging"
        if staging.exists():
            shutil.rmtree(staging)
        _download_zip("jadx.zip", staging)
        if os.name != "nt":
            _make_executable(staging / "bin" / "jadx")
        if target.exists():
            shutil.rmtree(target)
        staging.rename(target)
        return {"status": "ok", "message": f"jadx {_JADX_VERSION} installed and verified"}

    return _result(run)


def _install_uber_apk_signer() -> dict:
    def run() -> dict:
        _download("uber-apk-signer.jar", tools_dir() / "signing" / "uber-apk-signer.jar")
        return {"status": "ok",
                "message": f"uber-apk-signer {_UBER_APK_SIGNER_VERSION} installed and verified"}

    return _result(run)


def _install_apkeditor() -> dict:
    def run() -> dict:
        _download("apkeditor.jar", tools_dir() / "apkeditor.jar")
        return {"status": "ok",
                "message": f"APKEditor {_APKEDITOR_VERSION} installed and verified "
                "(java 8+ on PATH; bundles ARSCLib 1.3.9; used by apk_merge_splits; "
                "see https://github.com/REAndroid/APKEditor)"}

    return _result(run)


def _install_il2cppdumper() -> dict:
    def run() -> dict:
        _download_zip("il2cppdumper.zip", tools_dir() / "il2cppdumper")
        return {"status": "ok", "message": f"Il2CppDumper v{_IL2CPP_DUMPER_VERSION} (c01ns fork) installed and verified; running it needs a .NET runtime (8.0 or newer)"}

    return _result(run)


def _install_adb() -> dict:
    return {
        "status": "manual_required",
        "message": "adb is not downloaded automatically because Google only publishes an unversioned 'latest' build.",
        "instructions": "Linux: sudo apt install adb | Mac: brew install --cask android-platform-tools | Windows: https://developer.android.com/tools/releases/platform-tools",
    }


def _install_scrcpy() -> dict:
    if os.name != "nt":
        return {
            "status": "manual_required",
            "message": "scrcpy must be installed via your package manager on Linux and Mac",
            "instructions": "Linux: sudo apt install scrcpy | Mac: brew install scrcpy",
        }

    def run() -> dict:
        target = tools_dir() / "scrcpy"
        _download_zip("scrcpy-win.zip", target, strip_single_root=True)
        if not (target / "scrcpy.exe").is_file():
            return {"status": "error",
                    "error": f"scrcpy archive extracted without scrcpy.exe at the expected root ({target})"}
        return {"status": "ok", "message": f"scrcpy {_SCRCPY_VERSION} installed and verified"}

    return _result(run)


# ---------------------------------------------------------------------------
# pip / npm
# ---------------------------------------------------------------------------

def _frida_constraints() -> str | None:
    """Pin whatever Frida is installed now, so installing objection and friends can't move it."""
    pins = []
    for dist in ("frida", "frida-tools"):
        try:
            pins.append(f"{dist}=={importlib.metadata.version(dist)}")
        except importlib.metadata.PackageNotFoundError:
            continue
    if not pins:
        return None
    fd, name = tempfile.mkstemp(prefix="frida-constraints-", suffix=".txt")
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(pins) + "\n")
    return name


def _pip_install(display_name: str, package: str) -> dict:
    constraints = _frida_constraints()
    cmd = [sys.executable, "-m", "pip", "install", package]
    if constraints:
        cmd[4:4] = ["-c", constraints]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=300, stdin=subprocess.DEVNULL)
        if proc.returncode == 0:
            return {"status": "ok", "message": f"Installed {package} into {sys.prefix}"}
        return {"status": "error", "error": (proc.stderr or proc.stdout)[-2000:]}
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": str(exc)}
    finally:
        if constraints:
            Path(constraints).unlink(missing_ok=True)


def _npm_install(display_name: str, package: str) -> dict:
    try:
        proc = subprocess.run(["npm", "install", "-g", package], capture_output=True, text=True, errors="replace", timeout=300, stdin=subprocess.DEVNULL)
        if proc.returncode == 0:
            return {"status": "ok", "message": f"npm installed {package}"}
        return {"status": "error", "error": (proc.stderr or proc.stdout)[-2000:]}
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": str(exc)}


def _install_dexfile_cli() -> dict:
    def run() -> dict:
        td = tools_dir()
        _download("dexfile-cli.jar", td / "dexfile-cli.jar")
        return {"status": "ok", "message": f"dexfile-cli {_DEXFILE_CLI_VERSION} installed and "
                "verified (java 17+ required on PATH; see https://github.com/FlyPhantomFly/dexfile-cli)"}

    return _result(run)


# ---------------------------------------------------------------------------
# Routing
# ---------------------------------------------------------------------------

_BINARY_INSTALLERS = {
    "apktool": _install_apktool,
    "jadx": _install_jadx,
    "uber-apk-signer": _install_uber_apk_signer,
    "il2cppdumper": _install_il2cppdumper,
    "adb": _install_adb,
    "scrcpy": _install_scrcpy,
    "dexfile-cli": _install_dexfile_cli,
    "apkeditor": _install_apkeditor,
}


def install_tool(tool_name: str) -> dict:
    """Install *tool_name* from a pinned download or pip (the npm table is empty and stays a marker)."""
    if tool_name in _BINARY_INSTALLERS:
        return _BINARY_INSTALLERS[tool_name]()

    if tool_name in ("smali", "baksmali"):
        return {
            "status": "manual_required",
            "message": "apktool already bundles smali/baksmali. Standalone jars are on Maven Central (com.android.tools.smali).",
        }

    manual = _MANUAL_TOOLS.get(tool_name)
    if manual:
        return {"status": "manual_required", "message": manual}

    pip_pkg = _PIP_TOOLS.get(tool_name)
    if pip_pkg:
        return _pip_install(tool_name, pip_pkg)

    npm_pkg = _NPM_TOOLS.get(tool_name)
    if npm_pkg:
        if find_cli("npm"):
            return _npm_install(tool_name, npm_pkg)
        return {"status": "error", "error": "npm not found. Install Node.js first."}

    return {
        "status": "error",
        "tool": tool_name,
        "error": f"No install recipe for '{tool_name}'.",
    }


def install_all_missing_tools() -> list[str] | None:
    """Check all tools and install the missing ones.

    One code path for --setup and --setup --plan: build the plan, render it,
    then apply it (--plan stops after the render). The plan's steps drive the
    apply loop, so the printed summary and the actions stay in lockstep."""
    plan = build_setup_plan(read_only=_PLAN_ONLY)
    print(render_setup_plan(plan, read_only=_PLAN_ONLY))
    if _PLAN_ONLY:
        print("[*] Plan only: nothing was installed, downloaded or changed.")
        return

    failed: list[str] = []
    for step in plan["steps"]:
        t = step["tool"]
        if step["action"] == "none":
            print(f"[+] Found: {t} (ready)")
            continue
        if step["action"] == "manual":
            print(f"[*] Manual setup needed for {t} (no automated download)")
        else:
            print(f"[-] Missing: {t}, installing...")
        res = install_tool(t)
        if res.get("status") == "ok":
            print(f"  [+] {res.get('message', 'Installed')}")
        else:
            failed.append(t)
            err = res.get("error", res.get("message", "Unknown error"))
            print(f"  [!] {t}: {err}")
            if res.get("instructions"):
                print(f"      {res['instructions']}")
    return failed


# Set by --setup --plan (android_re_mcp.__main__): render the plan and stop.
_PLAN_ONLY = False


def core_setup_tools() -> list[str]:
    """The tools --setup ensures, in setup order.

    These are install_tool names, not check_tools display names; the two
    differ for a few entries (see _SETUP_CHECK_KEYS).
    """
    return [
        "apktool", "jadx", "uber-apk-signer", "dexfile-cli", "apkeditor",
        "il2cppdumper", "adb", "scrcpy",
        "frida", "frida-tools", "objection",
        "androguard", "apkid", "apkleaks", "quark-engine", "mitmproxy",
    ]


# install_tool name -> check_all_tools display name. Without this the apply
# loop looked up "il2cppdumper"/"mitmproxy"/"frida-tools", found nothing, and
# re-installed an already-present tool on every --setup.
_SETUP_CHECK_KEYS = {
    "il2cppdumper": "Il2CppDumper",
    "mitmproxy": "mitmproxy",
    "frida": "frida (python module)",
    "frida-tools": "frida (CLI)",
}


def _manual_recipe(tool: str) -> "str | None":
    """A platform-aware manual step that install_tool will not download."""
    if tool == "adb":
        return _install_adb().get("instructions") or _install_adb().get("message")
    if tool == "scrcpy" and os.name != "nt":
        return _install_scrcpy().get("instructions") or _install_scrcpy().get("message")
    return _MANUAL_TOOLS.get(tool)


def _plan_step(tool: str, status: dict) -> dict:
    """What applying --setup would do for one tool, as data. Purely
    descriptive: the real installer owns the exact bytes and commands."""
    if status.get("available", False):
        return {"tool": tool, "action": "none",
                "detail": f"already available ({status.get('version') or 'detected'})"}
    manual = _manual_recipe(tool)
    if manual:
        return {"tool": tool, "action": "manual", "detail": manual}
    if tool in _BINARY_INSTALLERS:
        pin = _PINNED.get(_PLAN_PIN_KEYS.get(tool, tool))
        step = {"tool": tool, "action": "install",
                "target": str(tools_dir() / _PLAN_TARGETS.get(tool, tool))}
        if pin:
            step["detail"] = f"download {pin[0]}"
            step["pin_sha256"] = pin[1]
        else:
            step["detail"] = "pinned installer"
        return step
    if tool in _PIP_TOOLS:
        return {"tool": tool, "action": "pip install",
                "detail": f"pip install {_PIP_TOOLS[tool]}"}
    return {"tool": tool, "action": "unknown",
            "detail": "no automated recipe; install_tool will report manual steps"}


# Which pinned file key each binary-installer tool's plan row shows, and where
# it lands. Kept in lockstep with _BINARY_INSTALLERS by test_setup_plan.
_PLAN_PIN_KEYS = {
    "apktool": "apktool.jar",
    "jadx": "jadx.zip",
    "uber-apk-signer": "uber-apk-signer.jar",
    "dexfile-cli": "dexfile-cli.jar",
    "apkeditor": "apkeditor.jar",
    "il2cppdumper": "il2cppdumper.zip",
    "scrcpy": "scrcpy-win.zip",
}
_PLAN_TARGETS = {
    "apktool": "apktool.jar",
    "jadx": "jadx/",
    "uber-apk-signer": "signing/uber-apk-signer.jar",
    "dexfile-cli": "dexfile-cli.jar",
    "apkeditor": "apkeditor.jar",
    "il2cppdumper": "il2cppdumper/",
    "scrcpy": "scrcpy/",
}


def build_setup_plan(read_only: bool = False) -> dict:
    """Plan of what --setup would do right now.

    ``read_only=True`` (--setup --plan) resolves binaries and jar hashes but
    performs no download, install, pip/config write, tool execution or
    module import. Planning errors (a tool check crashing) are surfaced, not
    swallowed: the caller decides the exit code."""
    from android_re_mcp.setup.check_tools import check_all_tools

    tools = check_all_tools(read_only=read_only).get("tools", {})
    steps = [_plan_step(t, tools.get(_SETUP_CHECK_KEYS.get(t, t), {}))
             for t in core_setup_tools()]
    return {
        "mode": "android-re-mcp-setup-plan",
        "tools_dir": str(tools_dir()),
        "steps": steps,
        # everything the apply loop would send to install_tool (binary
        # downloads, pip installs, manual-reported tools)
        "would_install": [s["tool"] for s in steps if s["action"] != "none"],
        "already_ready": [s["tool"] for s in steps if s["action"] == "none"],
    }


def render_setup_plan(plan: dict, read_only: bool = True) -> str:
    """Human-readable plan; --setup prints the same summary before applying."""
    title = ("[*] Setup plan (read-only): what --setup would do right now"
             if read_only else "[*] Setup plan: what this run will do")
    lines = [title]
    lines.append(f"    tools directory: {plan['tools_dir']}")
    for step in plan["steps"]:
        marker = "=" if step["action"] == "none" else "-"
        lines.append(f"  [{marker}] {step['tool']}: {step['action']} — {step['detail']}")
        if step.get("target"):
            lines.append(f"        target: {step['target']}")
        if step.get("pin_sha256"):
            lines.append(f"        sha256: {step['pin_sha256']}")
    if plan["would_install"]:
        lines.append(f"    would install: {', '.join(plan['would_install'])}")
    if plan["already_ready"]:
        lines.append(f"    already ready: {', '.join(plan['already_ready'])}")
    return "\n".join(lines)
