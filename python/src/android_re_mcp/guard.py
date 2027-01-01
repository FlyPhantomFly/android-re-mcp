"""Argument checks applied to every tool call before a handler runs.

Environment:
  ANDROID_RE_MCP_ALLOWED_DIRS   os.pathsep-separated folders that file arguments must stay inside
  ANDROID_RE_MCP_DISABLE_TOOLS  comma-separated tool names to turn off
  ANDROID_RE_MCP_ALLOW_INSTALL  set to 1 to let the install_tool MCP tool run
"""

from __future__ import annotations

import json
import math
import os
import re
import unicodedata
import zipfile
from pathlib import Path
from typing import Any

from android_re_mcp.keycodes import KEYCODE_NAMES

# Host-side file arguments, by tool argument name.
PATH_KEYS = {
    "apk_path", "bundle_path", "cache_dir", "capture_path", "decoded_dir", "dex_path", "from_file",
    "gadget_path", "in_path", "input_path", "local", "manifest_path", "mapping_path", "new_path", "old_path",
    "output_apk", "output_dir", "output_path", "path",
    "record_file", "restored_path", "rules_dir", "sbom_path", "smali_dir", "so_path", "zip_path",
}
# Array-valued path arguments: every element is a host path (dex_merge's
# dex_paths). The handler also checks per element; this is the server-side
# pre-dispatch enforcement.
PATH_LIST_KEYS = {"dex_paths", "apk_paths"}
# Paths nested inside an array of operation objects (zip_update ops[].from_file).
NESTED_PATH_KEYS = {"zip_update": {"ops": ("from_file",)}}
# Which path keys each tool writes (host-side), for the /etc write ban. Keyed by
# (tool, key) rather than by key name alone because `local` is written by adb_pull
# but READ by adb_push, and zip_update/dex_swap/dex_patch/native_patch_* write their
# input path in place when no output path is given.
TOOL_WRITE_KEYS: dict[str, frozenset[str]] = {
    "dex_read_pseudocode": frozenset({"cache_dir"}),
    "adb_pull": frozenset({"local"}),
    "dex_swap": frozenset({"apk_path", "output_apk"}),
    "zip_update": frozenset({"zip_path", "apk_path", "output_apk", "output_path"}),
    "apk_merge_splits": frozenset({"output_apk"}),
    "inject_gadget": frozenset({"output_apk", "output_dir"}),
    "frida_memdump": frozenset({"output_dir"}),
    "il2cpp_dump": frozenset({"output_dir"}),
    "dex_extract": frozenset({"output_dir"}),
    "dex_patch": frozenset({"dex_path", "output_dir", "output_path"}),
    "dex_split": frozenset({"output_dir"}),
    "zip_extract": frozenset({"output_dir"}),
    "blutter_extract": frozenset({"output_dir"}),
    "hermes_decode": frozenset({"output_dir"}),
    "adb_app_pull": frozenset({"output_dir"}),
    "adb_app_data": frozenset({"output_dir"}),
    "native_patch_string": frozenset({"so_path", "output_path"}),
    "native_patch_instructions": frozenset({"so_path", "output_path"}),
    "dex_convert": frozenset({"output_path"}),
    "dex_assemble": frozenset({"output_path"}),
    "dex_merge": frozenset({"output_path"}),
    "dex_repair": frozenset({"output_path"}),
    "dex_recover": frozenset({"output_path"}),
    "so_reconstruct": frozenset({"output_path"}),
    "mitm_export_har": frozenset({"output_path"}),
    "scrcpy_screenshot": frozenset({"output_path"}),
    "findings_report": frozenset({"output_path"}),
    "ui_screenshot_annotated": frozenset({"output_path"}),
    "ui_node_screenshot": frozenset({"output_path"}),
    "scrcpy_start": frozenset({"record_file"}),
    "smali_patch": frozenset({"smali_dir"}),
}
# Union of keys that are write arguments for at least one tool (kept for callers/checklists).
WRITE_KEYS = frozenset().union(*TOOL_WRITE_KEYS.values())
# Output files must keep one of these suffixes (tool -> key -> suffixes).
OUTPUT_SUFFIXES = {
    "mitm_export_har": {"output_path": {".har", ".json"}},
    "scrcpy_screenshot": {"output_path": {".png"}},
    "ui_screenshot_annotated": {"output_path": {".png"}},
    "ui_node_screenshot": {"output_path": {".png", ".jpg", ".jpeg"}},
    "scrcpy_start": {"record_file": {".mp4", ".mkv"}},
    "dex_convert": {"output_path": {".dex", ".cdex", ".vdex", ".container", ".jar"}},
    "dex_patch": {"output_path": {".dex", ".cdex", ".vdex", ".container", ".jar"}},
    "dex_assemble": {"output_path": {".dex", ".jar"}},
    "dex_merge": {"output_path": {".dex", ".cdex", ".vdex", ".container", ".jar"}},
    "dex_repair": {"output_path": {".dex"}},
    "dex_recover": {"output_path": {".dex"}},
    "so_reconstruct": {"output_path": {".so"}},
    "dex_swap": {"output_apk": {".apk"}},
    "apk_merge_splits": {"output_apk": {".apk"}},
    "findings_report": {"output_path": {".json", ".sarif", ".md"}},
}

# One symbol rule for the guard and the native handler (R5-2): '@' is allowed
# only as a trailing '@plt' — radare2 uses '@'/'@@' as its own operators, and
# Android symbol names have no versioned '@@' forms (bionic does not symbol-version).
SYMBOL_PATTERN = r"(0x[0-9a-fA-F]{1,16}|[A-Za-z0-9_.]{1,196}(?:@plt)?)"
_SYMBOL = re.compile(SYMBOL_PATTERN)
_HEX_ADDRESS = re.compile(r"0x[0-9a-fA-F]{1,16}")
_MODULE_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}")
_CLASS_NAME = re.compile(r"[\w$]+(?:\.[\w$]+)*")
_PACKAGE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*(:[A-Za-z0-9_.]{1,64})?")
# WP5.1: mDNS serials carry internal single spaces
# (`adb-RF8M…-xYz1Qa (2)._adb-tls-connect._tcp`); serials travel as one argv
# element so spaces are exec-safe. Length is capped explicitly — the regex
# alone does not bound it.
_SERIAL = re.compile(r"[A-Za-z0-9._:\-()]+(?: [A-Za-z0-9._:\-()]+)*")
_SERIAL_MAX_LENGTH = 100
# adb_transport's `address`: a host, host:port, or an mDNS service name.
# The port range (1-65535) is checked after the match.
_ADDRESS = re.compile(
    r"(?:[A-Za-z0-9._\-]+(?: [A-Za-z0-9._\-]+)*)"
    r"|"
    r"(?:[A-Za-z0-9._\-]+:[0-9]{1,5})"
)
_MDNS_SERVICE_MARKERS = ("._adb-tls-connect._tcp", "._adb._tcp")
# adb_send_intent's component and data-URI shapes.
_INTENT_COMPONENT = re.compile(r"[A-Za-z0-9_.$]+/[A-Za-z0-9_.$]+")
_URI_SCHEME = re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*:")
# adb_app_launch's `locale`: a comma-separated BCP47 list (de-DE,fr).
_LOCALE_LIST = re.compile(
    r"[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*(?:,[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*)*"
)
_INTENT_EXTRA_TYPE_NAMES = frozenset(
    ("string", "int", "long", "float", "double", "boolean"),
)
_REMOTE_PATH = re.compile(r"/[A-Za-z0-9._/\-]{1,200}")
# UI control: KEYCODE_HOME / HOME / numeric keycode; pixel coordinates cap.
UI_KEYCODE_PATTERN = r"(?:[A-Z][A-Z0-9_]{0,63}|[0-9]{1,5})"
_UI_KEYCODE = re.compile(UI_KEYCODE_PATTERN)
UI_COORD_MAX = 100000
HBC_MODULES_PATTERN = r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*"
_HBC_MODULES = re.compile(HBC_MODULES_PATTERN)
# adb pull/push remote paths: relative or absolute, but never a leading dash
# (adb would parse "-sync"/"-o" as its own flags)
_DEVICE_PATH = re.compile(r"(?!-)[A-Za-z0-9._/\-]{1,200}")
_ABIS = {"arm64", "arm", "x86_64", "x86", "arm64-v8a", "armeabi-v7a"}

_SENSITIVE_HOME = (
    ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc",
    ".git-credentials", ".config/gh", ".config/opencode", ".config/git", ".claude", ".claude.json",
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv",
    ".zprofile", ".zlogin", ".config/fish", ".local/share/keyrings",
    # R7-3: private keys and credential stores. Files, not whole dirs,
    # where the tool's own workflows reach in: the mitmproxy CA cert
    # (~/.mitmproxy/mitmproxy-ca-cert.cer) is pushed to devices, and
    # ~/.android/debug.keystore is a legitimate keystore_path — so
    # ~/.android and ~/.mitmproxy as whole directories are NOT listed.
    ".android/adbkey",
    ".mitmproxy/mitmproxy-ca.pem", ".mitmproxy/mitmproxy-ca.p12",
    ".mitmproxy/mitmproxy-dhparam.pem",
    ".config/android-re-mcp",  # plaintext [signing] passwords
    ".gradle",  # gradle.properties can hold credentials
    ".m2/settings.xml",  # maven credentials
    ".password-store",
    ".bash_history", ".zsh_history", ".python_history",
    ".mozilla",  # browser profile: cookies, logins
    ".config/gcloud",  # application-default credentials
    ".config/google-chrome", ".config/chromium",
)


class GuardError(ValueError):
    """Raised when a tool call is refused."""


def check_class_name(value: Any, key: str = "class_name") -> str:
    """Validate a dotted Java class name before it becomes a path (R7-2).

    Dotted names only — the smali form `Lcom/example/Foo;` is not
    accepted. Segments are non-empty word-character runs (plus `$` for
    obfuscated inner classes; digit-leading segments like `a.1.b` exist
    in obfuscated output and are fine). A leading dot would make
    `.tmp.x.Secret` an absolute path when joined, so it is refused
    along with trailing dots, empty segments, `..`, slashes, backslash
    and NUL.
    """
    bad = f"'{key}' must be a dotted Java class name (e.g. com.example.Foo)"
    if not isinstance(value, str) or not value:
        raise GuardError(bad)
    if any(c in value for c in ("/", "\\", "\x00", " ")):
        raise GuardError(bad)
    if not _CLASS_NAME.fullmatch(value):
        raise GuardError(bad)
    return value


def resolve_inside(base, candidate, what: str = "path") -> Path:
    """Resolve *candidate* and require it to stay inside *base* (R7-2).

    Defense in depth on top of check_class_name: a symlink inside the
    cache or smali directory pointing outside resolves outside base and
    is refused.
    """
    base_resolved = Path(base).resolve()
    resolved = Path(candidate).resolve()
    if resolved != base_resolved and base_resolved not in resolved.parents:
        raise GuardError(f"{what} resolves outside {base_resolved}")
    return resolved


def _csv(name: str) -> set[str]:
    return {x.strip() for x in os.environ.get(name, "").split(",") if x.strip()}


# Opt-in tool groups: tools that stay out of tools/list (and are refused)
# unless their group is enabled with ANDROID_RE_MCP_TOOL_GROUPS or the config
# [tools] groups. A hidden tool costs no context tokens.
TOOL_GROUPS: dict[str, tuple[str, ...]] = {
    # UI convenience layer over the default dump/tap/swipe/text/key loop:
    # selector taps, waits, scroll-to (about 1,550 tokens).
    "ui": ("ui_tap_text", "ui_tap_id", "ui_tap_selector", "ui_wait_for", "ui_wait_idle", "ui_scroll_to"),
    # Convenience device tools an existing tool or an adb_shell recipe covers.
    "device-extra": ("ui_scroll", "ui_long_press", "ui_double_tap", "ui_drag", "adb_open_uri",
                     "adb_apps", "ui_open_panel", "ui_dismiss_keyboard", "adb_power", "ui_batch",
                     "ui_screenshot_annotated", "ui_node_screenshot", "ui_node_action",
                     "ui_node_info", "ui_find", "adb_connect", "adb_disconnect", "adb_mdns_connect",
                     "adb_switch_transport", "scrcpy_start", "frida_spawn_hluda", "adb_uninstall"),
    # OWASP MAS sweep, findings store, runtime confirmation (outputs run to
    # thousands of tokens; off by default).
    "vuln": ("vuln_sweep", "framework_strings", "findings_add", "findings_list",
             "findings_update", "findings_report", "runtime_monitor", "supply_chain_audit",
             "content_query"),
    # Frida runtime extras: call and diff the app's own Java methods, inspect and set Java state.
    "runtime-extra": ("oracle", "java_inspect", "unpack_runtime", "module_dump", "so_reconstruct"),
}

_WARNED_GROUPS: set[str] = set()

# Properties a group adds to a default tool: listed in its schema and honoured
# only while the group is on; otherwise dropped like any undeclared argument.
GROUP_PROPERTIES: dict[str, tuple[str, tuple[str, ...]]] = {
    "adb_ui_dump": ("device-extra", ("format", "page_size", "cursor", "collapse_web")),
    "scrcpy_screenshot": ("device-extra", ("max_size", "quality", "annotate")),
    "mitm_start": ("device-extra", ("package", "serial")),
}
# Groups that switch others on with them: device-extra builds on the UI tools
# (ui_batch steps, adb_ui_dump paging), so it brings the ui group along.
GROUP_REQUIRES: dict[str, tuple[str, ...]] = {"device-extra": ("ui",)}
# One line per group, for tool_groups and the agent skill.
GROUP_DESCRIPTIONS = {
    "ui": "UI convenience: taps by label, id or selector (with dry_run to list matches), waits, scroll-to",
    "vuln": ("OWASP MAS sweep, findings store, framework strings, runtime monitor, supply-chain "
             "audit, content provider queries"),
    "runtime-extra": ("call the attached app's own Java methods and diff their output by input field "
                      "(oracle), inspect and set Java state (java_inspect), dump the dex a packed app "
                      "decrypts at runtime and flag carriers (unpack_runtime), dump a loaded "
                      "library and rebuild it as an ELF (module_dump, so_reconstruct)"),
    "device-extra": ("gestures, URIs, apps, panels, keyboard, power, ui_batch, paged/JSON and WebView-"
                     "collapsed dumps, annotated and element screenshots, node actions, ui_find, "
                     "separate transport tools, scrcpy mirroring, the hluda Frida spawn, uninstall "
                     "(brings ui along)"),
}
# Set by the tool_groups tool: replaces the env/config choice for this server process.
_SESSION_GROUPS: set[str] | None = None


def set_session_groups(names: set[str] | None) -> None:
    """Switch the enabled groups for the running server (None = back to env/config)."""
    global _SESSION_GROUPS
    _SESSION_GROUPS = None if names is None else set(names)


def session_groups() -> set[str] | None:
    return None if _SESSION_GROUPS is None else set(_SESSION_GROUPS)
# Output suffixes a group adds to a default tool while it is on.
GROUP_OUTPUT_SUFFIXES = {
    "scrcpy_screenshot": ("device-extra", {"output_path": {".jpg", ".jpeg"}}),
}
_CONTENT_URI = re.compile(r"content://[A-Za-z0-9._-]+(/[^\s'\"\\`$;|&<>]*)?")
_COLUMN = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")
_DUMP_CURSOR = re.compile(r"[0-9a-f]{8}:\d{1,6}")
_GROUP_NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")
_BOUNDS_ARG = re.compile(r"\[\d{1,5},\d{1,5}\]\[\d{1,5},\d{1,5}\]")


def _group_properties(tool: str, args: dict) -> dict:
    spec = GROUP_PROPERTIES.get(tool)
    if spec is None:
        return args
    group, keys = spec
    if group not in enabled_groups():
        return {k: v for k, v in args.items() if k not in keys}
    if tool == "adb_ui_dump":
        if args.get("format") is not None and args["format"] not in ("report", "json"):
            raise GuardError("'format' must be one of report, json")
        _int_arg(args, "page_size", 50, 400)
        _match(args, "cursor", _DUMP_CURSOR, "a next_cursor from a previous page")
        _bool_arg(args, "collapse_web")
    if tool == "scrcpy_screenshot":
        _int_arg(args, "max_size", 320, 4096)
        _int_arg(args, "quality", 1, 100)
        _bool_arg(args, "annotate")
        if args.get("annotate") is True and args.get("display_id") is not None:
            raise GuardError("'annotate' marks the default display's dump; leave 'display_id' out")
        path = args.get("output_path")
        if (args.get("quality") is not None and isinstance(path, str)
                and not path.lower().endswith((".jpg", ".jpeg"))):
            raise GuardError("'quality' applies only to a .jpg/.jpeg output_path")
    return args


def tool_group(tool: str) -> str | None:
    """The opt-in group *tool* belongs to, or ``None`` for a default tool."""
    return next((g for g, tools in TOOL_GROUPS.items() if tool in tools), None)


def enabled_groups() -> set[str]:
    """The opt-in groups switched on; ``all`` enables every group."""
    if not TOOL_GROUPS:
        return set()
    if _SESSION_GROUPS is not None:
        names = set(_SESSION_GROUPS)
    else:
        from android_re_mcp.config import enabled_tool_groups

        try:
            names = enabled_tool_groups()
        except (RuntimeError, OSError, KeyError):  # no resolvable home: groups stay off
            return set()
    if "all" in names:
        return set(TOOL_GROUPS)
    for group, required in GROUP_REQUIRES.items():
        if group in names:
            names = names | set(required)
    unknown = names - set(TOOL_GROUPS)
    for name in sorted(unknown - _WARNED_GROUPS):
        _WARNED_GROUPS.add(name)
        import logging

        logging.getLogger(__name__).warning(
            "unknown tool group %r ignored; known groups: %s",
            name, ", ".join(sorted(TOOL_GROUPS)) or "none")
    return names & set(TOOL_GROUPS)


def disabled_tools() -> set[str]:
    off = _csv("ANDROID_RE_MCP_DISABLE_TOOLS")
    if os.environ.get("ANDROID_RE_MCP_ALLOW_INSTALL") != "1":
        off.add("install_tool")
    on = enabled_groups()
    for group, tools in TOOL_GROUPS.items():
        if group not in on:
            off.update(tools)
    return off


def allowed_dirs() -> list[Path]:
    raw = os.environ.get("ANDROID_RE_MCP_ALLOWED_DIRS", "")
    return [Path(p).expanduser().resolve() for p in raw.split(os.pathsep) if p.strip()]


def _inside(path: Path, base: Path) -> bool:
    return path == base or base in path.parents


# F8: resolve the base so a symlinked /etc (macOS resolves it to
# /private/etc) is caught; on Linux this is /etc unchanged.
def _resolve_etc() -> Path:
    """Resolve the /etc base through the injectable ``_ETC_ROOT``.

    Tests monkeypatch ``_ETC_ROOT`` with a symlinked root so the resolved
    comparison is exercised on Linux, where /etc itself is not a symlink.
    """
    return Path(_ETC_ROOT).resolve()


_ETC_ROOT = "/etc"
_ETC_BASE = _resolve_etc()


def check_path(value: Any, key: str, tool: str) -> None:
    if not isinstance(value, str) or not value:
        raise GuardError(f"'{key}' must be a non-empty string")
    if "\x00" in value:
        raise GuardError(f"'{key}' contains a NUL byte")
    if value.startswith("-"):
        raise GuardError(f"'{key}' must not start with '-'")
    # Past these limits every stat() fails with ENAMETOOLONG; refuse here so
    # each tool gets one clear message instead of a raw OSError from its
    # first exists() (strict realpath ignores the failure and passes the
    # path through, so resolve() below does not catch it).
    try:
        encoded = os.fsencode(value)
    except UnicodeEncodeError as exc:
        raise GuardError(f"'{key}' is not a valid path: {exc}") from exc
    if len(encoded) >= 4096 or any(len(part) > 255 for part in encoded.split(b"/")):
        # PATH_MAX (4096) includes the terminating NUL, so a 4096-byte path
        # is already ENAMETOOLONG.
        raise GuardError(f"'{key}' is too long to be a path (limit: 4095 bytes, 255 per component)")
    try:
        resolved = Path(value).expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise GuardError(f"'{key}' cannot be resolved: {exc}") from exc
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError) as exc:
        # Fail closed: without a resolvable HOME the protected-home list
        # cannot be checked, so the path argument is refused outright.
        raise GuardError(f"'{key}' cannot resolve HOME: {exc}") from exc
    label = _inside_protected(resolved, home)
    if label is not None:
        raise GuardError(f"'{key}' points into a protected location ({label})")
    if _inside(resolved, _resolve_etc()) and key in TOOL_WRITE_KEYS.get(tool, ()):
        raise GuardError(f"'{key}' may not write into /etc")
    dirs = allowed_dirs()
    if dirs and not any(_inside(resolved, d) for d in dirs):
        raise GuardError(f"'{key}' is outside ANDROID_RE_MCP_ALLOWED_DIRS")
    suffixes = OUTPUT_SUFFIXES.get(tool, {}).get(key)
    group_spec = GROUP_OUTPUT_SUFFIXES.get(tool)
    if suffixes and group_spec and group_spec[0] in enabled_groups():
        suffixes = suffixes | group_spec[1].get(key, set())
    if suffixes and resolved.suffix.lower() not in suffixes:
        raise GuardError(f"'{key}' must end with one of: {', '.join(sorted(suffixes))}")


def _protected_entries(home: Path) -> list[tuple[str, Path]]:
    """Protected files/dirs with display labels. The config path is the one
    the server actually reads (XDG/ANDROID_RE_MCP_CONFIG can relocate it)."""
    entries = [(rel, home / rel) for rel in _SENSITIVE_HOME]
    try:
        from android_re_mcp.paths import user_config_path

        entries.append(("the user config file", user_config_path()))
    except Exception:  # noqa: BLE001 — protection must not break every path
        pass
    return entries


def _inside_protected(resolved: Path, home: Path) -> "str | None":
    """The label of the protected entry *resolved* is inside, if any."""
    for label, entry in _protected_entries(home):
        try:
            target = entry.resolve()
        except (OSError, RuntimeError):
            target = entry  # non-existent or broken link: compare literally
        if _inside(resolved, target):
            return label
    return None


def check_pem_path(value: Any, key: str, tool: str) -> None:
    """``mitm_install_ca``'s ``pem_path`` is deliberately outside PATH_KEYS
    (R7-3: the mitmproxy CA lives in ~/.mitmproxy, outside ALLOWED_DIRS), but
    it must still never point at protected home material and never carry
    NULs or a leading dash. Parseability is the handler's job (openssl)."""
    if not isinstance(value, str) or not value:
        raise GuardError(f"'{key}' must be a non-empty string")
    if "\x00" in value:
        raise GuardError(f"'{key}' contains a NUL byte")
    if value.startswith("-"):
        raise GuardError(f"'{key}' must not start with '-'")
    try:
        encoded = os.fsencode(value)
    except UnicodeEncodeError as exc:
        raise GuardError(f"'{key}' is not a valid path: {exc}") from exc
    if len(encoded) >= 4096 or any(len(part) > 255 for part in encoded.split(b"/")):
        raise GuardError(f"'{key}' is too long to be a path (limit: 4095 bytes, 255 per component)")
    try:
        resolved = Path(value).expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise GuardError(f"'{key}' cannot be resolved: {exc}") from exc
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError) as exc:
        # Fail closed: without a resolvable HOME the protected-home list
        # cannot be checked, so the path argument is refused outright.
        raise GuardError(f"'{key}' cannot resolve HOME: {exc}") from exc
    label = _inside_protected(resolved, home)
    if label is not None:
        raise GuardError(f"'{key}' points into a protected location ({label})")


# Tools that read an archive as an archive, so a split bundle is a fair input for them; inject_gadget
# patches a split delivery part by part (GAP-24).
_BUNDLE_OK = frozenset({"zip_test", "zip_extract", "zip_update", "inject_gadget"})


# These take any port and check it themselves; elsewhere the server listens on the port, so it stays above 1023.
_ANY_PORT = frozenset({"adb_transport", "adb_switch_transport", "traffic_diagnose"})


def refuse_bundle(value: str, key: str) -> None:
    """Refuse a split-APK bundle or an app bundle where an APK is expected (pass-4 F-71).

    An .xapk, .apks or .apkm is a zip of APKs, and an .aab keeps its manifest under base/. Neither has an
    AndroidManifest.xml at its root, so most APK tools found nothing in one and answered ok: no URLs, no
    native libraries, protection tier none. A file that is not a zip is left to the tool to report.
    """
    try:
        with zipfile.ZipFile(Path(value).expanduser()) as archive:
            names = archive.namelist()
    except (OSError, zipfile.BadZipFile, ValueError, NotImplementedError):
        # NotImplementedError: a tampered "version needed to extract", which every handler reports itself
        return
    if "AndroidManifest.xml" in names:
        return
    apks = [n for n in names if n.lower().endswith(".apk")]
    if apks:
        raise GuardError(
            f"'{key}' is a split-APK bundle (.xapk/.apks/.apkm: {len(apks)} APK(s) inside, such as {apks[0]}, and no "
            "AndroidManifest.xml at its root), not an APK: merge it with apk_merge_splits first, or extract the base APK"
        )
    if "base/manifest/AndroidManifest.xml" in names:
        raise GuardError(
            f"'{key}' is an Android App Bundle (.aab), not an APK: build one with bundletool "
            "(build-apks --mode=universal) and pass the APK"
        )


def ui_key_name(key: str) -> str:
    """HOME -> KEYCODE_HOME; a name already prefixed is returned unchanged."""
    return key if key.startswith("KEYCODE_") else f"KEYCODE_{key}"


def logcat_filter_tokens(value: Any, key: str = "filter",
                         max_chars: int = 512, max_tokens: int = 32) -> list[str]:
    """Logcat filter specs (``tag:level``, ``*:V``) split into argv tokens.

    Refuses any token starting with ``-``: logcat parses options anywhere in
    argv, so ``filter="*:V -c"`` runs ``logcat *:V -c`` and clears the device's
    log buffers, and ``-f <path>`` redirects logcat into a device file.
    """
    bad = f"'{key}' must be logcat filter specs such as '*:V' or 'Tag:I *:S' (no logcat flags like -c/-f)"
    if not isinstance(value, str) or not value.strip() or "\x00" in value or len(value) > max_chars:
        raise GuardError(bad)
    tokens = value.split()
    if len(tokens) > max_tokens or any(t.startswith("-") for t in tokens):
        raise GuardError(bad)
    return tokens


def check_address(value: Any) -> str:
    """adb_transport's `address`: host, host:port, or an mDNS service name.

    One regex with an explicit port group; anything else, a NUL or a
    leading `-` is refused, and a port must be 1-65535.
    """
    bad = "'address' must be a host, host:port, or an mDNS service name"
    if not isinstance(value, str) or not value:
        raise GuardError(bad)
    if "\x00" in value:
        raise GuardError(bad)
    if value.startswith("-"):
        raise GuardError(bad)
    if not _ADDRESS.fullmatch(value):
        raise GuardError(bad)
    for token in value.split():
        _, _, port = token.rpartition(":")
        if port and port.isdigit() and not 1 <= int(port) <= 65535:
            raise GuardError("'address' port must be between 1 and 65535")
    return value


def is_mdns_address(value: str) -> bool:
    """Whether an adb address names an mDNS-managed service (never `adb connect`ed)."""
    return any(marker in value for marker in _MDNS_SERVICE_MARKERS)


def validate(tool: str, args: Any) -> dict:
    """Return the checked arguments or raise GuardError."""
    if tool in disabled_tools():
        group = tool_group(tool)
        if tool == "install_tool" and os.environ.get("ANDROID_RE_MCP_ALLOW_INSTALL") != "1":
            why = "install_tool is off by default; set ANDROID_RE_MCP_ALLOW_INSTALL=1 to enable it"
        elif tool in _csv("ANDROID_RE_MCP_DISABLE_TOOLS") or group is None:
            why = f"tool '{tool}' is disabled by ANDROID_RE_MCP_DISABLE_TOOLS"
        else:
            why = (f"tool '{tool}' is in the '{group}' tool group, which is off; turn it on with "
                   f"tool_groups (action enable, groups ['{group}']), or for good with "
                   f"ANDROID_RE_MCP_TOOL_GROUPS={group} or [tools] groups in config.toml")
        raise GuardError(why)
    if args is None:
        return {}
    if not isinstance(args, dict):
        raise GuardError("arguments must be an object")
    args = _group_properties(tool, args)
    for key in PATH_KEYS & args.keys():
        check_path(args[key], key, tool)
    for key in PATH_LIST_KEYS & args.keys():
        value = args[key]
        if not isinstance(value, list):
            raise GuardError(f"'{key}' must be an array of paths")
        for element in value:
            check_path(element, key, tool)
    for key, subkeys in NESTED_PATH_KEYS.get(tool, {}).items():
        value = args.get(key)
        if not isinstance(value, list):
            continue
        for index, operation in enumerate(value):
            if not isinstance(operation, dict):
                continue
            for subkey in subkeys:
                if subkey in operation:
                    check_path(operation[subkey], f"{key}[{index}].{subkey}", tool)
    if isinstance(args.get("apk_path"), str) and tool not in _BUNDLE_OK:
        refuse_bundle(args["apk_path"], "apk_path")
    _match(args, "serial", _SERIAL, "a device serial")
    if isinstance(args.get("serial"), str) and len(args["serial"]) > _SERIAL_MAX_LENGTH:
        raise GuardError(f"'serial' must be at most {_SERIAL_MAX_LENGTH} characters")
    if isinstance(args.get("serial"), str) and args["serial"].startswith("-"):
        # Never an adb flag (a serial is one argv element, but adb's own
        # -s parsing is the last thing that should see a leading dash).
        raise GuardError("'serial' must not start with '-'")
    _match(args, "package", _PACKAGE, "an Android package name")
    if tool == "adb_transport":
        action = args.get("action")
        if action not in ("connect", "disconnect", "mdns", "to_wifi", "to_usb"):
            raise GuardError(
                "'action' must be one of connect, disconnect, mdns, to_wifi, to_usb"
            )
        if action in ("connect", "disconnect"):
            check_address(args.get("address"))
        elif args.get("address") is not None:
            raise GuardError(
                f"'address' is not accepted for action {action!r} (connect/disconnect only)"
            )
        if args.get("port") is not None and action != "to_wifi":
            raise GuardError("'port' is only meaningful for action 'to_wifi'")
        _int_arg(args, "port", 1, 65535)
    if tool in ("adb_app_launch", "adb_app_stop", "adb_app_clear", "adb_app_pull", "adb_app_data"):
        _match(args, "package", _PACKAGE, "an Android package name", required=True)
    if tool == "adb_app_pull":
        _bool_arg(args, "merge")
    if tool == "manifest_parse":
        _bool_arg(args, "categorize_permissions")
        _bool_arg(args, "include_nsc")
    if tool == "adb_app_data":
        _bool_arg(args, "include_cache")
        _int_arg(args, "max_mb", 1, 4096)
    if tool == "adb_crash_log":
        _match(args, "package", _PACKAGE, "an Android package name", required=False)
        _int_arg(args, "limit", 1, 20)
        sources = args.get("sources")
        if sources is not None and (not isinstance(sources, list) or not sources
                                    or any(s not in ("logcat", "dropbox", "tombstones") for s in sources)):
            raise GuardError("'sources' must be a non-empty list of logcat, dropbox, tombstones")
    if tool in ("oracle", "java_inspect"):
        _runtime_call_args(tool, args)
    if tool == "module_dump":
        _match(args, "package", _PACKAGE, "an Android package name", required=True)
        _match(args, "module", _MODULE_FILE, "a library file name")
        _match(args, "address", _HEX_ADDRESS, "a hex address such as 0x7637331000")
        if bool(args.get("module")) == bool(args.get("address")):
            raise GuardError("give 'module' or 'address', not both")
        _int_arg(args, "max_mb", 1, 512)
        if args.get("method") not in (None, "proc", "frida"):
            raise GuardError("'method' must be proc or frida")
    if tool == "unpack_runtime":
        _match(args, "package", _PACKAGE, "an Android package name", required=True)
        _int_arg(args, "wait_seconds", 3, 180)
        _int_arg(args, "max_dex_bytes", 1 << 20, 1 << 29)
    if tool == "content_query":
        _match(args, "uri", _CONTENT_URI, "a content:// URI without spaces or quotes", required=True)
        projection = args.get("projection")
        if projection is not None and (not isinstance(projection, list) or len(projection) > 64
                                       or any(not isinstance(c, str) or not _COLUMN.fullmatch(c)
                                              for c in projection)):
            raise GuardError("'projection' must be a list of at most 64 column names")
        for key in ("where", "sort"):
            _text_arg(args, key, single_line=True)
            if len(args.get(key) or "") > 2000:
                raise GuardError(f"'{key}' must be at most 2000 characters")
        _int_arg(args, "limit", 1, 500)
    if tool == "adb_app_launch":
        # The locale reaches the device shell; only a BCP47 list is accepted.
        _match(args, "locale", _LOCALE_LIST, "a BCP47 locale list such as de-DE or en-US,fr")
    if tool == "adb_send_intent":
        if args.get("type") not in ("activity", "broadcast", "service"):
            raise GuardError("'type' must be one of activity, broadcast, service")
        for key in ("action", "data", "mime_type"):
            _text_arg(args, key)
        _match(args, "component", _INTENT_COMPONENT,
               "a component as package/class (com.example/.MainActivity)", required=False)
        if args.get("data") is not None and not _URI_SCHEME.match(str(args["data"])):
            raise GuardError("'data' must be a URI with a scheme (https://…, content://…)")
        for key in ("extras", "extras_types"):
            value = args.get(key)
            if value is None:
                continue
            if not isinstance(value, dict) or not all(
                isinstance(k, str) and k and "\x00" not in k for k in value
            ):
                raise GuardError(f"'{key}' must be an object of non-empty string keys")
            if key == "extras":
                for v in value.values():
                    items = v if isinstance(v, list) else [v]
                    if any(isinstance(x, str) and "\x00" in x for x in items):
                        raise GuardError("'extras' string values must not contain NUL bytes")
        if args.get("extras_types") is not None:
            for type_name in args["extras_types"].values():
                if type_name not in _INTENT_EXTRA_TYPE_NAMES:
                    raise GuardError(
                        "'extras_types' values must be one of "
                        + ", ".join(sorted(_INTENT_EXTRA_TYPE_NAMES))
                    )
        if args.get("flags") is not None:
            flag_values = args["flags"]
            if not isinstance(flag_values, list) or not all(
                isinstance(name, str) and name for name in flag_values
            ):
                raise GuardError("'flags' must be an array of Intent.FLAG_* name strings")
    # device-extra group
    if tool == "ui_scroll":
        if args.get("direction") not in ("up", "down", "left", "right"):
            raise GuardError("'direction' must be one of up, down, left, right")
        if args.get("amount") is not None and args["amount"] not in ("small", "medium", "large"):
            raise GuardError("'amount' must be one of small, medium, large")
        _int_arg(args, "variance_pct", 0, 20)
    elif tool in ("ui_long_press", "ui_double_tap"):
        _int_arg(args, "x", 0, UI_COORD_MAX, required=True)
        _int_arg(args, "y", 0, UI_COORD_MAX, required=True)
        if tool == "ui_long_press":
            _int_arg(args, "duration_ms", 1, 60000)
    elif tool == "ui_drag":
        for key in ("x1", "y1", "x2", "y2"):
            _int_arg(args, key, 0, UI_COORD_MAX, required=True)
        _int_arg(args, "duration_ms", 1, 60000)
        _int_arg(args, "hold_ms", 0, 1000)
    elif tool == "adb_open_uri":
        _text_arg(args, "uri", required=True, single_line=True)
        if not _URI_SCHEME.match(args["uri"]):
            raise GuardError("'uri' must have a scheme (https://…, myapp://…)")
        _match(args, "package", _PACKAGE, "an Android package name")
        _text_arg(args, "mime_type", single_line=True)
        _bool_arg(args, "allow_any_scheme")
    elif tool == "adb_apps":
        if args.get("filter") is not None and args["filter"] not in ("all", "user", "system"):
            raise GuardError("'filter' must be one of all, user, system")
        _text_arg(args, "name_query", single_line=True)
        _int_arg(args, "max_details", 0, 200)
    elif tool == "ui_open_panel":
        if args.get("panel") not in ("notifications", "quick_settings", "collapse"):
            raise GuardError("'panel' must be one of notifications, quick_settings, collapse")
    elif tool == "adb_power":
        if args.get("action") not in ("wake", "sleep"):
            raise GuardError("'action' must be one of wake, sleep")
    elif tool == "ui_batch":
        _batch_steps(args)
    elif tool == "ui_screenshot_annotated":
        _int_arg(args, "max_size", 320, 4096)
    elif tool in ("ui_node_action", "ui_node_info"):
        for key in ("text", "desc", "resource_id", "class_name"):
            _text_arg(args, key, single_line=True)
        if not any(args.get(k) for k in ("text", "desc", "resource_id", "class_name")):
            raise GuardError("give at least one of text, desc, resource_id, class_name")
        _bool_arg(args, "exact")
        if tool == "ui_node_action":
            action = args.get("action")
            if action not in ("click", "long_click", "focus", "scroll_forward", "scroll_backward",
                              "set_text", "custom"):
                raise GuardError("'action' must be one of click, long_click, focus, scroll_forward, "
                                 "scroll_backward, set_text, custom")
            if action == "set_text":
                if not isinstance(args.get("value"), str):
                    raise GuardError("'value' is required for set_text (an empty string clears)")
                if args["value"]:
                    _text_arg(args, "value", control_chars=True)
            elif args.get("value") is not None:
                raise GuardError("'value' is only meaningful for action 'set_text'")
            if action == "custom":
                _text_arg(args, "label", required=True, single_line=True)
            elif args.get("label") is not None:
                raise GuardError("'label' is only meaningful for action 'custom'")
    elif tool == "ui_node_screenshot":
        for key in ("text", "desc", "resource_id", "class_name"):
            _text_arg(args, key, single_line=True)
        selector = any(args.get(k) for k in ("text", "desc", "resource_id", "class_name"))
        if args.get("bounds") is not None:
            _match(args, "bounds", _BOUNDS_ARG, "bounds as [left,top][right,bottom]")
            if selector:
                raise GuardError("give either 'bounds' or a selector, not both")
        elif not selector:
            raise GuardError("give 'bounds' or at least one of text, desc, resource_id, class_name")
        _bool_arg(args, "exact")
    if tool == "ui_scroll_to":
        if args.get("direction") not in ("up", "down", "left", "right"):
            raise GuardError("'direction' must be one of up, down, left, right")
        for key in ("text", "desc", "resource_id", "class_name"):
            _text_arg(args, key, single_line=True)
        if not any(key in args and args[key] is not None
                   for key in ("text", "desc", "resource_id", "class_name")):
            raise GuardError(
                "ui_scroll_to requires at least one of text, desc, "
                "resource_id, class_name"
            )
        _bool_arg(args, "exact")
        _int_arg(args, "max_scrolls", 1, 10)
        _number_arg(args, "timeout_s", 1, 30)
    if tool in ("dex_read_class_outline", "dex_read_pseudocode", "smali_patch", "dex_disassemble", "dex_xrefs"):
        _match(args, "class_name", _CLASS_NAME, "a dotted Java class name (e.g. com.example.Foo)")
    if tool == "native_disasm":
        _match(args, "target", _SYMBOL, "a symbol name, an 0x virtual address (VA), or a symbol with an @plt suffix", required=True)
    if tool in ("frida_server_push", "frida_server"):
        _match(args, "remote_path", _REMOTE_PATH, "an absolute device path")
        if ".." in str(args.get("remote_path") or "").split("/"):
            raise GuardError("'remote_path' must not contain '..' segments")
    if tool in ("adb_install", "apk_sign"):
        for flag in ("replace", "allow_test", "downgrade", "grant_all"):
            _bool_arg(args, flag)
        if bool(args.get("apk_path")) == bool(args.get("apk_paths")):
            raise GuardError("give 'apk_path' (one APK) or 'apk_paths' (a split set), not both and not neither")
        if "apk_paths" in args and not 1 <= len(args["apk_paths"]) <= 64:
            raise GuardError("'apk_paths' takes 1 to 64 APKs")
    if tool == "adb_uninstall":
        if not args.get("package"):
            raise GuardError("'package' is required")
        _bool_arg(args, "keep_data")
        _int_arg(args, "user", 0, 1_000_000)
    if tool == "frida_server":
        if args.get("action") is not None and args.get("action") not in ("start", "stop", "status"):
            raise GuardError("'action' must be one of start, stop, status")
        _bool_arg(args, "force")
        if "force" in args and args.get("action") != "stop":
            raise GuardError("'force' only applies to action 'stop'")
    if tool in ("adb_pull", "adb_push"):
        _match(args, "remote", _DEVICE_PATH, "a device path (must not start with '-')")
    if tool == "mitm_install_ca":
        _match(args, "module_dir", _REMOTE_PATH, "an absolute device path")
        if ".." in str(args.get("module_dir") or "").split("/"):
            raise GuardError("'module_dir' must not contain '..' segments")
        if "pem_path" in args:
            check_pem_path(args["pem_path"], "pem_path", tool)
    if tool == "traffic_diagnose":
        _int_arg(args, "port", 1, 65535)
        if "pem_path" in args:
            check_pem_path(args["pem_path"], "pem_path", tool)
    # every 'abi' argument is one of the six spellings, whatever the tool
    # (R7-14.5: il2cpp_dump builds a filename from it; the check used to
    # be frida_server_push-only)
    if "abi" in args and (not isinstance(args["abi"], str) or args["abi"] not in _ABIS):
        raise GuardError("'abi' must be one of " + ", ".join(sorted(_ABIS)))
    if tool == "framework_strings":
        _int_arg(args, "min_len", 1, 128)
        _text_arg(args, "pattern")
    if tool == "findings_list":
        _int_arg(args, "limit", 1, 1000)
    if tool == "adb_logcat_start" and args.get("filter") is not None:
        logcat_filter_tokens(args["filter"], "filter")
    if tool == "adb_logcat_read":
        _int_arg(args, "lines", 1, 100000)
    if tool == "runtime_monitor":
        _number_arg(args, "duration_s", 0.1, 300)
        _text_arg(args, "logcat_filter", single_line=True)
        if args.get("logcat_filter") is not None:
            logcat_filter_tokens(args["logcat_filter"], "logcat_filter", max_chars=200, max_tokens=10)
        if "config" in args and args.get("config") is not None and not isinstance(args.get("config"), dict):
            raise GuardError("'config' must be an object")
    if tool == "jni_bindings":
        for key in ("abis", "method_names", "descriptors", "library_paths"):
            value = args.get(key)
            if value is None:
                continue
            if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
                raise GuardError(f"'{key}' must be an array of non-empty strings")
            if key == "abis" and any(x not in _ABIS for x in value):
                raise GuardError("'abis' elements must be one of " + ", ".join(sorted(_ABIS)))
    if tool == "hermes_decode":
        if "function" in args:
            _int_arg(args, "function", 0, 4294967295)
        if args.get("modules") is not None:
            value = args["modules"]
            if not isinstance(value, str) or not _HBC_MODULES.fullmatch(value):
                raise GuardError("'modules' must be comma-separated module IDs/ranges like '100-150,200'")
        if args.get("function") is not None and args.get("modules") is not None:
            raise GuardError("'function' and 'modules' are mutually exclusive")
    if tool == "scrcpy_screenshot":
        _int_arg(args, "display_id", 0, 1000)
    if tool == "ui_tap":
        _int_arg(args, "x", 0, UI_COORD_MAX, required=True)
        _int_arg(args, "y", 0, UI_COORD_MAX, required=True)
    elif tool == "ui_swipe":
        for key in ("x1", "y1", "x2", "y2"):
            _int_arg(args, key, 0, UI_COORD_MAX, required=True)
        _int_arg(args, "duration_ms", 1, 60000)
    elif tool == "ui_text":
        # \r is allowed by the guard because the handler collapses CRLF
        # (and a lone CR) to one newline before typing.
        _bool_arg(args, "clear")
        # An empty text with clear: true only clears the field.
        if args.get("text") == "" and args.get("clear") is not True:
            raise GuardError("'text' must be a non-empty string (an empty string only with clear: true)")
        if not (args.get("text") == "" and args.get("clear") is True):
            _text_arg(args, "text", required=True, control_chars=True,
                      control_allowed=("\n", "\t", "\r"))
    elif tool == "ui_key":
        _match(args, "key", _UI_KEYCODE, "KEYCODE_HOME, a bare key name like HOME, or a numeric keycode", required=True)
        key = args["key"]
        if not key.isdigit() and ui_key_name(key) not in KEYCODE_NAMES:
            raise GuardError(f"'key' {key!r} is not an Android KeyEvent name (KEYCODE_ENTER, HOME, BACK, ...)")
    elif tool == "ui_tap_text":
        _text_arg(args, "text", required=True)
        _int_arg(args, "nth", 0, 1000)
    elif tool == "ui_tap_id":
        _text_arg(args, "resource_id", required=True)
        _int_arg(args, "nth", 0, 1000)
    elif tool == "tool_groups":
        action = args.get("action", "list")
        if action not in ("list", "enable", "disable", "set", "reset"):
            raise GuardError("'action' must be one of list, enable, disable, set, reset")
        groups = args.get("groups")
        if action in ("enable", "disable", "set"):
            if not isinstance(groups, list) or (action != "set" and not groups) or len(groups) > 10 \
                    or not all(isinstance(g, str) and _GROUP_NAME.fullmatch(g) for g in groups):
                raise GuardError("'groups' must be a list of group names (or ['all'])")
        elif groups is not None:
            raise GuardError(f"'groups' is not accepted for action {action!r}")
    elif tool == "ui_find":
        for key in ("text", "desc", "resource_id", "class_name"):
            _text_arg(args, key, single_line=True)
        if not any(args.get(key) for key in ("text", "desc", "resource_id", "class_name")):
            raise GuardError("ui_find requires at least one of text, desc, resource_id, class_name")
        _bool_arg(args, "exact")
        _bool_arg(args, "visible_only")
        _int_arg(args, "max_results", 1, 200)
    elif tool in ("adb_connect", "adb_disconnect"):
        check_address(args.get("address"))
    elif tool == "adb_switch_transport":
        if args.get("to") not in ("wifi", "usb"):
            raise GuardError("'to' must be one of wifi, usb")
        if args.get("port") is not None and args["to"] != "wifi":
            raise GuardError("'port' is only meaningful for to: wifi")
        _int_arg(args, "port", 1, 65535)
    elif tool == "ui_tap_selector":
        # `class_name` here is a view class (android.widget.Button or the
        # short Button form) — NOT the dotted-Java rule the dex tools use.
        # Criteria are single-line: a uiautomator attribute never carries a
        # newline, so a multiline criterion could never match anything.
        for key in ("text", "desc", "resource_id", "class_name"):
            _text_arg(args, key, single_line=True)
        if not any(key in args and args[key] is not None
                   for key in ("text", "desc", "resource_id", "class_name")):
            raise GuardError(
                "ui_tap_selector requires at least one of text, desc, "
                "resource_id, class_name"
            )
        _bool_arg(args, "exact")
        _bool_arg(args, "dry_run")
        _bool_arg(args, "visible_only")
        _int_arg(args, "max_results", 1, 200)
    elif tool == "ui_wait_for":
        _text_arg(args, "text")
        _text_arg(args, "resource_id")
        _text_arg(args, "desc")
        _text_arg(args, "class_name")
        if not any(args.get(key) for key in ("text", "resource_id", "desc", "class_name")):
            raise GuardError(
                "ui_wait_for requires 'text', 'resource_id', 'desc' or 'class_name'"
            )
        _int_arg(args, "nth", 0, 1000)
        _number_arg(args, "timeout_s", 0, 120, exclusive_min=True)
        _int_arg(args, "interval_ms", 50, 10000)
    elif tool == "ui_wait_idle":
        _number_arg(args, "timeout_s", 1, 30)
        if args.get("timeout_s") is None:
            raise GuardError("'timeout_s' is required")
        _int_arg(args, "match_percentage", 0, 100)
        _int_arg(args, "interval_ms", 100, 2000)
    elif tool == "adb_shell_start":
        _text_arg(args, "command", required=True)
        _number_arg(args, "timeout_minutes", 1, 120)
    elif tool in ("adb_shell_output", "adb_shell_kill"):
        # adb_shell_output without a process_id lists the jobs.
        _int_arg(args, "process_id", 1, 2 ** 31, required=tool == "adb_shell_kill")
        if tool == "adb_shell_output":
            _int_arg(args, "offset", 0, 2 ** 40)
            _number_arg(args, "wait_seconds", 0, 30)
    if tool == "frida_find_bytes":
        _int_arg(args, "max_results", 1, 100_000)
    if tool == "native_strings":
        _int_arg(args, "min_len", 1, 4096)
    if tool == "native_patch_instructions":
        _bool_arg(args, "thumb")
    if "port" in args and tool not in _ANY_PORT:
        try:
            port = int(args["port"])
        except (TypeError, ValueError) as exc:
            raise GuardError("'port' must be an integer") from exc
        if not 1024 <= port <= 65535:
            raise GuardError("'port' must be between 1024 and 65535")
    return args


_JAVA_MEMBER = re.compile(r"[A-Za-z_$][\w$]{0,255}")
_JAVA_PARAMS = re.compile(r"[\w$.\[\];, ]{0,1024}")
_ORACLE_ACTIONS = ("record", "replay", "diff", "stability", "list", "drop")
_INSPECT_ACTIONS = ("enum", "get", "set", "invoke")
_MAX_RUNTIME_JSON = 1 << 20


def _json_size(value: Any) -> int:
    try:
        return len(json.dumps(value))
    except (TypeError, ValueError):
        raise GuardError("arguments must be plain JSON") from None


def _patches(value: Any, key: str) -> None:
    if value is None:
        return
    if not isinstance(value, list) or len(value) > 64:
        raise GuardError(f"'{key}' must be an array of at most 64 {{path, value}} objects")
    for i, p in enumerate(value):
        if not isinstance(p, dict) or set(p) - {"path", "value"} or not isinstance(p.get("path"), str):
            raise GuardError(f"{key}[{i}] must be an object with a string 'path' and an optional 'value'")
        if not p["path"] or len(p["path"]) > 512 or "\x00" in p["path"]:
            raise GuardError(f"{key}[{i}].path must be 1 to 512 characters")


def _runtime_call_args(tool: str, args: dict) -> None:
    """oracle and java_inspect: names that reach the agent, and bounded JSON."""
    actions = _ORACLE_ACTIONS if tool == "oracle" else _INSPECT_ACTIONS
    action = args.get("action")
    if action not in actions:
        raise GuardError(f"'action' must be one of {', '.join(actions)}")
    if args.get("class_name") is not None:
        check_class_name(args["class_name"])
    elif (tool == "oracle" and action == "record") or tool == "java_inspect":
        raise GuardError(f"{action} needs class_name")
    for key in ("method", "field", "target_field"):
        _match(args, key, _JAVA_MEMBER, "a Java member name")
    if tool == "oracle" and action == "record" and not args.get("method"):
        raise GuardError("record needs method")
    if args.get("params") is not None and (not isinstance(args["params"], str)
                                           or not _JAVA_PARAMS.fullmatch(args["params"])):
        raise GuardError("'params' must be Java type names separated by commas (e.g. 'int,byte[]')")
    if args.get("args") is not None and not isinstance(args["args"], list):
        raise GuardError("'args' must be an array")
    if args.get("extract") is not None:
        _text_arg(args, "extract", single_line=True)
        if len(args["extract"]) > 512:
            raise GuardError("'extract' must be at most 512 characters")
    _int_arg(args, "id", 1, 1 << 31)
    _int_arg(args, "repeat", -(1 << 31), 1 << 31)
    _int_arg(args, "timeout_ms", 100, 120000)
    _patches(args.get("patches"), "patches")
    variants = args.get("variants")
    if variants is not None:
        if not isinstance(variants, list) or len(variants) > 32:
            raise GuardError("'variants' must be an array of at most 32 {label, patches} objects")
        for i, v in enumerate(variants):
            if not isinstance(v, dict) or set(v) - {"label", "patches"}:
                raise GuardError(f"variants[{i}] must be an object with 'label' and 'patches'")
            if v.get("label") is not None and not isinstance(v["label"], (str, int)):
                raise GuardError(f"variants[{i}].label must be a string")
            _patches(v.get("patches"), f"variants[{i}].patches")
    if _json_size({k: args.get(k) for k in ("args", "patches", "variants", "value")}) > _MAX_RUNTIME_JSON:
        raise GuardError("args, patches, variants and value must fit in 1 MiB of JSON")


def _int_arg(args: dict, key: str, lo: int, hi: int, required: bool = False) -> None:
    if key not in args:
        if required:
            raise GuardError(f"'{key}' is required")
        return
    value = args[key]
    if value is None and not required:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise GuardError(f"'{key}' must be an integer")
    if not lo <= value <= hi:
        raise GuardError(f"'{key}' must be between {lo} and {hi}")


def _number_arg(args: dict, key: str, lo: float, hi: float,
                exclusive_min: bool = False) -> None:
    if args.get(key) is None:
        return
    value = args[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise GuardError(f"'{key}' must be a number")
    above = value > lo if exclusive_min else value >= lo
    if not above or value > hi:
        op = ">" if exclusive_min else ">="
        raise GuardError(f"'{key}' must be {op} {lo} and <= {hi}")


_UI_BATCH_MAX_STEPS = 20
# Tools a ui_batch step may call (a closed list, so ui_batch cannot nest).
UI_BATCH_TOOLS = (
    "ui_tap", "ui_swipe", "ui_text", "ui_key", "ui_tap_text", "ui_tap_id", "ui_tap_selector",
    "ui_wait_for", "ui_wait_idle", "ui_scroll_to", "ui_find", "ui_scroll", "ui_long_press",
    "ui_double_tap", "ui_drag", "ui_dismiss_keyboard", "delay",
)


def _batch_steps(args: dict) -> None:
    """Check every ui_batch step up front, so a bad step 5 cannot follow steps 1-4."""
    steps = args.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= _UI_BATCH_MAX_STEPS:
        raise GuardError(f"'steps' must be an array of 1 to {_UI_BATCH_MAX_STEPS} steps")
    _bool_arg(args, "stop_on_error")
    _bool_arg(args, "final_dump")
    for index, step in enumerate(steps):
        if not isinstance(step, dict) or step.get("tool") not in UI_BATCH_TOOLS:
            raise GuardError(f"step {index}: 'tool' must be one of {', '.join(UI_BATCH_TOOLS)}")
        extra_step_keys = set(step) - {"tool", "args"}
        if extra_step_keys:
            raise GuardError(f"step {index}: unknown step key(s) {', '.join(sorted(extra_step_keys))}")
        step_args = step.get("args", {})
        if step_args is None:
            step_args = {}
        if not isinstance(step_args, dict):
            raise GuardError(f"step {index}: 'args' must be an object")
        try:
            if step["tool"] == "delay":
                _int_arg(step_args, "milliseconds", 1, 10000, required=True)
                extra_delay_keys = set(step_args) - {"milliseconds"}
                if extra_delay_keys:
                    raise GuardError(
                        f"unknown argument(s) {', '.join(sorted(extra_delay_keys))}")
            else:
                step_args = dict(step_args)
                if args.get("serial") and "serial" not in step_args:
                    step_args["serial"] = args["serial"]
                step_args = validate(step["tool"], step_args)
                # Lazy import: server.py imports guard at module load.
                from android_re_mcp.server import _schema_problem

                problem = _schema_problem(step["tool"], step_args)
                if problem is not None:
                    raise GuardError(str(problem))
        except GuardError as exc:
            raise GuardError(f"step {index} ({step['tool']}): {exc}") from None


def _bool_arg(args: dict, key: str) -> None:
    if key not in args or args[key] is None:
        return
    if not isinstance(args[key], bool):
        raise GuardError(f"'{key}' must be a boolean")


def _text_arg(args: dict, key: str, required: bool = False, single_line: bool = False,
              control_chars: bool = False,
              control_allowed: "tuple[str, ...]" = ("\n", "\t")) -> None:
    if key not in args:
        if required:
            raise GuardError(f"'{key}' is required")
        return
    value = args[key]
    if value is None and not required:
        return
    if not isinstance(value, str) or not value:
        raise GuardError(f"'{key}' must be a non-empty string")
    if "\x00" in value or (single_line and ("\n" in value or "\r" in value)):
        raise GuardError(f"'{key}' must not contain NUL" + (", newline or carriage return" if single_line else ""))
    if control_chars:
        report = control_char_report(value, allowed=control_allowed)
        if report is not None:
            raise GuardError(
                f"'{key}' contains control characters that cannot be typed "
                f"through the keyboard: {report}. Use ui_key for Enter and Tab."
            )


def control_char_report(value: str, allowed: tuple[str, ...] = ()) -> "str | None":
    """Name every Unicode Cc/Cs codepoint outside ``allowed``, deduplicated.

    Lone surrogates (Cs) are refused before any encode — they cannot travel
    through adb's argv as valid UTF-8. The report names at most 8 distinct
    codepoints so one bad string cannot flood the error channel.
    """
    seen: list[str] = []
    for ch in value:
        if ch in allowed:
            continue
        if ch in seen:
            continue
        if unicodedata.category(ch) in ("Cc", "Cs"):
            seen.append(ch)
            if len(seen) >= 8:
                break
    if not seen:
        return None
    names = []
    for ch in seen:
        name = unicodedata.name(ch, "")
        names.append(f"U+{ord(ch):04X} ({name.lower()})" if name else f"U+{ord(ch):04X}")
    if len(seen) >= 8:
        names.append("…")
    return ", ".join(names)


def _match(args: dict, key: str, pattern: re.Pattern, what: str, required: bool = False) -> None:
    if key not in args:
        if required:
            raise GuardError(f"'{key}' is required")
        return
    value = args[key]
    if value in (None, "") and not required:
        return
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise GuardError(f"'{key}' must be {what}")
