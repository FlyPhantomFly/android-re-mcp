"""Filesystem locations used by the server. Nothing here runs at import time."""

from __future__ import annotations

import os
from pathlib import Path


def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
    return p


def data_dir() -> Path:
    """Per-user data directory (target notes, captures, scratch files)."""
    env = os.environ.get("ANDROID_RE_MCP_HOME")
    if env:
        base = Path(env).expanduser()
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "android-re-mcp"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "android-re-mcp"
    return _private_dir(base)


def scratch_dir(*parts: str) -> Path:
    """Private (0700) working directory, used instead of the shared /tmp."""
    return _private_dir(data_dir().joinpath("scratch", *parts))


def captures_dir() -> Path:
    return _private_dir(data_dir() / "captures")


def logs_dir() -> Path:
    """Where log files written on the server's behalf go: ANDROID_RE_MCP_LOG_DIR, else <data dir>/logs.

    Libraries that open a log file relative to the working directory (quark-engine) are pointed here,
    so no log lands in whatever directory the MCP client started the server from.
    """
    env = os.environ.get("ANDROID_RE_MCP_LOG_DIR")
    if env:
        path = Path(env).expanduser()
        path.mkdir(parents=True, exist_ok=True)
        return path
    return _private_dir(data_dir() / "logs")


def tools_dir() -> Path:
    """Where downloaded RE tools live. Override with ANDROID_RE_MCP_TOOLS_DIR."""
    env = os.environ.get("ANDROID_RE_MCP_TOOLS_DIR")
    return Path(env).expanduser() if env else Path.home() / "tools"


def artifact_key(input_path: str, suffix: str = "") -> str:
    """A collision-free cache/output key (R7-12): the file's stem plus a
    short hash of its resolved path, size and mtime_ns. Two different
    base.apk files get different keys; the same unchanged file keeps
    one. Never hashes content — multi-gigabyte inputs would need a
    full read.
    """
    import hashlib

    p = Path(input_path)
    stem = p.stem or "file"
    try:
        resolved = p.resolve()
        st = resolved.stat()
        identity = f"{resolved}|{st.st_size}|{st.st_mtime_ns}"
    except OSError:
        identity = str(p)
    digest = hashlib.sha256(identity.encode()).hexdigest()[:10]
    return f"{stem}-{digest}{suffix}"


def user_config_path() -> Path:
    env = os.environ.get("ANDROID_RE_MCP_CONFIG")
    if env:
        return Path(env).expanduser()
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "android-re-mcp" / "config.toml"


def ensure_tools_on_path() -> None:
    """Append the tools directory (and known subfolders) to PATH, last so system tools win."""
    td = tools_dir()
    extra = [td, td / "jadx" / "bin", td / "platform-tools", td / "il2cppdumper", td / "scrcpy"]
    raw_path = os.environ.get("PATH", "")
    current = raw_path.split(os.pathsep) if raw_path else []
    add = [str(p) for p in extra if p.is_dir() and str(p) not in current]
    if add:
        os.environ["PATH"] = os.pathsep.join(current + add)

