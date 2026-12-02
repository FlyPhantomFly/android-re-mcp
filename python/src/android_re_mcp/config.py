"""Settings from the packaged defaults, overridden by the user's config file."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from android_re_mcp.paths import tools_dir, user_config_path

_DEFAULTS = Path(__file__).parent / "config.toml"


def _read(path: Path) -> dict:
    try:
        import tomllib
    except ImportError:  # Python < 3.11 is not supported, kept for safety
        return {}
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (FileNotFoundError, PermissionError, ValueError):
        return {}


def load_config() -> dict[str, dict[str, Any]]:
    merged = _read(_DEFAULTS)
    for section, values in _read(user_config_path()).items():
        if isinstance(values, dict):
            merged.setdefault(section, {}).update(values)
    return merged


def _configured_jar(section: str, key: str, default: Path) -> Path:
    """An absolute config override, else the default. A relative override is
    ignored: resolving it against the process CWD would make invocation depend
    on where the server was started."""
    configured = str(load_config().get(section, {}).get(key, "") or "")
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_absolute():
            return candidate
    return default


def signer_jar() -> Path:
    """Absolute path to uber-apk-signer. Never resolved against the working directory."""
    return _configured_jar("signing", "jar_path",
                           tools_dir() / "signing" / "uber-apk-signer.jar")


def apktool_jar() -> Path:
    return _configured_jar("apktool", "jar_path", tools_dir() / "apktool.jar")


def apkeditor_jar() -> Path:
    return _configured_jar("apkeditor", "jar_path", tools_dir() / "apkeditor.jar")


_SIGNING_PASSWORD_KEYS = ("keystore_password", "key_password")
# Config sections that hold plaintext secrets and must live on a chmod 600 file.
_SECRET_KEYS = {"signing": _SIGNING_PASSWORD_KEYS, "proxypin": ("token",)}


def _holds_secrets(data: dict) -> bool:
    for section, keys in _SECRET_KEYS.items():
        values = data.get(section, {})
        if isinstance(values, dict) and any(values.get(key) for key in keys):
            return True
    return False


def config_permission_warning() -> str | None:
    """Warning text when the user config.toml is group/world-readable (R4-6).

    ``[signing]`` passwords and the ``[proxypin]`` token live in plaintext
    there, so a file other local users can read exposes them. ``None`` when
    the file is absent, is readable only by its owner, or parses and holds
    no secret.
    """
    path = user_config_path()
    if not path.is_file():
        return None
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return None
    if not mode & 0o044:  # no read bit for group or others
        return None
    try:
        import tomllib

        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None  # cannot parse: warn anyway, the file may still hold secrets
    if data is not None and not _holds_secrets(data):
        return None
    return (
        f"{path} is group/world-readable (mode 0{mode:o}) and holds plaintext "
        "secrets ([signing] keystore passwords or the [proxypin] token) other "
        f"local users can read. Fix: chmod 600 {path} — note the passwords "
        "still reach uber-apk-signer as command-line arguments, visible to "
        "local users in the process list."
    )
