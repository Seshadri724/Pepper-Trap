"""Environment configuration helpers.

Values are read from the process environment.  Configuration errors name the
variable but never include its value, so secrets cannot leak through a crash
report or log line.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse


class ConfigError(ValueError):
    """Raised when the environment is missing a required setting."""


def _read(name: str) -> str | None:
    value = os.environ.get(name)
    if value is None:
        return None
    return value


def env_str(
    name: str,
    default: str | None = None,
    *,
    required: bool = False,
    allow_empty: bool = False,
) -> str | None:
    value = _read(name)
    if value is None or (not allow_empty and value.strip() == ""):
        if required:
            raise ConfigError(f"{name} is required")
        return default
    return value


def env_int(
    name: str,
    default: int | None = None,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    raw = env_str(name)
    if raw is None:
        return default
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must be at most {maximum}")
    return value


def env_float(
    name: str,
    default: float | None = None,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float | None:
    raw = env_str(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number") from exc
    if minimum is not None and value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must be at most {maximum}")
    return value


def env_bool(name: str, default: bool = False) -> bool:
    raw = env_str(name)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be a boolean (true/false)")


def env_path(name: str, default: Path | None = None) -> Path | None:
    raw = env_str(name)
    if raw is None:
        return default
    return Path(raw).expanduser()


def require_http_url(name: str, value: str, *, scheme: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != scheme or not parsed.netloc:
        raise ConfigError(f"{name} must be an absolute {scheme}:// URL")
    if parsed.username or parsed.password:
        raise ConfigError(f"{name} must not contain embedded credentials")
    return value.rstrip("/")


def require_file(name: str, path: Path | None) -> Path:
    if path is None:
        raise ConfigError(f"{name} is required")
    if not path.is_file():
        raise ConfigError(f"{name} must point to an existing file")
    return path


def validate_secret_token(name: str, value: str, *, min_length: int = 16) -> str:
    if len(value) < min_length:
        raise ConfigError(f"{name} must be at least {min_length} characters")
    return value
