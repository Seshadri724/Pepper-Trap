"""Token authentication and keyed-hash helpers."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable

from fastapi import HTTPException, Request, status

from services.common.config import ConfigError


def constant_time_equals(left: str | bytes, right: str | bytes) -> bool:
    if isinstance(left, str):
        left = left.encode("utf-8")
    if isinstance(right, str):
        right = right.encode("utf-8")
    return hmac.compare_digest(left, right)


def parse_bearer(header: str | None) -> str | None:
    if not header:
        return None
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def bearer_auth(expected_token: str) -> Callable[[Request], object]:
    """Build a FastAPI dependency that accepts exactly one bearer token."""

    async def dependency(request: Request) -> None:
        presented = parse_bearer(request.headers.get("authorization"))
        if presented is None or not constant_time_equals(presented, expected_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="unauthorized",
                headers={"WWW-Authenticate": "Bearer"},
            )

    return dependency


def load_hex_secret(name: str, value: str, *, min_bytes: int = 32) -> bytes:
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a hexadecimal value") from exc
    if len(raw) < min_bytes:
        raise ConfigError(f"{name} must contain at least {min_bytes} bytes")
    return raw


def validate_hex_digest(name: str, value: str) -> str:
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a hexadecimal SHA-256 digest") from exc
    if len(raw) != 32:
        raise ConfigError(f"{name} must be a hexadecimal SHA-256 digest")
    return value.lower()


def compute_hmac(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac(key: bytes, expected_hex: str, value: str) -> bool:
    """Compare a submitted value with an expected keyed hash in constant time."""

    if value == "":
        return False
    digest = compute_hmac(key, value)
    return hmac.compare_digest(digest, expected_hex.lower())


def new_session_id() -> str:
    return secrets.token_urlsafe(24)
