"""HTTP middleware and client helpers."""

from __future__ import annotations

import logging
import ssl
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from starlette.datastructures import MutableHeaders

from services.common.config import ConfigError
from services.common.limits import client_ip_from_scope

RequestObserver = Callable[[str, str, int], None]


class AccessLogMiddleware:
    """Log method, normalized path, status and client address.

    Query strings, headers and bodies are deliberately not logged.
    """

    def __init__(
        self,
        app: Any,
        logger: logging.Logger,
        normalize: Callable[[str], str],
        *,
        on_request: RequestObserver | None = None,
    ) -> None:
        self.app = app
        self.logger = logger
        self.normalize = normalize
        self.on_request = on_request

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        started = time.perf_counter()
        status_code = 500

        async def wrapped_send(message: dict[str, Any]) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, wrapped_send)
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            endpoint = self.normalize(scope.get("path", ""))
            method = scope.get("method", "")
            client_ip = client_ip_from_scope(scope)
            self.logger.info(
                "http_request",
                extra={
                    "endpoint": endpoint,
                    "method": method,
                    "status": status_code,
                    "duration_ms": duration_ms,
                    "client_ip": client_ip,
                },
            )
            if self.on_request is not None:
                try:
                    self.on_request(endpoint, method, status_code)
                except Exception:  # metrics must never break a response
                    self.logger.exception("request_metric_failed")


class SecurityHeadersMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def wrapped_send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("x-content-type-options", "nosniff")
                headers.setdefault("x-frame-options", "DENY")
                headers.setdefault("referrer-policy", "no-referrer")
                headers.setdefault("cache-control", "no-store")
                headers.setdefault(
                    "content-security-policy",
                    "default-src 'none'; style-src 'unsafe-inline'; "
                    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                )
            await send(message)

        await self.app(scope, receive, wrapped_send)


def require_ca_file(name: str, path: Path | None) -> Path:
    if path is None:
        raise ConfigError(f"{name} is required")
    if not path.is_file():
        raise ConfigError(f"{name} must point to an existing CA bundle")
    return path


def ssl_context_for_ca(ca_file: str | Path) -> ssl.SSLContext:
    """Return a verification context that trusts exactly the given CA bundle."""

    path = Path(ca_file)
    if not path.is_file():
        raise ConfigError("TLS verification CA bundle does not exist")
    return ssl.create_default_context(cafile=str(path))


def build_async_client(
    *,
    verify: str | bool,
    timeout_seconds: float,
    base_url: str | None = None,
) -> httpx.AsyncClient:
    """Create a client that never follows redirects.

    A string ``verify`` value must be an existing CA bundle.  ``True`` is only
    intended for tests that inject a mock transport; production services pass a
    CA file path.
    """

    if isinstance(verify, str):
        verify_value: ssl.SSLContext | bool = ssl_context_for_ca(verify)
    elif verify is True:
        verify_value = True
    else:
        raise ConfigError("TLS certificate verification cannot be disabled")

    kwargs: dict[str, Any] = {
        "verify": verify_value,
        "timeout": timeout_seconds,
        "follow_redirects": False,
        "headers": {"User-Agent": "PepperTrap/0.1"},
    }
    if base_url is not None:
        kwargs["base_url"] = base_url
    return httpx.AsyncClient(**kwargs)
