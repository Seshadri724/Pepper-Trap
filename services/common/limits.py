"""Request-size and rate-limit middleware.

Both limits are intentionally simple and in-process.  They are a backstop for
abuse, not a replacement for a reverse proxy or firewall.
"""

from __future__ import annotations

import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from typing import Any

from starlette.datastructures import Headers


class BodyTooLarge(Exception):
    """Raised internally when a streamed request body exceeds the limit."""


class BodySizeLimitMiddleware:
    """Reject requests whose body exceeds ``max_bytes``.

    Content-Length is checked first, then the streamed body is counted so a
    chunked request cannot bypass the limit.
    """

    def __init__(self, app: Any, max_bytes: int) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError:
                declared = None
            if declared is not None and declared > self.max_bytes:
                await self._reject(send)
                return

        received = 0
        response_started = False

        async def wrapped_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        async def wrapped_receive() -> dict[str, Any]:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise BodyTooLarge
            return message

        try:
            await self.app(scope, wrapped_receive, wrapped_send)
        except BodyTooLarge:
            if not response_started:
                await self._reject(send)

    async def _reject(self, send: Any) -> None:
        body = json.dumps({"detail": "request body too large"}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class FixedWindowRateLimiter:
    """Thread-safe fixed-window limiter with a bounded key set."""

    def __init__(
        self,
        limit: int,
        window_seconds: float = 60.0,
        *,
        max_keys: int = 10_000,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if limit <= 0:
            raise ValueError("limit must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._monotonic = monotonic
        self._buckets: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self._monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None or now - bucket[0] >= self.window_seconds:
                self._buckets[key] = (now, 1)
                self._buckets.move_to_end(key)
                self._evict()
                return True
            start, count = bucket
            if count >= self.limit:
                self._buckets.move_to_end(key)
                return False
            self._buckets[key] = (start, count + 1)
            self._buckets.move_to_end(key)
            return True

    def _evict(self) -> None:
        while len(self._buckets) > self.max_keys:
            self._buckets.popitem(last=False)


def client_ip_from_scope(scope: dict[str, Any]) -> str:
    client = scope.get("client")
    if not client:
        return "unknown"
    try:
        return str(client[0])
    except (IndexError, TypeError):
        return "unknown"


class RateLimitMiddleware:
    def __init__(
        self,
        app: Any,
        default_limiter: FixedWindowRateLimiter,
        default_scope: str,
        *,
        overrides: Iterable[tuple[str, FixedWindowRateLimiter, str]] = (),
        on_limited: Callable[[str], None] | None = None,
    ) -> None:
        self.app = app
        self.default_limiter = default_limiter
        self.default_scope = default_scope
        self.overrides = tuple(overrides)
        self.on_limited = on_limited

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        limiter = self.default_limiter
        label = self.default_scope
        for prefix, override_limiter, override_label in self.overrides:
            if path == prefix or path.startswith(prefix + "/"):
                limiter = override_limiter
                label = override_label
                break

        client_ip = client_ip_from_scope(scope)
        if not limiter.allow(client_ip):
            if self.on_limited is not None:
                self.on_limited(label)
            body = json.dumps({"detail": "rate limit exceeded"}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"retry-after", str(int(limiter.window_seconds)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)


def normalize_endpoint(
    path: str,
    *,
    exact: Iterable[str] = (),
    prefixes: Iterable[tuple[str, str]] = (),
) -> str:
    exact_set = set(exact)
    if path in exact_set:
        return path
    for prefix, label in prefixes:
        if path == prefix or path.startswith(prefix + "/"):
            return label
    return "other"
