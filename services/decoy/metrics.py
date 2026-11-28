from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    generate_latest,
)

from services.decoy.queue import DiskEventQueue


class DecoyMetrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.http_requests = Counter(
            "peppertrap_decoy_http_requests_total",
            "Decoy HTTP requests.",
            ["endpoint", "method", "status"],
            registry=self.registry,
        )
        self.rate_limited = Counter(
            "peppertrap_decoy_rate_limited_total",
            "Decoy requests rejected by the rate limiter.",
            ["scope"],
            registry=self.registry,
        )
        self.logins = Counter(
            "peppertrap_decoy_logins_total",
            "Login attempts handled by the decoy.",
            ["result"],
            registry=self.registry,
        )
        self.page_views = Counter(
            "peppertrap_decoy_page_views_total",
            "Authenticated decoy page views.",
            registry=self.registry,
        )
        self.events_enqueued = Counter(
            "peppertrap_decoy_events_enqueued_total",
            "Events written to the on-disk queue.",
            registry=self.registry,
        )
        self.queue_depth = Gauge(
            "peppertrap_decoy_queue_depth",
            "Events currently waiting in the on-disk queue.",
            registry=self.registry,
        )
        self.queue_bytes = Gauge(
            "peppertrap_decoy_queue_bytes",
            "Bytes currently used by the on-disk queue.",
            registry=self.registry,
        )
        self.queue_overflow = Counter(
            "peppertrap_decoy_queue_overflow_total",
            "Events discarded because the queue was full or unwritable.",
            registry=self.registry,
        )
        self.queue_corrupt = Counter(
            "peppertrap_decoy_queue_corrupt_total",
            "Queue files discarded because they could not be parsed.",
            registry=self.registry,
        )
        self.delivery_attempts = Counter(
            "peppertrap_decoy_delivery_attempts_total",
            "Delivery attempts by result.",
            ["result"],
            registry=self.registry,
        )
        self.delivery_failures = Counter(
            "peppertrap_decoy_delivery_failures_total",
            "Delivery attempts that should be retried.",
            registry=self.registry,
        )
        self.delivery_dropped = Counter(
            "peppertrap_decoy_delivery_dropped_total",
            "Events dropped after a non-retryable detector response.",
            ["reason"],
            registry=self.registry,
        )
        self._last_overflow = 0
        self._last_corrupt = 0

    def observe_request(self, endpoint: str, method: str, status: int) -> None:
        self.http_requests.labels(endpoint=endpoint, method=method, status=str(status)).inc()

    def observe_rate_limited(self, scope: str) -> None:
        self.rate_limited.labels(scope=scope).inc()

    def sync_queue(self, queue: DiskEventQueue) -> None:
        delta = queue.overflow_total - self._last_overflow
        if delta > 0:
            self.queue_overflow.inc(delta)
            self._last_overflow = queue.overflow_total
        corrupt_delta = queue.corrupt_total - self._last_corrupt
        if corrupt_delta > 0:
            self.queue_corrupt.inc(corrupt_delta)
            self._last_corrupt = queue.corrupt_total
        self.queue_depth.set(queue.depth)
        self.queue_bytes.set(queue.size_bytes)

    def render(self) -> bytes:
        return generate_latest(self.registry)

    @property
    def content_type(self) -> str:
        return CONTENT_TYPE_LATEST
