from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    generate_latest,
)

ALERT_SERIES = (("bait_misuse", "critical"), ("bait_missing", "warning"))
ALERT_STATUSES = ("active", "acknowledged", "cleared")


class DetectorMetrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.http_requests = Counter(
            "peppertrap_detector_http_requests_total",
            "Detector HTTP requests.",
            ["endpoint", "method", "status"],
            registry=self.registry,
        )
        self.rate_limited = Counter(
            "peppertrap_detector_rate_limited_total",
            "Detector requests rejected by the rate limiter.",
            ["scope"],
            registry=self.registry,
        )
        self.events = Counter(
            "peppertrap_detector_events_total",
            "Events processed by the detector.",
            ["kind", "classification"],
            registry=self.registry,
        )
        self.alerts = Gauge(
            "peppertrap_detector_alerts",
            "Stored alerts by kind, severity and status.",
            ["kind", "severity", "status"],
            registry=self.registry,
        )
        self.alerts_created = Counter(
            "peppertrap_detector_alerts_created_total",
            "Alerts created by the detector.",
            ["kind", "severity"],
            registry=self.registry,
        )
        self.heartbeat_timestamp = Gauge(
            "peppertrap_detector_sender_last_heartbeat_timestamp_seconds",
            "Detector receive time of the most recent sender heartbeat.",
            registry=self.registry,
        )
        self.db_up = Gauge(
            "peppertrap_detector_db_up",
            "Whether the detector database responded to a health check.",
            registry=self.registry,
        )
        self.missing_pending = Gauge(
            "peppertrap_detector_bait_missing_pending",
            "Unused records that are past expiry plus the missing-bait delay.",
            registry=self.registry,
        )
        self.set_alert_counts({})
        self.heartbeat_timestamp.set(0)
        self.db_up.set(0)
        self.missing_pending.set(0)

    def observe_request(self, endpoint: str, method: str, status: int) -> None:
        self.http_requests.labels(endpoint=endpoint, method=method, status=str(status)).inc()

    def observe_rate_limited(self, scope: str) -> None:
        self.rate_limited.labels(scope=scope).inc()

    def observe_event(self, kind: str, classification: str | None) -> None:
        self.events.labels(kind=kind, classification=classification or "none").inc()

    def observe_alert_created(self, kind: str, severity: str) -> None:
        self.alerts_created.labels(kind=kind, severity=severity).inc()

    def set_alert_counts(self, counts: dict[tuple[str, str, str], int]) -> None:
        self.alerts.clear()
        for kind, severity in ALERT_SERIES:
            for status in ALERT_STATUSES:
                self.alerts.labels(kind=kind, severity=severity, status=status).set(
                    counts.get((kind, severity, status), 0)
                )

    def render(self) -> bytes:
        return generate_latest(self.registry)

    @property
    def content_type(self) -> str:
        return CONTENT_TYPE_LATEST
