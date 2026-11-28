from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

from services.common.clock import Clock, add_seconds, parse_iso, to_iso
from services.detector.db import AlertRow, DetectorStore, EventResult
from services.detector.metrics import DetectorMetrics
from services.detector.models import EventData
from services.detector.settings import DetectorSettings


@dataclass(frozen=True)
class CreatedRecord:
    record_id: str
    created_at: datetime
    expires_at: datetime


class DetectorService:
    def __init__(
        self,
        settings: DetectorSettings,
        store: DetectorStore,
        clock: Clock,
        metrics: DetectorMetrics,
    ) -> None:
        self.settings = settings
        self.store = store
        self.clock = clock
        self.metrics = metrics

    def initialize(self) -> None:
        self.store.initialize()
        self._load_heartbeat()
        self.sweep_missing()
        self.refresh_pending()

    def create_record(self) -> CreatedRecord:
        created_at = self.clock.now()
        expires_at = add_seconds(created_at, self.settings.record_window_seconds)
        record_id = uuid.uuid4().hex
        self.store.create_record(
            record_id=record_id,
            created_at=created_at,
            expires_at=expires_at,
            expected_source_ip=self.settings.sender_ip,
        )
        return CreatedRecord(
            record_id=record_id,
            created_at=created_at,
            expires_at=expires_at,
        )

    def heartbeat(self, source_ip: str) -> datetime:
        received_at = self.clock.now()
        self.store.heartbeat(received_at=received_at, source_ip=source_ip)
        self.metrics.heartbeat_timestamp.set(received_at.timestamp())
        return received_at

    def process_event(self, event: EventData) -> EventResult:
        result = self.store.process_event(
            event,
            now=self.clock.now(),
            early_tolerance_seconds=self.settings.early_tolerance_seconds,
            username_max_length=self.settings.username_max_length,
            log_usernames=self.settings.log_usernames,
        )
        if not result.duplicate:
            self.metrics.observe_event(event.kind, result.classification)
            if result.classification == "bait_misuse":
                self.metrics.observe_alert_created("bait_misuse", "critical")
        self.refresh_alert_metrics()
        self.refresh_pending()
        return result

    def sweep_missing(self) -> int:
        created = self.store.create_missing_alerts(
            now=self.clock.now(),
            missing_after_seconds=self.settings.missing_after_seconds,
        )
        if created:
            self.metrics.alerts_created.labels(kind="bait_missing", severity="warning").inc(created)
        self.refresh_alert_metrics()
        self.refresh_pending()
        return created

    def acknowledge(self, alert_id: str) -> str:
        status = self.store.acknowledge_alert(alert_id, now=self.clock.now())
        self.refresh_alert_metrics()
        return status

    def acknowledge_all_active(self, *, kind: str | None = None) -> int:
        count = self.store.acknowledge_all_active(now=self.clock.now(), kind=kind)
        self.refresh_alert_metrics()
        return count

    def list_alerts(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        limit: int = 100,
    ) -> list[AlertRow]:
        return self.store.list_alerts(status=status, kind=kind, limit=limit)

    def health(self) -> tuple[bool, dict[str, str]]:
        try:
            ok = self.store.ping()
        except Exception:
            ok = False
        self.metrics.db_up.set(1 if ok else 0)
        if ok:
            return True, {"status": "ok", "db": "ok"}
        return False, {"status": "error", "db": "error"}

    def refresh_alert_metrics(self) -> None:
        self.metrics.set_alert_counts(self.store.get_alert_counts())

    def refresh_pending(self) -> None:
        self.metrics.missing_pending.set(
            self.store.count_pending_missing(
                now=self.clock.now(),
                missing_after_seconds=self.settings.missing_after_seconds,
            )
        )

    def _load_heartbeat(self) -> None:
        row = self.store.get_heartbeat()
        if row is None:
            self.metrics.heartbeat_timestamp.set(0)
            return
        self.metrics.heartbeat_timestamp.set(parse_iso(row["received_at"]).timestamp())

    def record_response(self, record: CreatedRecord) -> dict[str, str]:
        return {
            "record_id": record.record_id,
            "created_at": to_iso(record.created_at),
            "expires_at": to_iso(record.expires_at),
        }
