from __future__ import annotations

from datetime import timedelta

from services.common.clock import MutableClock
from services.detector.db import DetectorStore
from services.detector.metrics import DetectorMetrics
from services.detector.service import DetectorService
from tests.conftest import make_detector_settings
from tests.support import login_event_data


def _service(settings, clock: MutableClock) -> DetectorService:
    service = DetectorService(settings, DetectorStore(settings.db_path), clock, DetectorMetrics())
    service.initialize()
    return service


def test_records_and_alerts_survive_restart(tmp_path, clock: MutableClock) -> None:
    settings = make_detector_settings(tmp_path)
    first = _service(settings, clock)
    record = first.create_record()
    first.heartbeat("192.0.2.10")
    first.process_event(
        login_event_data(
            received_at=clock.now(),
            source_ip="198.51.100.7",
            event_id="restart-misuse",
        )
    )
    alert = first.list_alerts(kind="bait_misuse")[0]
    assert first.acknowledge(alert.alert_id) == "acknowledged"

    second = _service(settings, clock)
    stored_record = second.store.get_record(record.record_id)
    assert stored_record is not None
    assert stored_record["used_at"] is None
    stored_alerts = second.list_alerts(kind="bait_misuse")
    assert len(stored_alerts) == 1
    assert stored_alerts[0].status == "acknowledged"
    heartbeat = second.store.get_heartbeat()
    assert heartbeat is not None
    assert heartbeat["source_ip"] == "192.0.2.10"


def test_missing_bait_is_created_after_restart(tmp_path, clock: MutableClock) -> None:
    settings = make_detector_settings(tmp_path)
    first = _service(settings, clock)
    record = first.create_record()
    assert first.sweep_missing() == 0

    clock.advance(71)
    second = _service(settings, clock)
    alerts = second.list_alerts(kind="bait_missing")
    assert len(alerts) == 1
    assert alerts[0].record_id == record.record_id
    assert alerts[0].status == "active"


def test_delayed_valid_event_clears_missing_bait_after_restart(
    tmp_path, clock: MutableClock
) -> None:
    settings = make_detector_settings(tmp_path)
    first = _service(settings, clock)
    record = first.create_record()
    received_at = clock.now() + timedelta(seconds=5)
    clock.advance(71)
    second = _service(settings, clock)
    assert len(second.list_alerts(kind="bait_missing")) == 1

    result = second.process_event(
        login_event_data(received_at=received_at, event_id="restart-delayed-valid")
    )
    assert result.classification == "expected"
    assert result.record_id == record.record_id
    alerts = second.list_alerts(kind="bait_missing")
    assert alerts[0].status == "cleared"


def test_duplicate_event_after_restart_does_not_create_second_alert(
    tmp_path, clock: MutableClock
) -> None:
    settings = make_detector_settings(tmp_path)
    first = _service(settings, clock)
    event = login_event_data(received_at=clock.now(), event_id="restart-duplicate")
    first.process_event(event)
    assert len(first.list_alerts(kind="bait_misuse")) == 1

    second = _service(settings, clock)
    duplicate = second.process_event(event)
    assert duplicate.duplicate is True
    assert len(second.list_alerts(kind="bait_misuse")) == 1
