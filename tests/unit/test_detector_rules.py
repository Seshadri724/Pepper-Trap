from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta

import pytest

from services.common.clock import MutableClock
from services.detector.db import DetectorStore
from services.detector.metrics import DetectorMetrics
from services.detector.service import DetectorService
from services.detector.settings import DetectorSettings
from tests.support import login_event_data, page_view_event_data


def _new_service(settings: DetectorSettings, clock: MutableClock) -> DetectorService:
    service = DetectorService(
        settings,
        DetectorStore(settings.db_path),
        clock,
        DetectorMetrics(),
    )
    service.initialize()
    return service


@pytest.fixture
def service(detector_settings: DetectorSettings, clock: MutableClock) -> DetectorService:
    return _new_service(detector_settings, clock)


def test_expected_login_consumes_record(service, clock) -> None:
    record = service.create_record()
    event = login_event_data(received_at=clock.now(), event_id="event-expected-1")
    result = service.process_event(event)
    assert result.classification == "expected"
    assert result.record_id == record.record_id
    stored = service.store.get_record(record.record_id)
    assert stored is not None
    assert stored["used_at"] is not None
    assert stored["used_by_event_id"] == event.event_id
    assert service.list_alerts() == []


def test_reuse_after_record_used_is_misuse(service, clock) -> None:
    service.create_record()
    first = service.process_event(
        login_event_data(received_at=clock.now(), event_id="event-first-use")
    )
    assert first.classification == "expected"
    result = service.process_event(
        login_event_data(received_at=clock.now(), event_id="event-reuse")
    )
    assert result.classification == "bait_misuse"
    alerts = service.list_alerts(kind="bait_misuse")
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert alerts[0].status == "active"


def test_no_active_record_is_misuse(service, clock) -> None:
    result = service.process_event(
        login_event_data(received_at=clock.now(), event_id="event-no-record")
    )
    assert result.classification == "bait_misuse"


def test_wrong_source_during_window_is_misuse_and_does_not_consume(service, clock) -> None:
    record = service.create_record()
    result = service.process_event(
        login_event_data(
            received_at=clock.now(),
            source_ip="198.51.100.7",
            event_id="event-wrong-source",
        )
    )
    assert result.classification == "bait_misuse"
    stored = service.store.get_record(record.record_id)
    assert stored is not None and stored["used_at"] is None


def test_correct_username_only_is_misuse(service, clock) -> None:
    result = service.process_event(
        login_event_data(
            received_at=clock.now(),
            password_match=False,
            event_id="event-username-only",
        )
    )
    assert result.classification == "bait_misuse"


def test_correct_password_only_is_misuse(service, clock) -> None:
    result = service.process_event(
        login_event_data(
            received_at=clock.now(),
            username_match=False,
            event_id="event-password-only",
        )
    )
    assert result.classification == "bait_misuse"


def test_probe_does_not_consume_record(service, clock) -> None:
    record = service.create_record()
    result = service.process_event(
        login_event_data(
            received_at=clock.now(),
            username_match=False,
            password_match=False,
            username="someone",
            event_id="event-probe",
        )
    )
    assert result.classification == "probe"
    stored = service.store.get_record(record.record_id)
    assert stored is not None and stored["used_at"] is None


def test_page_view_does_not_consume_record(service, clock) -> None:
    record = service.create_record()
    result = service.process_event(
        page_view_event_data(received_at=clock.now(), event_id="event-page-view")
    )
    assert result.classification is None
    stored = service.store.get_record(record.record_id)
    assert stored is not None and stored["used_at"] is None
    expected = service.process_event(
        login_event_data(received_at=clock.now(), event_id="event-after-page-view")
    )
    assert expected.classification == "expected"


def test_two_second_early_tolerance(service, clock) -> None:
    service.create_record()
    early = clock.now() - timedelta(seconds=2)
    assert (
        service.process_event(
            login_event_data(received_at=early, event_id="event-early-boundary")
        ).classification
        == "expected"
    )


def test_too_early_is_misuse(service, clock) -> None:
    service.create_record()
    early = clock.now() - timedelta(seconds=2.001)
    assert (
        service.process_event(
            login_event_data(received_at=early, event_id="event-too-early")
        ).classification
        == "bait_misuse"
    )


def test_after_expiry_is_misuse(service, clock) -> None:
    record = service.create_record()
    late = record.expires_at + timedelta(milliseconds=1)
    assert (
        service.process_event(
            login_event_data(received_at=late, event_id="event-too-late")
        ).classification
        == "bait_misuse"
    )


def test_received_at_is_used_not_arrival_time(service, clock) -> None:
    service.create_record()
    received_at = clock.now() + timedelta(seconds=5)
    clock.advance(120)
    result = service.process_event(
        login_event_data(received_at=received_at, event_id="event-delayed-arrival")
    )
    assert result.classification == "expected"


def test_duplicate_event_is_deduplicated(service, clock) -> None:
    event = login_event_data(received_at=clock.now(), event_id="event-duplicate")
    first = service.process_event(event)
    second = service.process_event(event)
    assert first.duplicate is False
    assert second.duplicate is True
    assert second.classification == "bait_misuse"
    assert len(service.list_alerts(kind="bait_misuse")) == 1


def test_missing_bait_after_sixty_seconds(service, clock) -> None:
    service.create_record()
    clock.advance(69.9)
    assert service.sweep_missing() == 0
    clock.advance(0.2)
    assert service.sweep_missing() == 1
    alerts = service.list_alerts(kind="bait_missing")
    assert len(alerts) == 1
    assert alerts[0].severity == "warning"
    assert alerts[0].status == "active"
    assert service.sweep_missing() == 0


def test_delayed_valid_event_clears_missing_bait(service, clock) -> None:
    record = service.create_record()
    received_at = clock.now() + timedelta(seconds=5)
    clock.advance(71)
    assert service.sweep_missing() == 1
    result = service.process_event(
        login_event_data(received_at=received_at, event_id="event-delayed-valid")
    )
    assert result.classification == "expected"
    assert result.record_id == record.record_id
    alerts = service.list_alerts(kind="bait_missing")
    assert len(alerts) == 1
    assert alerts[0].status == "cleared"


def test_misuse_acknowledgement_persists(service, clock, detector_settings) -> None:
    service.process_event(login_event_data(received_at=clock.now(), event_id="event-ack-persist"))
    alert = service.list_alerts(kind="bait_misuse")[0]
    assert service.acknowledge(alert.alert_id) == "acknowledged"

    restarted = _new_service(detector_settings, clock)
    stored = restarted.list_alerts(kind="bait_misuse")
    assert len(stored) == 1
    assert stored[0].status == "acknowledged"
    assert stored[0].acknowledged_at is not None


def test_username_storage_policy(service, clock, detector_settings) -> None:
    long_name = "u" * 100
    service.process_event(
        login_event_data(
            received_at=clock.now(),
            username=long_name,
            event_id="event-username-matched",
        )
    )
    event = service.store.get_event("event-username-matched")
    assert event is not None
    assert event["username"] == "u" * detector_settings.username_max_length

    service.process_event(
        login_event_data(
            received_at=clock.now(),
            username="not-stored",
            username_match=False,
            password_match=False,
            event_id="event-username-unmatched",
        )
    )
    event = service.store.get_event("event-username-unmatched")
    assert event is not None
    assert event["username"] is None

    logging_settings = replace(detector_settings, log_usernames=True)
    logging_service = _new_service(logging_settings, clock)
    logging_service.process_event(
        login_event_data(
            received_at=clock.now(),
            username="stored-when-enabled",
            username_match=False,
            password_match=False,
            event_id="event-username-logging",
        )
    )
    event = logging_service.store.get_event("event-username-logging")
    assert event is not None
    assert event["username"] == "stored-when-enabled"


def test_metrics_do_not_contain_source_or_username(service, clock) -> None:
    service.process_event(
        login_event_data(
            received_at=clock.now(),
            source_ip="198.51.100.77",
            username="unique-username-for-metrics",
            event_id="event-metric-labels",
        )
    )
    text = service.metrics.render().decode("utf-8")
    assert "198.51.100.77" not in text
    assert "unique-username-for-metrics" not in text


def test_heartbeat_is_stored(service) -> None:
    service.heartbeat("192.0.2.10")
    row = service.store.get_heartbeat()
    assert row is not None
    assert row["source_ip"] == "192.0.2.10"


def test_concurrent_attempts_use_one_record(service, clock) -> None:
    record = service.create_record()
    received_at = clock.now()
    barrier = threading.Barrier(8)

    def attempt(index: int):
        barrier.wait()
        return service.process_event(
            login_event_data(
                received_at=received_at,
                event_id=f"concurrent-{index:04d}",
            )
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))

    labels = [result.classification for result in results]
    assert labels.count("expected") == 1
    assert labels.count("bait_misuse") == 7
    stored = service.store.get_record(record.record_id)
    assert stored is not None and stored["used_at"] is not None
