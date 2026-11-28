from __future__ import annotations

import random

from services.common.clock import MutableClock
from services.detector.db import DetectorStore
from services.detector.metrics import DetectorMetrics
from services.detector.service import DetectorService
from tests.conftest import make_detector_settings
from tests.support import login_event_data, page_view_event_data


def test_simulated_24_hour_legitimate_traffic_has_no_misuse_alerts(
    tmp_path, clock: MutableClock
) -> None:
    settings = make_detector_settings(tmp_path)
    service = DetectorService(settings, DetectorStore(settings.db_path), clock, DetectorMetrics())
    service.initialize()
    rng = random.Random(11)
    seconds = 0
    sends = 0

    while seconds < 24 * 60 * 60:
        record = service.create_record()
        received_at = clock.now()
        result = service.process_event(
            login_event_data(
                received_at=received_at,
                event_id=f"legit-login-{sends:04d}",
                session_id=f"legit-session-{sends:04d}",
            )
        )
        assert result.classification == "expected"
        assert result.record_id == record.record_id

        service.process_event(
            page_view_event_data(
                received_at=received_at,
                event_id=f"legit-view-{sends:04d}",
                session_id=f"legit-session-{sends:04d}",
            )
        )
        sends += 1
        delay = rng.uniform(600, 1800)
        clock.advance(delay)
        seconds += delay

    service.sweep_missing()
    assert sends >= 48
    assert service.list_alerts(kind="bait_misuse") == []
    assert service.list_alerts(kind="bait_missing") == []
