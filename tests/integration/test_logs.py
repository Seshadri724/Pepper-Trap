from __future__ import annotations

import io

from services.common.logging import configure_json_logging
from tests.conftest import BAIT_PASSWORD, BAIT_USERNAME, DECOY_TOKEN, SENDER_TOKEN
from tests.support import login_event_payload


def test_detector_logs_do_not_contain_tokens_or_usernames(
    detector_client, sender_headers, decoy_headers, clock
) -> None:
    stream = io.StringIO()
    configure_json_logging("DEBUG", stream=stream)

    detector_client.post("/v1/records", headers=sender_headers)
    payload = login_event_payload(
        received_at=clock.now(),
        username="log-secret-username",
        event_id="log-event-1",
    )
    detector_client.post("/v1/events", json=payload, headers=decoy_headers)

    logs = stream.getvalue()
    assert SENDER_TOKEN not in logs
    assert DECOY_TOKEN not in logs
    assert "log-secret-username" not in logs
    assert "Authorization" not in logs


def test_validation_errors_do_not_log_submitted_values(detector_client, decoy_headers) -> None:
    stream = io.StringIO()
    configure_json_logging("DEBUG", stream=stream)

    response = detector_client.post(
        "/v1/events",
        content=b'{"username":"secret-value"',
        headers={**decoy_headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert "secret-value" not in response.text
    assert "secret-value" not in stream.getvalue()


def test_decoy_logs_do_not_contain_credentials(decoy_client) -> None:
    stream = io.StringIO()
    configure_json_logging("DEBUG", stream=stream)

    decoy_client.post(
        "/login",
        data={"username": BAIT_USERNAME, "password": BAIT_PASSWORD},
    )

    logs = stream.getvalue()
    assert BAIT_PASSWORD not in logs
    assert BAIT_USERNAME not in logs
    assert "Authorization" not in logs
