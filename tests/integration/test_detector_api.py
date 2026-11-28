from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from services.common.clock import parse_iso
from services.detector.app import build_runtime
from services.detector.settings import DetectorSettings
from tests.conftest import make_detector_settings
from tests.support import login_event_payload, page_view_payload


def test_healthz(detector_client) -> None:
    response = detector_client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "db": "ok"}


def test_metrics_are_on_a_separate_app(detector_client, detector_runtime) -> None:
    assert detector_client.get("/metrics").status_code == 404
    with TestClient(detector_runtime.metrics_app) as metrics_client:
        response = metrics_client.get("/metrics")
        assert response.status_code == 200
        assert "text/plain" in response.headers["content-type"]
        assert "peppertrap_detector_http_requests_total" in response.text


def test_token_separation(detector_client, sender_headers, decoy_headers, clock) -> None:
    assert detector_client.post("/v1/records").status_code == 401
    assert detector_client.post("/v1/records", headers=decoy_headers).status_code == 401
    assert detector_client.post("/v1/records", headers=sender_headers).status_code == 201
    assert detector_client.post("/v1/heartbeat").status_code == 401
    assert detector_client.post("/v1/heartbeat", headers=decoy_headers).status_code == 401
    assert detector_client.post("/v1/heartbeat", headers=sender_headers).status_code == 200

    payload = login_event_payload(received_at=clock.now())
    assert (
        detector_client.post("/v1/events", json=payload, headers=sender_headers).status_code == 401
    )
    assert (
        detector_client.post("/v1/events", json=payload, headers=decoy_headers).status_code == 200
    )


def test_record_response_window(detector_client, sender_headers, clock) -> None:
    response = detector_client.post("/v1/records", headers=sender_headers)
    assert response.status_code == 201
    payload = response.json()
    created_at = parse_iso(payload["created_at"])
    expires_at = parse_iso(payload["expires_at"])
    assert created_at == clock.now()
    assert expires_at - created_at == timedelta(seconds=10)


def test_expected_login_and_misuse_over_api(
    detector_client, detector_runtime, sender_headers, decoy_headers, clock
) -> None:
    record = detector_client.post("/v1/records", headers=sender_headers).json()
    expected = login_event_payload(received_at=clock.now(), event_id="api-expected-event")
    response = detector_client.post("/v1/events", json=expected, headers=decoy_headers)
    assert response.status_code == 200
    assert response.json()["classification"] == "expected"
    assert response.json()["record_id"] == record["record_id"]

    misuse = login_event_payload(received_at=clock.now(), event_id="api-misuse-event")
    response = detector_client.post("/v1/events", json=misuse, headers=decoy_headers)
    assert response.status_code == 200
    assert response.json()["classification"] == "bait_misuse"

    metrics = detector_runtime.metrics.render().decode("utf-8")
    expected_metric = (
        'peppertrap_detector_alerts{kind="bait_misuse",severity="critical",status="active"} 1.0'
    )
    assert expected_metric in metrics


def test_alerts_api_requires_sender_token_and_returns_alerts(
    detector_client, sender_headers, decoy_headers, clock
) -> None:
    assert detector_client.get("/v1/alerts").status_code == 401
    assert detector_client.get("/v1/alerts", headers=decoy_headers).status_code == 401

    payload = login_event_payload(
        received_at=clock.now(), event_id="api-alerts-listing", username_match=False
    )
    detector_client.post("/v1/events", json=payload, headers=decoy_headers)
    response = detector_client.get(
        "/v1/alerts?kind=bait_misuse&status=active", headers=sender_headers
    )
    assert response.status_code == 200
    alerts = response.json()
    assert len(alerts) == 1
    assert alerts[0]["kind"] == "bait_misuse"
    assert alerts[0]["status"] == "active"


def test_duplicate_delivery(detector_client, detector_runtime, decoy_headers, clock) -> None:
    payload = login_event_payload(
        received_at=clock.now(),
        event_id="api-duplicate-event",
        username_match=False,
        password_match=False,
    )
    first = detector_client.post("/v1/events", json=payload, headers=decoy_headers)
    second = detector_client.post("/v1/events", json=payload, headers=decoy_headers)
    assert first.json()["duplicate"] is False
    assert second.json()["duplicate"] is True
    assert len(detector_runtime.service.list_alerts(kind="bait_misuse")) == 0


def test_page_view_does_not_consume_record(
    detector_client, sender_headers, decoy_headers, clock
) -> None:
    record = detector_client.post("/v1/records", headers=sender_headers).json()
    page_view = page_view_payload(received_at=clock.now(), event_id="api-page-view")
    response = detector_client.post("/v1/events", json=page_view, headers=decoy_headers)
    assert response.status_code == 200
    assert response.json()["classification"] is None

    login = login_event_payload(received_at=clock.now(), event_id="api-login-after-view")
    response = detector_client.post("/v1/events", json=login, headers=decoy_headers)
    assert response.json()["classification"] == "expected"
    assert response.json()["record_id"] == record["record_id"]


def test_oversized_request_is_rejected(detector_client, sender_headers, detector_settings) -> None:
    response = detector_client.post(
        "/v1/records",
        content=b"x" * (detector_settings.max_body_bytes + 1),
        headers={**sender_headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 413


def test_validation_error_does_not_echo_submitted_values(
    detector_client, decoy_headers, clock
) -> None:
    payload = login_event_payload(received_at=clock.now())
    payload["username"] = 123456789012345
    response = detector_client.post("/v1/events", json=payload, headers=decoy_headers)
    assert response.status_code == 422
    assert response.json() == {"detail": "invalid request"}
    assert "123456789012345" not in response.text

    malformed = detector_client.post(
        "/v1/events",
        content=b'{"username":"secret-value"',
        headers={**decoy_headers, "Content-Type": "application/json"},
    )
    assert malformed.status_code == 422
    assert malformed.json() == {"detail": "invalid request"}
    assert "secret-value" not in malformed.text


def test_rate_limit_is_counted(tmp_path, clock, sender_headers) -> None:
    settings = make_detector_settings(tmp_path, rate_limit_per_minute=2)
    runtime = build_runtime(settings, clock=clock)
    with TestClient(runtime.app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/healthz").status_code == 200
        assert client.get("/healthz").status_code == 429
    metrics = runtime.metrics.render().decode("utf-8")
    assert 'peppertrap_detector_rate_limited_total{scope="api"} 1.0' in metrics


def test_metrics_do_not_include_source_or_username(
    detector_client, detector_runtime, decoy_headers, clock
) -> None:
    payload = login_event_payload(
        received_at=clock.now(),
        source_ip="198.51.100.99",
        username="metric-unique-username",
        event_id="api-metric-label-event",
    )
    detector_client.post("/v1/events", json=payload, headers=decoy_headers)
    text = detector_runtime.metrics.render().decode("utf-8")
    assert "198.51.100.99" not in text
    assert "metric-unique-username" not in text


def test_heartbeat_updates_metric(detector_client, detector_runtime, sender_headers) -> None:
    response = detector_client.post("/v1/heartbeat", headers=sender_headers)
    assert response.status_code == 200
    text = detector_runtime.metrics.render().decode("utf-8")
    assert "peppertrap_detector_sender_last_heartbeat_timestamp_seconds" in text
    assert "peppertrap_detector_sender_last_heartbeat_timestamp_seconds 0.0" not in text


def test_invalid_event_kind_is_generic_422(detector_client, decoy_headers) -> None:
    response = detector_client.post(
        "/v1/events",
        json={"kind": "unknown", "event_id": "invalid-kind-event"},
        headers=decoy_headers,
    )
    assert response.status_code == 422
    assert response.json() == {"detail": "invalid request"}


def test_detector_settings_fixture_is_sane(detector_settings: DetectorSettings) -> None:
    assert detector_settings.sender_token != detector_settings.decoy_token
    assert detector_settings.enable_sweeper is False
