from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from services.decoy.app import COOKIE_NAME, build_runtime
from tests.conftest import (
    BAIT_PASSWORD,
    BAIT_USERNAME,
    SENDER_IP,
    make_decoy_settings,
)


def _queue_events(runtime) -> list[dict]:
    files = sorted(Path(runtime.queue.directory).glob("*.json"))
    return [json.loads(path.read_text(encoding="utf-8")) for path in files]


def test_login_page(decoy_client) -> None:
    response = decoy_client.get("/")
    assert response.status_code == 200
    assert "Sign in" in response.text
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in response.headers["content-security-policy"]


def test_valid_login_opens_admin_and_links_page_view(decoy_client, decoy_runtime) -> None:
    response = decoy_client.post(
        "/login",
        data={"username": BAIT_USERNAME, "password": BAIT_PASSWORD},
        headers={"X-Forwarded-For": "198.51.100.50"},
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/admin"
    assert COOKIE_NAME in response.headers["set-cookie"]
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "samesite=lax" in response.headers["set-cookie"].lower()

    events = _queue_events(decoy_runtime)
    assert len(events) == 1
    login_event = events[0]
    assert login_event["kind"] == "login"
    assert login_event["username_match"] is True
    assert login_event["password_match"] is True
    assert login_event["source_ip"] == SENDER_IP
    assert login_event["username"] == BAIT_USERNAME
    assert "password" not in login_event

    session_id = login_event["session_id"]
    admin = decoy_client.get("/admin")
    assert admin.status_code == 200
    assert "Administration" in admin.text

    events = _queue_events(decoy_runtime)
    assert len(events) == 2
    page_view = events[1]
    assert page_view["kind"] == "page_view"
    assert page_view["session_id"] == session_id
    assert page_view["path"] == "/admin"


def test_invalid_login_and_no_password_storage(decoy_client, decoy_runtime) -> None:
    response = decoy_client.post(
        "/login",
        data={"username": BAIT_USERNAME, "password": "wrong-password"},
    )
    assert response.status_code == 401
    assert COOKIE_NAME not in response.headers.get("set-cookie", "")

    events = _queue_events(decoy_runtime)
    assert len(events) == 1
    event = events[0]
    assert event["username_match"] is True
    assert event["password_match"] is False
    assert event["username"] == BAIT_USERNAME
    assert "password" not in event

    for path in Path(decoy_runtime.queue.directory).glob("*.json"):
        content = path.read_text(encoding="utf-8")
        assert BAIT_PASSWORD not in content
        assert "wrong-password" not in content


def test_username_only_and_password_only(decoy_client, decoy_runtime) -> None:
    decoy_client.post("/login", data={"username": BAIT_USERNAME, "password": "nope"})
    decoy_client.post("/login", data={"username": "nope", "password": BAIT_PASSWORD})
    events = _queue_events(decoy_runtime)
    assert events[0]["username_match"] is True
    assert events[0]["password_match"] is False
    assert events[1]["username_match"] is False
    assert events[1]["password_match"] is True
    assert events[1]["username"] is None


def test_no_reflection_of_submitted_input(decoy_client, decoy_runtime) -> None:
    payload = "<script>alert(1)</script>"
    response = decoy_client.post("/login", data={"username": payload, "password": "x"})
    assert response.status_code == 401
    assert "<script>alert(1)</script>" not in response.text
    event = _queue_events(decoy_runtime)[0]
    assert event["username"] is None


def test_oversized_fields_are_not_compared_or_stored(decoy_client, decoy_runtime) -> None:
    response = decoy_client.post(
        "/login",
        data={"username": "u" * 300, "password": "p" * 300},
    )
    assert response.status_code == 401
    event = _queue_events(decoy_runtime)[0]
    assert event["username_match"] is False
    assert event["password_match"] is False
    assert event["username"] is None


def test_oversized_body_is_rejected(decoy_client, decoy_settings) -> None:
    response = decoy_client.post(
        "/login",
        content=b"x" * (decoy_settings.max_body_bytes + 1),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 413


def test_admin_requires_session(decoy_client, decoy_runtime) -> None:
    response = decoy_client.get("/admin")
    assert response.status_code == 401
    assert _queue_events(decoy_runtime) == []


def test_unknown_file_is_404_without_page_view(decoy_client, decoy_runtime) -> None:
    decoy_client.post("/login", data={"username": BAIT_USERNAME, "password": BAIT_PASSWORD})
    before = len(_queue_events(decoy_runtime))
    response = decoy_client.get("/admin/files/does-not-exist.txt")
    assert response.status_code == 404
    assert len(_queue_events(decoy_runtime)) == before


def test_session_expiry(decoy_client, decoy_settings, clock) -> None:
    decoy_client.post("/login", data={"username": BAIT_USERNAME, "password": BAIT_PASSWORD})
    assert decoy_client.get("/admin").status_code == 200
    clock.advance(decoy_settings.session_ttl_seconds + 1)
    assert decoy_client.get("/admin").status_code == 401


def test_login_rate_limit_is_counted(tmp_path, clock) -> None:
    settings = make_decoy_settings(tmp_path, login_rate_limit_per_minute=2)
    runtime = build_runtime(settings, clock=clock)
    with TestClient(runtime.app, client=(SENDER_IP, 40000)) as client:
        assert client.post("/login", data={"username": "a", "password": "b"}).status_code == 401
        assert client.post("/login", data={"username": "a", "password": "b"}).status_code == 401
        assert client.post("/login", data={"username": "a", "password": "b"}).status_code == 429
    text = runtime.metrics.render().decode("utf-8")
    assert 'peppertrap_decoy_rate_limited_total{scope="login"} 1.0' in text


def test_decoy_metrics_endpoint(decoy_client, decoy_runtime) -> None:
    decoy_client.post("/login", data={"username": BAIT_USERNAME, "password": BAIT_PASSWORD})
    with TestClient(decoy_runtime.metrics_app) as metrics_client:
        response = metrics_client.get("/metrics")
    assert response.status_code == 200
    assert "peppertrap_decoy_queue_depth 1.0" in response.text
    assert 'peppertrap_decoy_logins_total{result="valid"} 1.0' in response.text


def test_healthz(decoy_client) -> None:
    response = decoy_client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
