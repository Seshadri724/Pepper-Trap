from __future__ import annotations

import hmac
from datetime import UTC, datetime

import pytest

from services.common.clock import parse_iso, to_iso
from services.common.config import ConfigError, env_bool, env_int, require_http_url
from services.common.limits import FixedWindowRateLimiter, normalize_endpoint
from services.common.security import (
    compute_hmac,
    constant_time_equals,
    load_hex_secret,
    parse_bearer,
    validate_hex_digest,
    verify_hmac,
)
from services.detector.settings import DetectorSettings


def test_iso_roundtrip_and_naive_rejection() -> None:
    value = datetime(2026, 1, 1, 12, 0, 0, 123456, tzinfo=UTC)
    assert parse_iso(to_iso(value)) == value
    with pytest.raises(ValueError):
        to_iso(datetime(2026, 1, 1, 12, 0, 0))
    with pytest.raises(ValueError):
        parse_iso("2026-01-01T12:00:00")


def test_bearer_and_constant_time_compare() -> None:
    assert parse_bearer("Bearer abc") == "abc"
    assert parse_bearer("bearer abc") == "abc"
    assert parse_bearer("Basic abc") is None
    assert parse_bearer("Bearer") is None
    assert constant_time_equals("abc", "abc")
    assert not constant_time_equals("abc", "abd")


def test_hmac_verification_and_constant_time_call(monkeypatch: pytest.MonkeyPatch) -> None:
    key = b"k" * 32
    expected = compute_hmac(key, "value")
    assert verify_hmac(key, expected, "value")
    assert not verify_hmac(key, expected, "other")
    assert not verify_hmac(key, expected, "")

    calls: list[tuple[str, str]] = []
    real = hmac.compare_digest

    def wrapper(left: str, right: str) -> bool:
        calls.append((left, right))
        return real(left, right)

    monkeypatch.setattr("services.common.security.hmac.compare_digest", wrapper)
    assert verify_hmac(key, expected, "value")
    assert calls


def test_hex_secret_validation() -> None:
    assert load_hex_secret("KEY", "aa" * 32) == b"\xaa" * 32
    with pytest.raises(ConfigError):
        load_hex_secret("KEY", "not-hex")
    with pytest.raises(ConfigError):
        load_hex_secret("KEY", "aa" * 8)
    assert validate_hex_digest("DIGEST", "bb" * 32) == "bb" * 32
    with pytest.raises(ConfigError):
        validate_hex_digest("DIGEST", "bb" * 8)


def test_rate_limiter_window_and_bounded_keys() -> None:
    now = [100.0]
    limiter = FixedWindowRateLimiter(2, 60.0, monotonic=lambda: now[0])
    assert limiter.allow("a")
    assert limiter.allow("a")
    assert not limiter.allow("a")
    now[0] = 160.1
    assert limiter.allow("a")

    bounded = FixedWindowRateLimiter(1, 60.0, max_keys=2, monotonic=lambda: now[0])
    assert bounded.allow("one")
    assert bounded.allow("two")
    assert bounded.allow("three")
    assert len(bounded._buckets) <= 2


def test_normalize_endpoint() -> None:
    assert normalize_endpoint("/v1/events", exact={"/v1/events"}) == "/v1/events"
    assert (
        normalize_endpoint(
            "/admin/files/notes.txt",
            exact={"/admin"},
            prefixes=(("/admin/files", "/admin/files/{name}"),),
        )
        == "/admin/files/{name}"
    )
    assert normalize_endpoint("/unknown", exact={"/admin"}) == "other"


def test_env_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PT_INT", "7")
    monkeypatch.setenv("PT_BOOL", "yes")
    assert env_int("PT_INT", minimum=1) == 7
    assert env_bool("PT_BOOL") is True
    with pytest.raises(ConfigError):
        env_int("PT_INT", maximum=3)
    with pytest.raises(ConfigError):
        require_http_url("URL", "http://example.test", scheme="https")


def test_detector_settings_reject_same_tokens_and_bad_ip(tmp_path) -> None:
    with pytest.raises(ConfigError):
        DetectorSettings(
            db_path=tmp_path / "db.sqlite3",
            sender_token="same-token-0123456789",
            decoy_token="same-token-0123456789",
            sender_ip="192.0.2.10",
        ).validate()
    with pytest.raises(ConfigError):
        DetectorSettings(
            db_path=tmp_path / "db.sqlite3",
            sender_token="sender-token-0123456789",
            decoy_token="decoy-token-0123456789",
            sender_ip="not-an-ip",
        ).validate()
