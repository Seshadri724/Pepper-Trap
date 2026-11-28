from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from services.common.clock import MutableClock
from services.common.security import compute_hmac
from services.decoy.app import build_runtime as build_decoy_runtime
from services.decoy.settings import DecoySettings
from services.detector.app import build_runtime as build_detector_runtime
from services.detector.settings import DetectorSettings
from services.sender.settings import SenderSettings
from tests.support import TlsPaths, generate_tls

SENDER_TOKEN = "sender-token-0123456789abcdef"
DECOY_TOKEN = "decoy-token-0123456789abcdef"
SENDER_IP = "192.0.2.10"
BAIT_USERNAME = "pepper-admin"
BAIT_PASSWORD = "pepper-pass"


def make_detector_settings(tmp_path: Path, **overrides: object) -> DetectorSettings:
    values: dict[str, object] = {
        "db_path": tmp_path / "detector.sqlite3",
        "sender_token": SENDER_TOKEN,
        "decoy_token": DECOY_TOKEN,
        "sender_ip": SENDER_IP,
        "enable_sweeper": False,
    }
    values.update(overrides)
    return DetectorSettings(**values)  # type: ignore[arg-type]


def make_decoy_settings(tmp_path: Path, **overrides: object) -> DecoySettings:
    username_key = b"u" * 32
    password_key = b"p" * 32
    values: dict[str, object] = {
        "detector_url": "https://detector.test:8443",
        "decoy_token": DECOY_TOKEN,
        "detector_ca": tmp_path / "ca.pem",
        "username_hmac_key": username_key,
        "password_hmac_key": password_key,
        "expected_username_hmac": compute_hmac(username_key, BAIT_USERNAME),
        "expected_password_hmac": compute_hmac(password_key, BAIT_PASSWORD),
        "queue_dir": tmp_path / "decoy-queue",
        "delivery_enabled": False,
    }
    values.update(overrides)
    return DecoySettings(**values)  # type: ignore[arg-type]


def make_sender_settings(tmp_path: Path, **overrides: object) -> SenderSettings:
    values: dict[str, object] = {
        "detector_url": "https://detector.test:8443",
        "decoy_url": "http://decoy.test:8080",
        "sender_token": SENDER_TOKEN,
        "detector_ca": tmp_path / "ca.pem",
        "bait_username": BAIT_USERNAME,
        "bait_password": BAIT_PASSWORD,
        "send_interval_min_seconds": 0.01,
        "send_interval_max_seconds": 0.02,
        "heartbeat_interval_seconds": 0.01,
        "random_seed": 7,
    }
    values.update(overrides)
    return SenderSettings(**values)  # type: ignore[arg-type]


@pytest.fixture
def clock() -> MutableClock:
    return MutableClock(datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC))


@pytest.fixture
def detector_settings(tmp_path: Path) -> DetectorSettings:
    return make_detector_settings(tmp_path)


@pytest.fixture
def detector_runtime(detector_settings: DetectorSettings, clock: MutableClock):
    return build_detector_runtime(detector_settings, clock=clock)


@pytest.fixture
def detector_client(detector_runtime):
    with TestClient(detector_runtime.app) as client:
        yield client


@pytest.fixture
def sender_headers(detector_settings: DetectorSettings) -> dict[str, str]:
    return {"Authorization": f"Bearer {detector_settings.sender_token}"}


@pytest.fixture
def decoy_headers(detector_settings: DetectorSettings) -> dict[str, str]:
    return {"Authorization": f"Bearer {detector_settings.decoy_token}"}


@pytest.fixture
def decoy_settings(tmp_path: Path) -> DecoySettings:
    return make_decoy_settings(tmp_path)


@pytest.fixture
def decoy_runtime(decoy_settings: DecoySettings, clock: MutableClock):
    return build_decoy_runtime(decoy_settings, clock=clock)


@pytest.fixture
def decoy_client(decoy_runtime):
    with TestClient(
        decoy_runtime.app,
        client=(SENDER_IP, 40000),
        follow_redirects=False,
    ) as client:
        yield client


@pytest.fixture
def sender_settings(tmp_path: Path) -> SenderSettings:
    return make_sender_settings(tmp_path)


@pytest.fixture
def tls_paths(tmp_path: Path) -> TlsPaths:
    return generate_tls(tmp_path / "tls")
