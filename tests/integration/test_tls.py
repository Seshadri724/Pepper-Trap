from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from services.common.http import ssl_context_for_ca
from services.decoy.app import build_runtime as build_decoy_runtime
from services.detector.app import build_runtime as build_detector_runtime
from tests.conftest import (
    BAIT_PASSWORD,
    BAIT_USERNAME,
    SENDER_IP,
    make_decoy_settings,
    make_detector_settings,
)
from tests.support import generate_tls, run_server


def test_detector_api_requires_trusted_tls(tmp_path: Path, clock) -> None:
    tls = generate_tls(tmp_path / "tls")
    settings = make_detector_settings(tmp_path)
    runtime = build_detector_runtime(settings, clock=clock)

    with run_server(runtime.app, tls=tls) as url:
        with httpx.Client(verify=ssl_context_for_ca(tls.ca), follow_redirects=False) as client:
            response = client.post(
                f"{url}/v1/records",
                headers={"Authorization": f"Bearer {settings.sender_token}"},
                json={},
            )
            assert response.status_code == 201

        # A client that does not trust the test CA must reject the server
        # certificate.  ``verify=False`` deliberately disables verification,
        # so it cannot demonstrate trust; a wrong CA can.
        other = generate_tls(tmp_path / "other-tls")
        with (
            httpx.Client(verify=ssl_context_for_ca(other.ca), follow_redirects=False) as client,
            pytest.raises(httpx.HTTPError),
        ):
            client.post(
                f"{url}/v1/records",
                headers={"Authorization": f"Bearer {settings.sender_token}"},
                json={},
            )


def test_detector_ignores_forwarded_for_for_heartbeat(tmp_path: Path, clock) -> None:
    tls = generate_tls(tmp_path / "tls")
    settings = make_detector_settings(tmp_path)
    runtime = build_detector_runtime(settings, clock=clock)

    with (
        run_server(runtime.app, tls=tls) as url,
        httpx.Client(verify=ssl_context_for_ca(tls.ca), follow_redirects=False) as client,
    ):
        response = client.post(
            f"{url}/v1/heartbeat",
            headers={
                "Authorization": f"Bearer {settings.sender_token}",
                "X-Forwarded-For": "198.51.100.200",
            },
            json={},
        )
        assert response.status_code == 200
    heartbeat = runtime.store.get_heartbeat()
    assert heartbeat is not None
    assert heartbeat["source_ip"] == "127.0.0.1"


def test_decoy_uses_connection_address_not_forwarded_for(tmp_path: Path, clock) -> None:
    settings = make_decoy_settings(tmp_path)
    runtime = build_decoy_runtime(settings, clock=clock)
    with (
        run_server(runtime.app) as url,
        httpx.Client(follow_redirects=False) as client,
    ):
        response = client.post(
            f"{url}/login",
            data={"username": BAIT_USERNAME, "password": BAIT_PASSWORD},
            headers={"X-Forwarded-For": "198.51.100.200"},
        )
        assert response.status_code == 303
    item = runtime.queue.oldest()
    assert item is not None
    assert item.event["source_ip"] == "127.0.0.1"
    assert item.event["source_ip"] != SENDER_IP
