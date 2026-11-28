from __future__ import annotations

import asyncio
import io
import json
import random
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import httpx
import pytest

from services.common.clock import MutableClock, to_iso
from services.common.config import ConfigError
from services.common.logging import configure_json_logging
from services.detector.app import build_runtime
from services.sender.client import SenderClient
from services.sender.worker import SenderWorker
from tests.conftest import (
    BAIT_PASSWORD,
    BAIT_USERNAME,
    SENDER_TOKEN,
    make_detector_settings,
    make_sender_settings,
)
from tests.support import generate_tls, run_server


def _record_response(clock: MutableClock) -> httpx.Response:
    now = clock.now()
    return httpx.Response(
        201,
        json={
            "record_id": "record-for-sender-test",
            "created_at": to_iso(now),
            "expires_at": to_iso(now + timedelta(seconds=10)),
        },
    )


def _run(coro):
    return asyncio.run(coro)


def test_registration_failure_sends_no_bait(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(tmp_path)
    decoy_calls = {"count": 0}

    def detector_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    def decoy_handler(request: httpx.Request) -> httpx.Response:
        decoy_calls["count"] += 1
        return httpx.Response(303)

    async def run():
        detector = httpx.AsyncClient(transport=httpx.MockTransport(detector_handler))
        decoy = httpx.AsyncClient(transport=httpx.MockTransport(decoy_handler))
        client = SenderClient(settings, clock, detector_client=detector, decoy_client=decoy)
        worker = SenderWorker(client, settings)
        try:
            return await worker.run_cycle()
        finally:
            await detector.aclose()
            await decoy.aclose()

    result = _run(run())
    assert result.registered is False
    assert result.sent is False
    assert decoy_calls["count"] == 0


def test_registration_network_error_sends_no_bait(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(tmp_path)
    decoy_calls = {"count": 0}

    def detector_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("detector down", request=request)

    def decoy_handler(request: httpx.Request) -> httpx.Response:
        decoy_calls["count"] += 1
        return httpx.Response(200)

    async def run():
        detector = httpx.AsyncClient(transport=httpx.MockTransport(detector_handler))
        decoy = httpx.AsyncClient(transport=httpx.MockTransport(decoy_handler))
        client = SenderClient(settings, clock, detector_client=detector, decoy_client=decoy)
        worker = SenderWorker(client, settings)
        try:
            return await worker.run_cycle()
        finally:
            await detector.aclose()
            await decoy.aclose()

    result = _run(run())
    assert result.registered is False
    assert decoy_calls["count"] == 0


def test_success_sends_once_without_following_redirect(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(tmp_path)
    decoy_requests: list[httpx.Request] = []

    def detector_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {SENDER_TOKEN}"
        return _record_response(clock)

    def decoy_handler(request: httpx.Request) -> httpx.Response:
        decoy_requests.append(request)
        return httpx.Response(303, headers={"Location": "/admin"})

    async def run():
        detector = httpx.AsyncClient(transport=httpx.MockTransport(detector_handler))
        decoy = httpx.AsyncClient(transport=httpx.MockTransport(decoy_handler))
        client = SenderClient(settings, clock, detector_client=detector, decoy_client=decoy)
        worker = SenderWorker(client, settings)
        try:
            return await worker.run_cycle()
        finally:
            await detector.aclose()
            await decoy.aclose()

    result = _run(run())
    assert result.registered is True
    assert result.sent is True
    assert result.record_id == "record-for-sender-test"
    assert len(decoy_requests) == 1
    content = decoy_requests[0].content
    assert BAIT_USERNAME.encode() in content
    assert BAIT_PASSWORD.encode() in content


def test_bait_failure_is_not_retried(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(tmp_path)
    decoy_calls = {"count": 0}

    def detector_handler(request: httpx.Request) -> httpx.Response:
        return _record_response(clock)

    def decoy_handler(request: httpx.Request) -> httpx.Response:
        decoy_calls["count"] += 1
        return httpx.Response(500)

    async def run():
        detector = httpx.AsyncClient(transport=httpx.MockTransport(detector_handler))
        decoy = httpx.AsyncClient(transport=httpx.MockTransport(decoy_handler))
        client = SenderClient(settings, clock, detector_client=detector, decoy_client=decoy)
        worker = SenderWorker(client, settings)
        try:
            return await worker.run_cycle()
        finally:
            await detector.aclose()
            await decoy.aclose()

    result = _run(run())
    assert result.registered is True
    assert result.sent is False
    assert decoy_calls["count"] == 1


def test_heartbeat_uses_sender_token(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(tmp_path)
    requests: list[httpx.Request] = []

    def detector_handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"received_at": to_iso(clock.now())})

    async def run():
        detector = httpx.AsyncClient(transport=httpx.MockTransport(detector_handler))
        client = SenderClient(settings, clock, detector_client=detector)
        try:
            return await client.heartbeat()
        finally:
            await detector.aclose()

    assert _run(run()) is True
    assert len(requests) == 1
    assert requests[0].url.path == "/v1/heartbeat"
    assert requests[0].headers["authorization"] == f"Bearer {SENDER_TOKEN}"
    body = json.loads(requests[0].content)
    assert "sent_at" in body
    assert BAIT_PASSWORD not in requests[0].content.decode("utf-8")


def test_random_interval_is_bounded(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(
        tmp_path, send_interval_min_seconds=10.0, send_interval_max_seconds=20.0
    )
    worker = SenderWorker(object(), settings, rng=random.Random(3))  # type: ignore[arg-type]
    delays = [worker.next_delay() for _ in range(30)]
    assert all(10.0 <= delay <= 20.0 for delay in delays)
    assert len(set(delays)) > 1


def test_sender_verifies_detector_tls(tmp_path: Path, clock: MutableClock) -> None:
    tls = generate_tls(tmp_path / "tls")
    detector_settings = make_detector_settings(tmp_path, enable_sweeper=False)
    runtime = build_runtime(detector_settings, clock=clock)

    with run_server(runtime.app, tls=tls) as url:
        settings = make_sender_settings(tmp_path, detector_url=url, detector_ca=tls.ca)

        async def run_good():
            client = SenderClient(settings, clock)
            try:
                return await client.register()
            finally:
                await client.aclose()

        record = _run(run_good())
        assert record is not None
        assert runtime.store.get_record(record.record_id) is not None

        other_tls = generate_tls(tmp_path / "other-tls")
        bad_settings = replace(settings, detector_ca=other_tls.ca)

        async def run_bad():
            client = SenderClient(bad_settings, clock)
            try:
                return await client.register()
            finally:
                await client.aclose()

        assert _run(run_bad()) is None


def test_sender_requires_ca_configuration(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(tmp_path, detector_ca=tmp_path / "missing.pem")
    with pytest.raises(ConfigError):
        SenderClient(settings, clock)


def test_sender_logs_do_not_contain_secrets(tmp_path: Path, clock: MutableClock) -> None:
    settings = make_sender_settings(tmp_path)
    stream = io.StringIO()
    configure_json_logging("INFO", stream=stream)

    def detector_handler(request: httpx.Request) -> httpx.Response:
        return _record_response(clock)

    def decoy_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(303)

    async def run():
        detector = httpx.AsyncClient(transport=httpx.MockTransport(detector_handler))
        decoy = httpx.AsyncClient(transport=httpx.MockTransport(decoy_handler))
        client = SenderClient(settings, clock, detector_client=detector, decoy_client=decoy)
        worker = SenderWorker(client, settings)
        try:
            return await worker.run_cycle()
        finally:
            await detector.aclose()
            await decoy.aclose()

    assert _run(run()).sent is True
    logs = stream.getvalue()
    assert SENDER_TOKEN not in logs
    assert BAIT_PASSWORD not in logs
    assert "Authorization" not in logs
