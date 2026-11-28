from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from services.decoy.delivery import DeliveryWorker
from services.decoy.metrics import DecoyMetrics
from services.decoy.queue import DiskEventQueue
from tests.conftest import DECOY_TOKEN, make_decoy_settings


def _queue(tmp_path: Path) -> DiskEventQueue:
    return DiskEventQueue(tmp_path / "queue", max_events=100, max_bytes=100_000)


async def _deliver(worker: DeliveryWorker, client: httpx.AsyncClient) -> int:
    try:
        return await worker.deliver_once()
    finally:
        await client.aclose()


def test_delivery_is_oldest_first_and_uses_decoy_token(tmp_path: Path) -> None:
    settings = make_decoy_settings(tmp_path, delivery_enabled=True)
    queue = _queue(tmp_path)
    queue.enqueue({"event_id": "event-1", "kind": "login"})
    queue.enqueue({"event_id": "event-2", "kind": "page_view"})
    metrics = DecoyMetrics()
    seen: list[dict] = []
    auth_headers: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        auth_headers.append(request.headers["authorization"])
        return httpx.Response(200, json={"ok": True})

    async def run() -> int:
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        worker = DeliveryWorker(queue, settings, metrics, client=client)
        return await _deliver(worker, client)

    assert asyncio.run(run()) == 2
    assert [item["event_id"] for item in seen] == ["event-1", "event-2"]
    assert all(value == f"Bearer {DECOY_TOKEN}" for value in auth_headers)
    assert queue.depth == 0
    assert (
        'peppertrap_decoy_delivery_attempts_total{result="delivered"} 2.0'
        in metrics.render().decode("utf-8")
    )


def test_detector_outage_and_recovery(tmp_path: Path) -> None:
    settings = make_decoy_settings(tmp_path, delivery_enabled=True)
    queue = _queue(tmp_path)
    queue.enqueue({"event_id": "event-outage", "kind": "login"})
    metrics = DecoyMetrics()
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"ok": True})

    async def run() -> tuple[int, int]:
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        worker = DeliveryWorker(queue, settings, metrics, client=client)
        try:
            first = await worker.deliver_once()
            assert queue.depth == 1
            second = await worker.deliver_once()
            return first, second
        finally:
            await client.aclose()

    first, second = asyncio.run(run())
    assert first == 0
    assert second == 1
    assert queue.depth == 0


def test_non_retryable_detector_response_drops_event(tmp_path: Path) -> None:
    settings = make_decoy_settings(tmp_path, delivery_enabled=True)
    queue = _queue(tmp_path)
    queue.enqueue({"event_id": "event-poison", "kind": "login"})
    metrics = DecoyMetrics()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422, json={"detail": "invalid request"})

    async def run() -> int:
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        worker = DeliveryWorker(queue, settings, metrics, client=client)
        return await _deliver(worker, client)

    assert asyncio.run(run()) == 0
    assert queue.depth == 0
    assert (
        'peppertrap_decoy_delivery_dropped_total{reason="http_422"} 1.0'
        in metrics.render().decode("utf-8")
    )


def test_auth_failure_keeps_event_for_retry(tmp_path: Path) -> None:
    settings = make_decoy_settings(tmp_path, delivery_enabled=True)
    queue = _queue(tmp_path)
    queue.enqueue({"event_id": "event-auth", "kind": "login"})
    metrics = DecoyMetrics()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "unauthorized"})

    async def run() -> int:
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        worker = DeliveryWorker(queue, settings, metrics, client=client)
        return await _deliver(worker, client)

    assert asyncio.run(run()) == 0
    assert queue.depth == 1
    assert "peppertrap_decoy_delivery_failures_total 1.0" in metrics.render().decode("utf-8")


def test_redirect_is_not_followed(tmp_path: Path) -> None:
    settings = make_decoy_settings(tmp_path, delivery_enabled=True)
    queue = _queue(tmp_path)
    queue.enqueue({"event_id": "event-redirect", "kind": "login"})
    metrics = DecoyMetrics()
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(307, headers={"Location": "https://elsewhere.test/"})

    async def run() -> int:
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        worker = DeliveryWorker(queue, settings, metrics, client=client)
        return await _deliver(worker, client)

    assert asyncio.run(run()) == 0
    assert calls["count"] == 1
    assert queue.depth == 1
