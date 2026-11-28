from __future__ import annotations

import asyncio
import contextlib
import logging

import httpx

from services.common.http import build_async_client, require_ca_file
from services.common.logging import get_logger
from services.decoy.metrics import DecoyMetrics
from services.decoy.queue import DiskEventQueue
from services.decoy.settings import DecoySettings


class DeliveryWorker:
    def __init__(
        self,
        queue: DiskEventQueue,
        settings: DecoySettings,
        metrics: DecoyMetrics,
        *,
        client: httpx.AsyncClient | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.queue = queue
        self.settings = settings
        self.metrics = metrics
        self._client = client
        self._owns_client = client is None
        self.logger = logger or get_logger("decoy.delivery")
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        self._lock = asyncio.Lock()
        self._failures = 0

    async def start(self) -> None:
        if not self.settings.delivery_enabled:
            return
        if self._client is None:
            ca = require_ca_file("PEPPERTRAP_DETECTOR_CA", self.settings.detector_ca)
            self._client = build_async_client(
                verify=str(ca),
                timeout_seconds=self.settings.delivery_timeout_seconds,
            )
            self._owns_client = True
        self.metrics.sync_queue(self.queue)
        self._task = asyncio.create_task(self._loop(), name="decoy-delivery")

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def deliver_once(self) -> int:
        async with self._lock:
            if self._client is None:
                raise RuntimeError("delivery client is not configured")
            delivered = 0
            while True:
                item = self.queue.oldest()
                if item is None:
                    break
                try:
                    response = await self._client.post(
                        f"{self.settings.detector_url}/v1/events",
                        json=item.event,
                        headers={"Authorization": f"Bearer {self.settings.decoy_token}"},
                    )
                except httpx.HTTPError as exc:
                    self._failures += 1
                    self.metrics.delivery_failures.inc()
                    self.metrics.delivery_attempts.labels(result="retry").inc()
                    self.metrics.sync_queue(self.queue)
                    self.logger.warning(
                        "event_delivery_failed",
                        extra={
                            "event_id": item.event.get("event_id"),
                            "reason": type(exc).__name__,
                        },
                    )
                    break

                status_code = response.status_code
                if 200 <= status_code < 300:
                    self.queue.ack(item.path)
                    delivered += 1
                    self._failures = 0
                    self.metrics.delivery_attempts.labels(result="delivered").inc()
                elif status_code in {401, 403, 408, 425, 429} or 500 <= status_code < 600:
                    # Authentication/authorization problems and transient
                    # statuses are retried: an expired or rotated token must
                    # not silently destroy queued evidence.
                    self._failures += 1
                    self.metrics.delivery_failures.inc()
                    self.metrics.delivery_attempts.labels(result="retry").inc()
                    self.logger.warning(
                        "event_delivery_retry",
                        extra={
                            "event_id": item.event.get("event_id"),
                            "status": status_code,
                        },
                    )
                    break
                elif 400 <= status_code < 500:
                    self.queue.discard(item.path)
                    self.metrics.delivery_attempts.labels(result="dropped").inc()
                    self.metrics.delivery_dropped.labels(reason=f"http_{status_code}").inc()
                    self.logger.error(
                        "event_delivery_dropped",
                        extra={
                            "event_id": item.event.get("event_id"),
                            "status": status_code,
                        },
                    )
                else:
                    self._failures += 1
                    self.metrics.delivery_failures.inc()
                    self.metrics.delivery_attempts.labels(result="retry").inc()
                    self.logger.warning(
                        "event_delivery_unexpected_status",
                        extra={
                            "event_id": item.event.get("event_id"),
                            "status": status_code,
                        },
                    )
                    break
                self.metrics.sync_queue(self.queue)
            self.metrics.sync_queue(self.queue)
            return delivered

    async def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                await self.deliver_once()
            except Exception:
                self.logger.exception("event_delivery_loop_failed")
            delay = self.settings.delivery_interval_seconds
            if self._failures:
                delay = min(delay * (2 ** min(self._failures, 4)), 60.0)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stop.wait(), timeout=delay)
