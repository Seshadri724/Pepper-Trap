from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass

from services.common.logging import get_logger
from services.sender.client import SenderClient
from services.sender.settings import SenderSettings

logger = get_logger("sender.worker")


@dataclass(frozen=True)
class CycleResult:
    registered: bool
    sent: bool
    record_id: str | None = None


class SenderWorker:
    def __init__(
        self,
        client: SenderClient,
        settings: SenderSettings,
        *,
        rng: random.Random | None = None,
    ) -> None:
        self.client = client
        self.settings = settings
        self.rng = rng or random.Random(settings.random_seed)

    def next_delay(self) -> float:
        return self.rng.uniform(
            self.settings.send_interval_min_seconds,
            self.settings.send_interval_max_seconds,
        )

    async def run_cycle(self) -> CycleResult:
        record = await self.client.register()
        if record is None:
            # Registration failure means no bait is sent under this cycle.
            return CycleResult(registered=False, sent=False)
        sent = await self.client.send_bait(record)
        return CycleResult(registered=True, sent=sent, record_id=record.record_id)

    async def send_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            delay = self.next_delay()
            logger.info("send_wait", extra={"seconds": round(delay, 3)})
            if await _wait_or_stop(stop, delay):
                return
            try:
                await self.run_cycle()
            except Exception:
                logger.exception("send_cycle_failed")

    async def heartbeat_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await self.client.heartbeat()
            except Exception:
                logger.exception("heartbeat_cycle_failed")
            if await _wait_or_stop(stop, self.settings.heartbeat_interval_seconds):
                return

    async def run(self, stop: asyncio.Event) -> None:
        await asyncio.gather(
            self.heartbeat_loop(stop),
            self.send_loop(stop),
        )


async def _wait_or_stop(stop: asyncio.Event, seconds: float) -> bool:
    if seconds <= 0:
        return stop.is_set()
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
        return True
    except TimeoutError:
        return False
