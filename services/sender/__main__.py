from __future__ import annotations

import asyncio
import contextlib
import signal

from services.common.clock import SystemClock
from services.common.config import ConfigError, require_file
from services.common.logging import configure_json_logging, get_logger
from services.sender.client import SenderClient
from services.sender.settings import SenderSettings
from services.sender.worker import SenderWorker


async def _run(settings: SenderSettings) -> None:
    logger = get_logger("sender")
    clock = SystemClock()
    client = SenderClient(settings, clock)
    worker = SenderWorker(client, settings)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    def request_stop() -> None:
        loop.call_soon_threadsafe(stop.set)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, request_stop)
        except (NotImplementedError, RuntimeError):
            with contextlib.suppress(ValueError, OSError):
                signal.signal(sig, lambda *_: request_stop())

    logger.info(
        "sender_starting",
        extra={
            "detector_url": settings.detector_url,
            "decoy_url": settings.decoy_url,
            "send_interval_min_seconds": settings.send_interval_min_seconds,
            "send_interval_max_seconds": settings.send_interval_max_seconds,
            "heartbeat_interval_seconds": settings.heartbeat_interval_seconds,
        },
    )
    try:
        await worker.run(stop)
    finally:
        await client.aclose()
        logger.info("sender_stopped")


def main() -> None:
    try:
        settings = SenderSettings.from_env()
        require_file("PEPPERTRAP_DETECTOR_CA", settings.detector_ca)
    except ConfigError as exc:
        raise SystemExit(f"configuration error: {exc}") from exc

    configure_json_logging(
        settings.log_level,
        log_file=settings.log_file,
        max_bytes=settings.log_max_bytes,
        backup_count=settings.log_backup_count,
    )
    asyncio.run(_run(settings))


if __name__ == "__main__":
    main()
