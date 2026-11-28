from __future__ import annotations

import threading

import uvicorn

from services.common.config import ConfigError, require_file
from services.common.logging import configure_json_logging, get_logger
from services.decoy.app import build_runtime
from services.decoy.settings import DecoySettings


def main() -> None:
    try:
        settings = DecoySettings.from_env()
        if settings.delivery_enabled:
            require_file("PEPPERTRAP_DETECTOR_CA", settings.detector_ca)
    except ConfigError as exc:
        raise SystemExit(f"configuration error: {exc}") from exc

    configure_json_logging(
        settings.log_level,
        log_file=settings.log_file,
        max_bytes=settings.log_max_bytes,
        backup_count=settings.log_backup_count,
        include_uvicorn=True,
    )
    logger = get_logger("decoy")
    runtime = build_runtime(settings)

    http_config = uvicorn.Config(
        runtime.app,
        host=settings.http_host,
        port=settings.http_port,
        log_config=None,
        access_log=False,
        # Do not trust X-Forwarded-For. The decoy must see the real peer.
        proxy_headers=False,
        server_header=False,
    )
    metrics_config = uvicorn.Config(
        runtime.metrics_app,
        host=settings.metrics_host,
        port=settings.metrics_port,
        log_config=None,
        access_log=False,
        proxy_headers=False,
        server_header=False,
    )

    http_server = uvicorn.Server(http_config)
    metrics_server = uvicorn.Server(metrics_config)
    metrics_thread = threading.Thread(
        target=metrics_server.run,
        name="peppertrap-decoy-metrics",
        daemon=True,
    )
    metrics_thread.start()
    logger.info(
        "decoy_starting",
        extra={
            "http": f"{settings.http_host}:{settings.http_port}",
            "metrics": f"{settings.metrics_host}:{settings.metrics_port}",
            "queue_dir": str(settings.queue_dir),
            "delivery_enabled": settings.delivery_enabled,
        },
    )
    try:
        http_server.run()
    finally:
        metrics_server.should_exit = True
        metrics_thread.join(timeout=10)
        logger.info("decoy_stopped")


if __name__ == "__main__":
    main()
