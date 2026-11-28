from __future__ import annotations

import threading

import uvicorn

from services.common.config import ConfigError, require_file
from services.common.logging import configure_json_logging, get_logger
from services.detector.app import build_runtime
from services.detector.settings import DetectorSettings


def main() -> None:
    try:
        settings = DetectorSettings.from_env()
        certfile = require_file("PEPPERTRAP_TLS_CERTFILE", settings.tls_certfile)
        keyfile = require_file("PEPPERTRAP_TLS_KEYFILE", settings.tls_keyfile)
    except ConfigError as exc:
        raise SystemExit(f"configuration error: {exc}") from exc

    configure_json_logging(
        settings.log_level,
        log_file=settings.log_file,
        max_bytes=settings.log_max_bytes,
        backup_count=settings.log_backup_count,
        include_uvicorn=True,
    )
    logger = get_logger("detector")
    runtime = build_runtime(settings)

    api_config = uvicorn.Config(
        runtime.app,
        host=settings.api_host,
        port=settings.api_port,
        ssl_certfile=str(certfile),
        ssl_keyfile=str(keyfile),
        log_config=None,
        access_log=False,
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

    api_server = uvicorn.Server(api_config)
    metrics_server = uvicorn.Server(metrics_config)
    metrics_thread = threading.Thread(
        target=metrics_server.run,
        name="peppertrap-detector-metrics",
        daemon=True,
    )
    metrics_thread.start()
    logger.info(
        "detector_starting",
        extra={
            "api": f"{settings.api_host}:{settings.api_port}",
            "metrics": f"{settings.metrics_host}:{settings.metrics_port}",
            "db_path": str(settings.db_path),
            "record_window_seconds": settings.record_window_seconds,
        },
    )
    try:
        api_server.run()
    finally:
        metrics_server.should_exit = True
        metrics_thread.join(timeout=10)
        logger.info("detector_stopped")


if __name__ == "__main__":
    main()
