"""Structured JSON logging.

The service logs contain no request bodies, authorization headers or submitted
passwords.  When a log file is configured it is rotated and bounded; stdout is
used otherwise so the container runtime can apply its own rotation and the
monitoring stack can apply retention.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import IO, Any

_STANDARD_ATTRS = {
    "args",
    "asctime",
    "created",
    "exc_info",
    "exc_text",
    "filename",
    "funcName",
    "levelname",
    "levelno",
    "lineno",
    "module",
    "msecs",
    "message",
    "msg",
    "name",
    "pathname",
    "process",
    "processName",
    "relativeCreated",
    "stack_info",
    "thread",
    "threadName",
    "taskName",
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in _STANDARD_ATTRS or key.startswith("_"):
                continue
            if isinstance(value, (str, int, float, bool)) or value is None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def _handler_for(
    *,
    stream: IO[str] | None,
    log_file: Path | None,
    max_bytes: int,
    backup_count: int,
) -> logging.Handler:
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = RotatingFileHandler(
            log_file,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
    else:
        handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(JsonFormatter())
    return handler


def configure_json_logging(
    level: str = "INFO",
    *,
    stream: IO[str] | None = None,
    log_file: Path | None = None,
    max_bytes: int = 10_000_000,
    backup_count: int = 5,
    include_uvicorn: bool = False,
) -> logging.Logger:
    """Configure the ``peppertrap`` logger and return it.

    Existing handlers installed by a previous call are removed, which keeps
    tests isolated.
    """

    logger = logging.getLogger("peppertrap")
    logger.setLevel(level.upper())
    logger.propagate = False
    for handler in list(logger.handlers):
        if getattr(handler, "_peppertrap_handler", False):
            logger.removeHandler(handler)
            handler.close()

    handler = _handler_for(
        stream=stream,
        log_file=log_file,
        max_bytes=max_bytes,
        backup_count=backup_count,
    )
    handler._peppertrap_handler = True  # type: ignore[attr-defined]
    logger.addHandler(handler)

    if include_uvicorn:
        for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
            uvicorn_logger = logging.getLogger(name)
            uvicorn_logger.setLevel(level.upper())
            uvicorn_logger.propagate = False
            for existing in list(uvicorn_logger.handlers):
                if getattr(existing, "_peppertrap_handler", False):
                    uvicorn_logger.removeHandler(existing)
                    existing.close()
            uvicorn_handler = _handler_for(
                stream=stream,
                log_file=log_file,
                max_bytes=max_bytes,
                backup_count=backup_count,
            )
            uvicorn_handler._peppertrap_handler = True  # type: ignore[attr-defined]
            uvicorn_logger.addHandler(uvicorn_handler)

    return logger


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"peppertrap.{name}")
