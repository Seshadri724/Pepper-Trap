from __future__ import annotations

import asyncio
import contextlib
from dataclasses import asdict, dataclass
from typing import Any, Literal

from fastapi import Depends, FastAPI, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from services.common.clock import Clock, SystemClock, to_iso
from services.common.http import AccessLogMiddleware
from services.common.limits import (
    BodySizeLimitMiddleware,
    FixedWindowRateLimiter,
    RateLimitMiddleware,
    client_ip_from_scope,
    normalize_endpoint,
)
from services.common.logging import get_logger
from services.common.security import bearer_auth
from services.detector.db import DetectorStore
from services.detector.metrics import DetectorMetrics
from services.detector.models import (
    EventData,
    EventIn,
    EventResponse,
    HeartbeatResponse,
    RecordResponse,
)
from services.detector.service import DetectorService
from services.detector.settings import DetectorSettings

logger = get_logger("detector")

_API_PATHS = ("/v1/records", "/v1/heartbeat", "/v1/events", "/v1/alerts", "/healthz")


def _normalize(path: str) -> str:
    return normalize_endpoint(path, exact=_API_PATHS)


@dataclass
class DetectorRuntime:
    settings: DetectorSettings
    store: DetectorStore
    metrics: DetectorMetrics
    service: DetectorService
    clock: Clock
    app: FastAPI
    metrics_app: FastAPI


def build_runtime(
    settings: DetectorSettings,
    *,
    clock: Clock | None = None,
    metrics: DetectorMetrics | None = None,
    store: DetectorStore | None = None,
) -> DetectorRuntime:
    clock = clock or SystemClock()
    metrics = metrics or DetectorMetrics()
    store = store or DetectorStore(settings.db_path)
    service = DetectorService(settings, store, clock, metrics)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        service.initialize()
        task: asyncio.Task[None] | None = None
        if settings.enable_sweeper:
            task = asyncio.create_task(_sweep_loop(), name="bait-missing-sweeper")
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    async def _sweep_loop() -> None:
        while True:
            try:
                service.sweep_missing()
            except Exception:
                logger.exception("missing_bait_sweep_failed")
            await asyncio.sleep(settings.sweep_interval_seconds)

    app = FastAPI(
        title="PepperTrap Detector",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    metrics_app = FastAPI(
        title="PepperTrap Detector Metrics",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    runtime = DetectorRuntime(
        settings=settings,
        store=store,
        metrics=metrics,
        service=service,
        clock=clock,
        app=app,
        metrics_app=metrics_app,
    )
    app.state.runtime = runtime
    metrics_app.state.runtime = runtime

    sender_auth = Depends(bearer_auth(settings.sender_token))
    decoy_auth = Depends(bearer_auth(settings.decoy_token))

    @app.post(
        "/v1/records",
        response_model=RecordResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[sender_auth],
    )
    async def create_record() -> RecordResponse:
        record = service.create_record()
        return RecordResponse(**service.record_response(record))

    @app.post(
        "/v1/heartbeat",
        response_model=HeartbeatResponse,
        dependencies=[sender_auth],
    )
    async def heartbeat(request: Request) -> HeartbeatResponse:
        source_ip = _request_client_ip(request)
        received_at = service.heartbeat(source_ip)
        return HeartbeatResponse(received_at=to_iso(received_at))

    @app.post(
        "/v1/events",
        response_model=EventResponse,
        dependencies=[decoy_auth],
    )
    async def receive_event(event: EventIn) -> EventResponse:
        result = service.process_event(EventData.from_input(event))
        return EventResponse(
            event_id=result.event_id,
            duplicate=result.duplicate,
            classification=result.classification,
            record_id=result.record_id,
        )

    @app.get(
        "/v1/alerts",
        dependencies=[sender_auth],
    )
    async def list_alerts(
        status_filter: Literal["active", "acknowledged", "cleared"] | None = Query(
            default=None, alias="status"
        ),
        kind: Literal["bait_misuse", "bait_missing"] | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> list[dict[str, Any]]:
        """Read-only alert listing for operators and the local demo.

        The sender token is used because it is the operator credential in v1.
        Alert payloads never contain submitted passwords.
        """

        alerts = service.list_alerts(status=status_filter, kind=kind, limit=limit)
        return [asdict(alert) for alert in alerts]

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        ok, payload = service.health()
        return JSONResponse(
            status_code=status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, __: RequestValidationError) -> JSONResponse:
        # Never echo submitted values back in a validation error.
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": "invalid request"},
        )

    limiter = FixedWindowRateLimiter(settings.rate_limit_per_minute)
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_body_bytes,
    )
    app.add_middleware(
        RateLimitMiddleware,
        default_limiter=limiter,
        default_scope="api",
        on_limited=metrics.observe_rate_limited,
    )
    app.add_middleware(
        AccessLogMiddleware,
        logger=logger,
        normalize=_normalize,
        on_request=metrics.observe_request,
    )

    @metrics_app.get("/metrics")
    async def metrics_endpoint() -> Response:
        return Response(content=metrics.render(), media_type=metrics.content_type)

    @metrics_app.get("/healthz")
    async def metrics_healthz() -> JSONResponse:
        ok, payload = service.health()
        return JSONResponse(
            status_code=status.HTTP_200_OK if ok else status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload,
        )

    return runtime


def _request_client_ip(request: Request) -> str:
    return client_ip_from_scope(request.scope)


def create_app(settings: DetectorSettings) -> FastAPI:
    return build_runtime(settings).app


def create_metrics_app(runtime: DetectorRuntime) -> FastAPI:
    return runtime.metrics_app


__all__ = [
    "DetectorRuntime",
    "build_runtime",
    "create_app",
    "create_metrics_app",
]
