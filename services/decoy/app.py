from __future__ import annotations

import contextlib
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from services.common.clock import Clock, SystemClock, to_iso
from services.common.http import (
    AccessLogMiddleware,
    SecurityHeadersMiddleware,
)
from services.common.limits import (
    BodySizeLimitMiddleware,
    FixedWindowRateLimiter,
    RateLimitMiddleware,
    client_ip_from_scope,
    normalize_endpoint,
)
from services.common.logging import get_logger
from services.common.security import new_session_id, verify_hmac
from services.decoy.delivery import DeliveryWorker
from services.decoy.metrics import DecoyMetrics
from services.decoy.pages import FILES, admin_page, file_page, login_page
from services.decoy.queue import DiskEventQueue
from services.decoy.sessions import SessionStore
from services.decoy.settings import DecoySettings

logger = get_logger("decoy")

COOKIE_NAME = "peppertrap_session"
_MAX_FIELD_LENGTH = 256


def _normalize(path: str) -> str:
    return normalize_endpoint(
        path,
        exact=("/", "/login", "/admin", "/healthz", "/favicon.ico"),
        prefixes=(("/admin/files", "/admin/files/{name}"),),
    )


@dataclass
class DecoyRuntime:
    settings: DecoySettings
    clock: Clock
    metrics: DecoyMetrics
    queue: DiskEventQueue
    sessions: SessionStore
    delivery: DeliveryWorker
    app: FastAPI
    metrics_app: FastAPI


def build_runtime(
    settings: DecoySettings,
    *,
    clock: Clock | None = None,
    metrics: DecoyMetrics | None = None,
    queue: DiskEventQueue | None = None,
    delivery_client: Any | None = None,
) -> DecoyRuntime:
    clock = clock or SystemClock()
    metrics = metrics or DecoyMetrics()
    queue = queue or DiskEventQueue(
        settings.queue_dir,
        max_events=settings.queue_max_events,
        max_bytes=settings.queue_max_bytes,
    )
    sessions = SessionStore(
        ttl_seconds=settings.session_ttl_seconds,
        max_sessions=settings.session_max,
        clock=clock,
    )
    delivery = DeliveryWorker(
        queue,
        settings,
        metrics,
        client=delivery_client,
        logger=get_logger("decoy.delivery"),
    )

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        metrics.sync_queue(queue)
        await delivery.start()
        try:
            yield
        finally:
            await delivery.stop()

    app = FastAPI(
        title="PepperTrap Decoy",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    metrics_app = FastAPI(
        title="PepperTrap Decoy Metrics",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    runtime = DecoyRuntime(
        settings=settings,
        clock=clock,
        metrics=metrics,
        queue=queue,
        sessions=sessions,
        delivery=delivery,
        app=app,
        metrics_app=metrics_app,
    )
    app.state.runtime = runtime
    metrics_app.state.runtime = runtime

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse(login_page())

    @app.post("/login", response_class=HTMLResponse)
    async def login(request: Request) -> Response:
        received_at = clock.now()
        source_ip = _source_ip(request)
        form = await request.form()
        raw_username = form.get("username")
        raw_password = form.get("password")
        username = raw_username if isinstance(raw_username, str) else ""
        password = raw_password if isinstance(raw_password, str) else ""

        oversized = len(username) > _MAX_FIELD_LENGTH or len(password) > _MAX_FIELD_LENGTH
        if oversized:
            username_match = False
            password_match = False
            username = ""
        else:
            username_match = verify_hmac(
                settings.username_hmac_key,
                settings.expected_username_hmac,
                username,
            )
            password_match = verify_hmac(
                settings.password_hmac_key,
                settings.expected_password_hmac,
                password,
            )

        valid = username_match and password_match
        if valid:
            session = sessions.create(source_ip)
            session_id = session.session_id
        else:
            session_id = new_session_id()

        forwarded_username = None
        if username and (username_match or settings.log_usernames):
            forwarded_username = username[: settings.username_max_length]

        event = {
            "event_id": uuid.uuid4().hex,
            "kind": "login",
            "received_at": to_iso(received_at),
            "source_ip": source_ip,
            "session_id": session_id,
            "path": "/login",
            "username": forwarded_username,
            "username_match": username_match,
            "password_match": password_match,
        }
        _enqueue(queue, metrics, event)
        metrics.logins.labels(result="valid" if valid else "invalid").inc()
        logger.info(
            "login_attempt",
            extra={
                "result": "valid" if valid else "invalid",
                "source_ip": source_ip,
            },
        )

        if not valid:
            return HTMLResponse(login_page(error=True), status_code=status.HTTP_401_UNAUTHORIZED)

        response = RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(
            key=COOKIE_NAME,
            value=session_id,
            max_age=int(settings.session_ttl_seconds),
            httponly=True,
            samesite="lax",
            path="/",
        )
        return response

    @app.get("/admin", response_class=HTMLResponse)
    async def admin(request: Request) -> Response:
        session = sessions.get(request.cookies.get(COOKIE_NAME))
        if session is None:
            return HTMLResponse(login_page(error=True), status_code=status.HTTP_401_UNAUTHORIZED)
        _enqueue_page_view(runtime, request, session.session_id, "/admin")
        return HTMLResponse(admin_page())

    @app.get("/admin/files/{name}", response_class=HTMLResponse)
    async def admin_file(request: Request, name: str) -> Response:
        session = sessions.get(request.cookies.get(COOKIE_NAME))
        if session is None:
            return HTMLResponse(login_page(error=True), status_code=status.HTTP_401_UNAUTHORIZED)
        if name not in FILES:
            return HTMLResponse("Not found", status_code=status.HTTP_404_NOT_FOUND)
        path = f"/admin/files/{name}"
        _enqueue_page_view(runtime, request, session.session_id, path)
        return HTMLResponse(file_page(name))

    @app.get("/favicon.ico")
    async def favicon() -> Response:
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "queue_depth": queue.depth,
                "delivery_enabled": settings.delivery_enabled,
            }
        )

    limiter = FixedWindowRateLimiter(settings.rate_limit_per_minute)
    login_limiter = FixedWindowRateLimiter(settings.login_rate_limit_per_minute)
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.max_body_bytes,
    )
    app.add_middleware(
        RateLimitMiddleware,
        default_limiter=limiter,
        default_scope="http",
        overrides=(("/login", login_limiter, "login"),),
        on_limited=metrics.observe_rate_limited,
    )
    app.add_middleware(SecurityHeadersMiddleware)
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
        return JSONResponse(
            {
                "status": "ok",
                "queue_depth": queue.depth,
                "delivery_enabled": settings.delivery_enabled,
            }
        )

    return runtime


def _source_ip(request: Request) -> str:
    # request.client is the connection peer. Forwarded-For is never consulted.
    return client_ip_from_scope(request.scope)


def _enqueue(queue: DiskEventQueue, metrics: DecoyMetrics, event: dict[str, Any]) -> None:
    ok = queue.enqueue(event)
    if ok:
        metrics.events_enqueued.inc()
    else:
        logger.warning(
            "event_queue_overflow",
            extra={"event_id": event.get("event_id"), "kind": event.get("kind")},
        )
    metrics.sync_queue(queue)


def _enqueue_page_view(
    runtime: DecoyRuntime,
    request: Request,
    session_id: str,
    path: str,
) -> None:
    received_at: datetime = runtime.clock.now()
    event = {
        "event_id": uuid.uuid4().hex,
        "kind": "page_view",
        "received_at": to_iso(received_at),
        "source_ip": _source_ip(request),
        "session_id": session_id,
        "path": path,
    }
    _enqueue(runtime.queue, runtime.metrics, event)
    runtime.metrics.page_views.inc()


def create_app(settings: DecoySettings) -> FastAPI:
    return build_runtime(settings).app


def create_metrics_app(runtime: DecoyRuntime) -> FastAPI:
    return runtime.metrics_app


__all__ = ["DecoyRuntime", "build_runtime", "create_app", "create_metrics_app"]
