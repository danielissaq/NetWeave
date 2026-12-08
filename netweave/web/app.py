"""FastAPI application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from netweave import __version__
from netweave.core.config import Settings
from netweave.core.exceptions import (
    DependencyUnavailable,
    NetWeaveError,
    NotFoundError,
    ResourceLimitExceeded,
    ScopeViolation,
    ValidationError,
)
from netweave.services.app import NetWeaveApp
from netweave.web.api import router as api_router
from netweave.web.security import SecurityMiddleware
from netweave.web.views import render_error
from netweave.web.views import router as views_router

STATIC_DIR = Path(__file__).parent / "static"


def status_for(exc: NetWeaveError) -> int:
    if isinstance(exc, NotFoundError):
        return 404
    if isinstance(exc, ScopeViolation):
        return 403
    if isinstance(exc, ValidationError):
        return 422
    if isinstance(exc, ResourceLimitExceeded):
        return 429
    if isinstance(exc, DependencyUnavailable):
        return 503
    return 500


def create_app(settings: Settings, service: NetWeaveApp | None = None) -> FastAPI:
    """Build the web app. Tests pass ``service`` to inject a prepared instance."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owned = service is None
        app.state.netweave = service or NetWeaveApp(settings)
        try:
            yield
        finally:
            if owned:
                app.state.netweave.close()

    app = FastAPI(
        title="NetWeave",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )
    app.state.settings = settings
    if service is not None:
        app.state.netweave = service
    app.add_middleware(
        SecurityMiddleware, allowed_hosts=settings.dashboard.effective_allowed_hosts()
    )
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.include_router(api_router)
    app.include_router(views_router)

    @app.exception_handler(NetWeaveError)
    async def handle_netweave_error(request: Request, exc: NetWeaveError) -> Response:
        status = status_for(exc)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": exc.message, "hint": exc.hint}, status_code=status)
        return render_error(request, status, exc.message, exc.hint)

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        message = "This page does not exist." if exc.status_code == 404 else str(exc.detail)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": message, "hint": None}, status_code=exc.status_code)
        return render_error(request, exc.status_code, message)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> Response:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'][1:]) or 'body'}: {e['msg']}"
            for e in exc.errors()[:5]
        )
        if request.url.path.startswith("/api/"):
            return JSONResponse(
                {"error": f"Invalid request: {problems}", "hint": None}, status_code=422
            )
        return render_error(request, 422, f"Invalid request: {problems}")

    return app
