from __future__ import annotations

import contextlib
import pathlib
import time
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse

from ..core.config import API_PORT, API_TOKEN, ENABLE_DOCS, HEADLESS, MAX_BODY_BYTES
from ..core.logging import get_logger
from . import mcp_http
from .auth import require_token
from .guard import BodySizeLimitMiddleware, LocalOnlyGuard
from .routes import (
    browser_router,
    mcp_setup_router,
    page_router,
    profiles_router,
    proxy_router,
)

if TYPE_CHECKING:
    from ..core.container import Container

logger = get_logger("api")

API_PREFIX = "/api/v1"
VERSION = "2.6.0"
_PANEL = pathlib.Path(__file__).resolve().parents[1] / "web" / "index.html"
_FONTS = pathlib.Path(__file__).resolve().parents[1] / "assets" / "fonts"
# Served to the panel without a token: it needs them before login.
_FONT_FILES = {f.name: f for f in _FONTS.glob("*.ttf")}


def create_app(container: Container, self_url: str | None = None) -> FastAPI:
    """Build the FastAPI application.

    `self_url` is where this process's own API is reachable over loopback; the
    MCP endpoint's tools call back into it.
    """
    mcp_route, mcp_lifespan = mcp_http.build(
        self_url or f"http://127.0.0.1:{API_PORT}",
        API_TOKEN,
    )

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with mcp_lifespan:
            yield

    expose_docs = (not API_TOKEN) or ENABLE_DOCS
    app = FastAPI(
        lifespan=lifespan,
        title="FoxProfile API",
        description=(
            "REST API for FoxProfile (Camoufox profile manager). When "
            "FOXPROFILE_API_TOKEN is set, send it as `Authorization: Bearer <token>`."
        ),
        version=VERSION,
        docs_url="/docs" if expose_docs else None,
        redoc_url="/redoc" if expose_docs else None,
        openapi_url="/openapi.json" if expose_docs else None,
    )
    app.state.container = container
    app.state.started_at = time.monotonic()

    @app.middleware("http")
    async def audit_requests(request: Request, call_next):
        t0 = time.monotonic()
        response = await call_next(request)
        elapsed_ms = (time.monotonic() - t0) * 1000
        status = response.status_code
        method = request.method
        path = request.url.path
        if status >= 400:
            logger.warning("%s %s -> %d (%.1fms)", method, path, status, elapsed_ms)
        elif method != "GET":
            logger.info("%s %s -> %d (%.1fms)", method, path, status, elapsed_ms)
        else:
            logger.debug("%s %s -> %d (%.1fms)", method, path, status, elapsed_ms)
        return response

    if MAX_BODY_BYTES > 0:
        app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES)
    if not API_TOKEN:
        # Token-less means local-only: block CSRF and DNS rebinding from websites.
        app.add_middleware(LocalOnlyGuard)

    protected = [Depends(require_token)]
    app.include_router(profiles_router, prefix=API_PREFIX, dependencies=protected)
    app.include_router(browser_router, prefix=API_PREFIX, dependencies=protected)
    app.include_router(page_router, prefix=API_PREFIX, dependencies=protected)
    app.include_router(proxy_router, prefix=API_PREFIX, dependencies=protected)
    app.include_router(mcp_setup_router, prefix=API_PREFIX, dependencies=protected)
    app.router.routes.append(mcp_route)

    @app.get(f"{API_PREFIX}/health", tags=["health"])
    def health_check() -> dict:
        pm = container.profile_manager
        bl = container.browser_launcher
        return {
            "success": True,
            "message": "FoxProfile API is running",
            "version": VERSION,
            "uptime_seconds": round(time.monotonic() - app.state.started_at, 1),
            "profile_count": len(pm.list_profiles()),
            "running_browsers": bl.running_count(),
        }

    @app.get(f"{API_PREFIX}/info", tags=["health"])
    def info() -> dict:
        """Public, secret-free facts the web panel needs before logging in."""
        return {
            "name": "FoxProfile",
            "version": VERSION,
            "auth_required": bool(API_TOKEN),
            "headless": HEADLESS,
            "mcp_path": mcp_http.MCP_PATH,
        }

    @app.get("/", include_in_schema=False)
    def panel() -> FileResponse:
        return FileResponse(_PANEL, headers={"Cache-Control": "no-store"})

    @app.get("/assets/fonts/{name}", include_in_schema=False)
    def font(name: str) -> FileResponse:
        path = _FONT_FILES.get(name)
        if path is None:
            raise HTTPException(status_code=404)
        return FileResponse(
            path, media_type="font/ttf", headers={"Cache-Control": "public, max-age=604800"}
        )

    logger.info("FastAPI application created")
    return app
