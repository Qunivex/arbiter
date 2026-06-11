"""Arbiter Admin Server — REST API + static UI.

Auth: signed session cookie (POST /admin/v1/auth/login).
"""
from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import structlog
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.ext.asyncio import create_async_engine
from starlette.middleware.base import BaseHTTPMiddleware

from arbiter_admin.routes.agents import router as agents_router
from arbiter_admin.routes.approval_history import router as approval_history_router
from arbiter_admin.routes.approvals import router as approvals_router
from arbiter_admin.routes.audit import router as audit_router
from arbiter_admin.routes.auth import router as auth_router
from arbiter_admin.routes.decisions import router as decisions_router
from arbiter_admin.routes.policies import router as policies_router
from arbiter_admin.routes.tenants import router as tenants_router
from arbiter_admin.session import SessionStore
from arbiter_admin.settings import get_settings

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    settings = get_settings()

    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    app.state.db_engine = engine

    redis_client = None
    if settings.redis_url:
        try:
            import redis.asyncio as aioredis
            redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
            await redis_client.ping()
            logger.info("redis_connected")
        except Exception as exc:
            logger.warning("redis_unavailable", reason=str(exc))
            redis_client = None
    app.state.redis = redis_client

    app.state.session_store = SessionStore(
        secret=settings.session_secret,
        redis_client=redis_client,
        ttl=settings.session_ttl_seconds,
    )

    logger.info("admin_server_started")
    yield
    if redis_client:
        await redis_client.aclose()
    await engine.dispose()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Arbiter Admin",
        version="0.2.0",
        lifespan=lifespan,
        docs_url="/admin/v1/docs",
        openapi_url="/admin/v1/openapi.json",
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    app.include_router(auth_router)
    app.include_router(tenants_router)
    app.include_router(agents_router)
    app.include_router(policies_router)
    app.include_router(approvals_router)
    app.include_router(approval_history_router)
    app.include_router(decisions_router)
    app.include_router(audit_router)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # Serve built UI (if present)
    ui_dir = Path(settings.ui_dir)
    if ui_dir.is_dir() and (ui_dir / "index.html").exists():
        app.mount(
            "/assets",
            StaticFiles(directory=str(ui_dir / "assets")),
            name="assets",
        )

        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa(full_path: str):
            if full_path.startswith(("admin/v1", "healthz", "assets")):
                return JSONResponse({"detail": "not found"}, status_code=404)
            return FileResponse(ui_dir / "index.html")
    else:
        @app.get("/", include_in_schema=False)
        async def index_placeholder() -> dict[str, str]:
            return {
                "service": "arbiter-admin",
                "ui": "not built — run `cd apps/admin-server/ui && npm install && npm run build`",
                "api_docs": "/admin/v1/docs",
            }

    return app


app = create_app()
