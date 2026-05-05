"""
PDP Server — FastAPI application entry point.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from collections.abc import AsyncGenerator

import redis.asyncio as aioredis
import structlog
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import create_async_engine

from arbiter_audit_basic.writer import AuditWriter
from arbiter_core.module_registry import ModuleRegistry
from arbiter_core.pdp import PDP
from arbiter_pdp.bootstrap import register_modules
from arbiter_pdp.deps import get_session_factory
from arbiter_pdp.logging_config import configure_logging
from arbiter_pdp.routes.decide import router as decide_router
from arbiter_pdp.routes.health import router as health_router
from arbiter_pdp.routes.metrics import router as metrics_router
from arbiter_pdp.settings import get_settings

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    settings = get_settings()
    configure_logging(level=settings.log_level, fmt=settings.log_format)

    # Database engine (shared for health checks)
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    app.state.db_engine = engine

    # Redis client — optional; falls back to L1-only cache when unavailable
    redis_client = None
    if settings.redis_url:
        try:
            redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
            await redis_client.ping()
            logger.info("redis_connected", url=settings.redis_url)
        except Exception as exc:
            logger.warning("redis_unavailable", reason=str(exc), fallback="L1 cache only")
            redis_client = None
    app.state.redis = redis_client

    # Audit writer
    session_factory = get_session_factory()
    audit_writer = AuditWriter(session_factory)
    audit_writer.start()
    app.state.audit_writer = audit_writer

    # Module registry + PDP
    registry = ModuleRegistry()
    register_modules(registry)
    app.state.registry = registry
    app.state.pdp = PDP(audit_writer=audit_writer)

    logger.info("pdp_server_started")
    yield

    # Graceful shutdown
    logger.info("pdp_server_stopping")
    await audit_writer.stop()
    if redis_client is not None:
        await redis_client.aclose()
    await engine.dispose()
    logger.info("pdp_server_stopped")


def create_app() -> FastAPI:
    app = FastAPI(
        title="Arbiter PDP",
        version="0.1.0",
        description="Runtime decision layer for AI agents",
        lifespan=lifespan,
    )
    app.include_router(health_router)
    app.include_router(decide_router)
    app.include_router(metrics_router)
    return app


app = create_app()
