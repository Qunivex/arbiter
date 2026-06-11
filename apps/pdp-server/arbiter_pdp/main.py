"""Arbiter PDP server — runtime decision API."""
from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import create_async_engine

from arbiter_audit_basic.writer import AuditWriter
from arbiter_core.pdp import PDP
from arbiter_pdp.deps import get_session_factory
from arbiter_pdp.logging_config import configure_logging
from arbiter_pdp.routes.approvals import router as approvals_router
from arbiter_pdp.routes.decide import router as decide_router
from arbiter_pdp.routes.health import router as health_router
from arbiter_pdp.settings import get_settings

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    settings = get_settings()
    configure_logging(level=settings.log_level)

    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    app.state.db_engine = engine

    redis_client = None
    if settings.redis_url:
        try:
            import redis.asyncio as aioredis
            redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
            await redis_client.ping()
        except Exception as exc:
            logger.warning("redis_unavailable", reason=str(exc))
            redis_client = None
    app.state.redis = redis_client

    factory = get_session_factory()
    audit = AuditWriter(factory)
    audit.start()
    app.state.audit_writer = audit
    app.state.pdp = PDP(audit_writer=audit, session_factory=factory, redis_client=redis_client)

    logger.info("pdp_server_started")
    yield
    await audit.stop()
    if redis_client is not None:
        await redis_client.aclose()
    await engine.dispose()


def create_app() -> FastAPI:
    app = FastAPI(title="Arbiter PDP", version="0.2.0", lifespan=lifespan)
    app.include_router(health_router)
    app.include_router(decide_router)
    app.include_router(approvals_router)
    return app


app = create_app()
