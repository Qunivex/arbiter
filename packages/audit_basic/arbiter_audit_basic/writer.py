"""Audit writer — writes decisions to the database after each request."""
from __future__ import annotations

import asyncio
import uuid
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from arbiter_audit_basic.models import Decision
from arbiter_shared.verdicts import Verdict

logger = structlog.get_logger(__name__)


class AuditWriter:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = session_factory

    def start(self) -> None:
        pass  # kept for API compatibility

    async def stop(self) -> None:
        pass  # kept for API compatibility

    def write_async(
        self,
        *,
        tenant_id: uuid.UUID,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        verdict: Verdict,
        request_metadata: dict[str, Any],
        resolved_by: str | None = None,
        approval_request_id: uuid.UUID | None = None,
        api_key_id: uuid.UUID | None = None,
    ) -> None:
        # Fire-and-forget: write to DB without blocking the response.
        asyncio.create_task(
            self._write(
                tenant_id=tenant_id,
                agent_id=agent_id,
                action=action,
                params=params,
                verdict=verdict,
                request_metadata=request_metadata,
                resolved_by=resolved_by,
                approval_request_id=approval_request_id,
                api_key_id=api_key_id,
            ),
            name="audit_write",
        )

    async def _write(
        self,
        *,
        tenant_id: uuid.UUID,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        verdict: Verdict,
        request_metadata: dict[str, Any],
        resolved_by: str | None = None,
        approval_request_id: uuid.UUID | None = None,
        api_key_id: uuid.UUID | None = None,
    ) -> None:
        async with self._factory() as session:
            session.add(
                Decision(
                    id=verdict.request_id,
                    tenant_id=tenant_id,
                    agent_id=agent_id,
                    api_key_id=api_key_id,
                    action=action,
                    params=params,
                    verdict=verdict.type.value,
                    reason=verdict.reason,
                    policy_version=verdict.policy_version,
                    latency_ms=verdict.latency_ms,
                    issued_at=verdict.issued_at,
                    request_metadata=request_metadata,
                    resolved_by=resolved_by,
                    approval_request_id=approval_request_id,
                )
            )
            try:
                await session.commit()
            except Exception:
                await session.rollback()
                logger.exception("audit_write_failed")
