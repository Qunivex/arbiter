"""PDP — orchestrates the decision pipeline."""
from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import async_sessionmaker

from arbiter_audit_basic.writer import AuditWriter
from arbiter_core.approval import ApprovalService
from arbiter_core.pipeline import run_pipeline
from arbiter_policy.service import PolicyService
from arbiter_shared.verdicts import Verdict
from arbiter_tenancy.models import Tenant

try:
    import redis.asyncio as aioredis
    _REDIS_AVAILABLE = True
except ImportError:
    _REDIS_AVAILABLE = False

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class PDP:
    def __init__(
        self,
        audit_writer: AuditWriter,
        session_factory: async_sessionmaker,
        redis_client: "aioredis.Redis | None" = None,
    ) -> None:
        self._audit = audit_writer
        self._session_factory = session_factory
        self._redis = redis_client

    async def decide(
        self,
        *,
        tenant: Tenant,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        request_metadata: dict[str, Any] | None = None,
        api_key_id: uuid.UUID | None = None,
    ) -> Verdict:
        request_id = uuid.uuid4()
        meta = request_metadata or {}

        async with self._session_factory() as session:
            policy_svc = PolicyService(session, self._redis)
            approval_svc = ApprovalService(session)
            verdict = await run_pipeline(
                tenant=tenant,
                agent_id=agent_id,
                action=action,
                params=params,
                request_metadata=meta,
                request_id=request_id,
                policy_svc=policy_svc,
                approval_svc=approval_svc,
                api_key_id=api_key_id,
            )
            await session.commit()

        self._audit.write_async(
            tenant_id=tenant.id,
            agent_id=agent_id,
            api_key_id=api_key_id,
            action=action,
            params=params,
            verdict=verdict,
            request_metadata=meta,
        )

        logger.info(
            "decision_issued",
            request_id=str(request_id),
            tenant_id=str(tenant.id),
            agent_id=agent_id,
            action=action,
            verdict=verdict.type.value,
            latency_ms=round(verdict.latency_ms, 2),
        )
        return verdict
