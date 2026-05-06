"""
PDP (Policy Decision Point) — Week 1 skeleton.

decide() resolves the tenant, builds DecisionContext, returns a hardcoded ALLOW
verdict, and enqueues the decision to the audit writer.

Policy evaluation and module invocations are wired in Week 2+.
"""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

import structlog

from arbiter_audit_basic.writer import AuditWriter
from arbiter_shared.context import DecisionContext
from arbiter_shared.verdicts import Verdict, VerdictType
from arbiter_tenancy.models import Tenant

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

_STUB_POLICY_VERSION = "v0-hardcoded"


class PDP:
    def __init__(self, audit_writer: AuditWriter) -> None:
        self._audit = audit_writer

    async def decide(
        self,
        *,
        tenant: Tenant,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        request_metadata: dict[str, Any] | None = None,
    ) -> Verdict:
        start = time.perf_counter()
        request_id = uuid.uuid4()
        meta = request_metadata or {}

        ctx = DecisionContext(
            tenant_id=tenant.id,
            agent_id=agent_id,
            action=action,
            params=params,
            request_metadata=meta,
            timestamp=datetime.now(tz=timezone.utc),
        )

        # --- Week 1: hardcoded ALLOW ---
        verdict_type = VerdictType.ALLOW
        reason = "default allow — policy evaluation not yet wired"
        # --------------------------------

        latency_ms = (time.perf_counter() - start) * 1000

        verdict = Verdict(
            type=verdict_type,
            reason=reason,
            request_id=request_id,
            policy_version=_STUB_POLICY_VERSION,
            latency_ms=latency_ms,
            modules_invoked=[],
            modules_degraded={},
            issued_at=datetime.now(tz=timezone.utc),
        )

        self._audit.write_async(
            tenant_id=tenant.id,
            agent_id=agent_id,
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
            verdict=verdict_type.value,
            latency_ms=round(latency_ms, 2),
        )

        return verdict
