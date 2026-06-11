"""Decision pipeline: load policy → evaluate → handle approval → return verdict."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any

import structlog

from arbiter_core.approval import ApprovalService
from arbiter_policy.evaluator import evaluate_policy
from arbiter_policy.exceptions import PolicyNotFoundError
from arbiter_policy.service import PolicyService
from arbiter_shared.context import DecisionContext
from arbiter_shared.verdicts import Verdict, VerdictType
from arbiter_tenancy.models import Tenant

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


async def run_pipeline(
    *,
    tenant: Tenant,
    agent_id: str,
    action: str,
    params: dict[str, Any],
    request_metadata: dict[str, Any],
    request_id: uuid.UUID,
    policy_svc: PolicyService,
    approval_svc: ApprovalService,
    api_key_id: uuid.UUID | None = None,
) -> Verdict:
    start = time.perf_counter()

    try:
        bundle = await policy_svc.get_active_bundle(tenant.id, api_key_id=api_key_id)
    except PolicyNotFoundError:
        return _verdict(
            request_id=request_id,
            type_=VerdictType.DENY,
            reason="no active policy (default deny)",
            policy_version="none",
            start=start,
        )

    ctx = DecisionContext(
        tenant_id=tenant.id,
        agent_id=agent_id,
        action=action,
        params=params,
        request_metadata=request_metadata,
        timestamp=datetime.now(tz=timezone.utc),
    )

    decision = evaluate_policy(bundle, ctx)

    approval_id: uuid.UUID | None = None
    if decision.verdict_type == VerdictType.REQUIRE_APPROVAL:
        timeout = decision.require_approval.timeout_minutes if decision.require_approval else 30
        req = await approval_svc.create(
            tenant_id=tenant.id,
            agent_id=agent_id,
            api_key_id=api_key_id,
            action=action,
            params=params,
            reason=decision.reason,
            timeout_minutes=timeout,
        )
        approval_id = req.id

    transformed = (
        decision.transformed_params
        if decision.verdict_type == VerdictType.TRANSFORM
        else None
    )

    return Verdict(
        type=decision.verdict_type,
        reason=decision.reason,
        request_id=request_id,
        policy_version=bundle.version,
        transformed_params=transformed,
        approval_request_id=approval_id,
        latency_ms=(time.perf_counter() - start) * 1000,
        issued_at=datetime.now(tz=timezone.utc),
    )


def _verdict(
    *,
    request_id: uuid.UUID,
    type_: VerdictType,
    reason: str,
    policy_version: str,
    start: float,
) -> Verdict:
    return Verdict(
        type=type_,
        reason=reason,
        request_id=request_id,
        policy_version=policy_version,
        latency_ms=(time.perf_counter() - start) * 1000,
        issued_at=datetime.now(tz=timezone.utc),
    )
