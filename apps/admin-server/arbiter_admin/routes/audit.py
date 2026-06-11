"""Audit log — rich decision query with multiple filters for global and tenant-scoped views."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query, Response
from pydantic import BaseModel
from sqlalchemy import func, select

from arbiter_admin.deps import AdminUser, DbSession
from arbiter_audit_basic.models import Decision

router = APIRouter(prefix="/admin/v1", tags=["audit"])


class AuditEntryOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: str
    api_key_id: uuid.UUID | None
    action: str
    params: dict[str, Any]
    verdict: str
    reason: str | None
    policy_version: str
    latency_ms: float
    issued_at: datetime

    model_config = {"from_attributes": True}


def _audit_filters(
    *,
    tenant_id: uuid.UUID | None,
    agent_id: str | None,
    api_key_id: uuid.UUID | None,
    verdict: str | None,
    action: str | None,
    since: datetime | None,
    until: datetime | None,
):
    filters = []
    if tenant_id:
        filters.append(Decision.tenant_id == tenant_id)
    if agent_id:
        filters.append(Decision.agent_id == agent_id)
    if api_key_id:
        filters.append(Decision.api_key_id == api_key_id)
    if verdict:
        filters.append(Decision.verdict == verdict)
    if action:
        filters.append(Decision.action.ilike(f"%{action}%"))
    if since:
        filters.append(Decision.issued_at >= since)
    if until:
        filters.append(Decision.issued_at <= until)
    return filters


def _build_query(
    *,
    tenant_id: uuid.UUID | None,
    agent_id: str | None,
    api_key_id: uuid.UUID | None = None,
    verdict: str | None,
    action: str | None,
    since: datetime | None,
    until: datetime | None,
    limit: int,
):
    filters = _audit_filters(
        tenant_id=tenant_id, agent_id=agent_id, api_key_id=api_key_id,
        verdict=verdict, action=action, since=since, until=until,
    )
    return select(Decision).where(*filters).order_by(Decision.issued_at.desc()).limit(limit)


# ── Global audit ─────────────────────────────────────────────────────────────

@router.get("/audit", response_model=list[AuditEntryOut])
async def list_audit(
    session: DbSession,
    _: AdminUser,
    response: Response,
    tenant_id: uuid.UUID | None = Query(default=None, description="Filter by tenant"),
    agent_id: str | None = Query(default=None, description="Filter by agent name"),
    api_key_id: uuid.UUID | None = Query(default=None, description="Filter by API key"),
    verdict: str | None = Query(default=None, description="ALLOW | DENY | TRANSFORM | REQUIRE_APPROVAL"),
    action: str | None = Query(default=None, description="Partial match on action name"),
    since: datetime | None = Query(default=None, description="Only entries after this timestamp"),
    until: datetime | None = Query(default=None, description="Only entries before this timestamp"),
    limit: int = Query(default=100, le=1000),
) -> list[AuditEntryOut]:
    filters = _audit_filters(
        tenant_id=tenant_id, agent_id=agent_id, api_key_id=api_key_id,
        verdict=verdict, action=action, since=since, until=until,
    )
    total = await session.scalar(select(func.count()).select_from(Decision).where(*filters))
    response.headers["X-Total-Count"] = str(int(total or 0))
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    q = select(Decision).where(*filters).order_by(Decision.issued_at.desc()).limit(limit)
    result = await session.execute(q)
    return [AuditEntryOut.model_validate(d) for d in result.scalars().all()]


@router.get("/audit/stats")
async def audit_stats(
    session: DbSession,
    _: AdminUser,
    tenant_id: uuid.UUID | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    api_key_id: uuid.UUID | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
) -> dict[str, Any]:
    base_filters = []
    if tenant_id:
        base_filters.append(Decision.tenant_id == tenant_id)
    if agent_id:
        base_filters.append(Decision.agent_id == agent_id)
    if api_key_id:
        base_filters.append(Decision.api_key_id == api_key_id)
    if since:
        base_filters.append(Decision.issued_at >= since)
    if until:
        base_filters.append(Decision.issued_at <= until)

    q_total = select(func.count()).select_from(Decision).where(*base_filters)
    q_by_verdict = (
        select(Decision.verdict, func.count())
        .where(*base_filters)
        .group_by(Decision.verdict)
    )
    q_by_action = (
        select(Decision.action, func.count())
        .where(*base_filters)
        .group_by(Decision.action)
        .order_by(func.count().desc())
        .limit(10)
    )

    total = await session.scalar(q_total)
    by_verdict_rows = (await session.execute(q_by_verdict)).all()
    by_action_rows = (await session.execute(q_by_action)).all()

    return {
        "decisions_total": int(total or 0),
        "by_verdict": {row[0]: int(row[1]) for row in by_verdict_rows},
        "top_actions": {row[0]: int(row[1]) for row in by_action_rows},
    }


# ── Tenant-scoped audit ───────────────────────────────────────────────────────

@router.get("/tenants/{tenant_id}/audit", response_model=list[AuditEntryOut])
async def list_tenant_audit(
    tenant_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
    response: Response,
    agent_id: str | None = Query(default=None),
    api_key_id: uuid.UUID | None = Query(default=None),
    verdict: str | None = Query(default=None),
    action: str | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=100, le=1000),
) -> list[AuditEntryOut]:
    filters = _audit_filters(
        tenant_id=tenant_id, agent_id=agent_id, api_key_id=api_key_id,
        verdict=verdict, action=action, since=since, until=until,
    )
    total = await session.scalar(select(func.count()).select_from(Decision).where(*filters))
    response.headers["X-Total-Count"] = str(int(total or 0))
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    q = select(Decision).where(*filters).order_by(Decision.issued_at.desc()).limit(limit)
    result = await session.execute(q)
    return [AuditEntryOut.model_validate(d) for d in result.scalars().all()]


@router.get("/tenants/{tenant_id}/audit/stats")
async def tenant_audit_stats(
    tenant_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
    agent_id: str | None = Query(default=None),
    api_key_id: uuid.UUID | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
) -> dict[str, Any]:
    return await audit_stats(
        session=session,
        _=_,
        tenant_id=tenant_id,
        agent_id=agent_id,
        api_key_id=api_key_id,
        since=since,
        until=until,
    )
