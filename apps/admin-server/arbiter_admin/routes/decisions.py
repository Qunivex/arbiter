"""Audit log query."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import func, select

from arbiter_admin.deps import AdminUser, DbSession
from arbiter_audit_basic.models import Decision

router = APIRouter(prefix="/admin/v1", tags=["decisions"])


class DecisionOut(BaseModel):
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


@router.get("/decisions", response_model=list[DecisionOut])
async def list_decisions(
    session: DbSession,
    _: AdminUser,
    response: Response,
    tenant_id: uuid.UUID | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    api_key_id: uuid.UUID | None = Query(default=None),
    verdict: str | None = Query(default=None),
    since: datetime | None = Query(default=None),
    limit: int = Query(default=100, le=1000),
) -> list[DecisionOut]:
    filters = []
    if tenant_id:
        filters.append(Decision.tenant_id == tenant_id)
    if agent_id:
        filters.append(Decision.agent_id == agent_id)
    if api_key_id:
        filters.append(Decision.api_key_id == api_key_id)
    if verdict:
        filters.append(Decision.verdict == verdict)
    if since:
        filters.append(Decision.issued_at >= since)

    total = await session.scalar(select(func.count()).select_from(Decision).where(*filters))
    response.headers["X-Total-Count"] = str(int(total or 0))
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    q = select(Decision).where(*filters).order_by(Decision.issued_at.desc()).limit(limit)
    result = await session.execute(q)
    return [DecisionOut.model_validate(d) for d in result.scalars().all()]


@router.get("/decisions/{decision_id}", response_model=DecisionOut)
async def get_decision(
    decision_id: uuid.UUID, session: DbSession, _: AdminUser
) -> DecisionOut:
    result = await session.execute(select(Decision).where(Decision.id == decision_id))
    d = result.scalar_one_or_none()
    if d is None:
        raise HTTPException(status_code=404, detail="decision not found")
    return DecisionOut.model_validate(d)


@router.get("/stats")
async def stats(
    session: DbSession,
    _: AdminUser,
    tenant_id: uuid.UUID | None = Query(default=None),
    agent_id: str | None = Query(default=None, description="Agent name string"),
) -> dict[str, Any]:
    """Aggregates for dashboard / per-tenant / per-agent monitoring."""
    q_total = select(func.count()).select_from(Decision)
    q_by_verdict = select(Decision.verdict, func.count()).group_by(Decision.verdict)

    if tenant_id:
        q_total = q_total.where(Decision.tenant_id == tenant_id)
        q_by_verdict = q_by_verdict.where(Decision.tenant_id == tenant_id)
    if agent_id:
        q_total = q_total.where(Decision.agent_id == agent_id)
        q_by_verdict = q_by_verdict.where(Decision.agent_id == agent_id)

    total = await session.scalar(q_total)
    by_verdict_q = await session.execute(q_by_verdict)
    return {
        "decisions_total": int(total or 0),
        "by_verdict": {row[0]: int(row[1]) for row in by_verdict_q.all()},
    }
