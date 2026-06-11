"""Approval history: dedicated audit log for all manual approve/deny actions."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query, Response
from pydantic import BaseModel
from sqlalchemy import func, select

from arbiter_admin.deps import AdminUser, DbSession
from arbiter_audit_basic.models import ManualApprovalAudit

router = APIRouter(prefix="/admin/v1", tags=["approval-history"])


class ApprovalAuditOut(BaseModel):
    id: uuid.UUID
    approval_request_id: uuid.UUID | None
    tenant_id: uuid.UUID
    agent_id: str
    api_key_id: uuid.UUID | None
    action: str
    params: dict[str, Any]
    verdict: str          # 'approved' or 'denied'
    resolved_by: str
    resolution_note: str | None
    resolved_at: datetime
    created_at: datetime

    model_config = {"from_attributes": True}


@router.get("/approval-history", response_model=list[ApprovalAuditOut])
async def list_approval_history(
    session: DbSession,
    _: AdminUser,
    response: Response,
    agent_id: str | None = Query(default=None, description="Filter by agent ID"),
    verdict: str | None = Query(default=None, description="'approved' or 'denied'"),
    tenant_id: uuid.UUID | None = Query(default=None),
    api_key_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=200, le=1000),
) -> list[ApprovalAuditOut]:
    filters = []
    if agent_id:
        filters.append(ManualApprovalAudit.agent_id == agent_id)
    if verdict:
        filters.append(ManualApprovalAudit.verdict == verdict)
    if tenant_id:
        filters.append(ManualApprovalAudit.tenant_id == tenant_id)
    if api_key_id:
        filters.append(ManualApprovalAudit.api_key_id == api_key_id)

    total = await session.scalar(
        select(func.count()).select_from(ManualApprovalAudit).where(*filters)
    )
    response.headers["X-Total-Count"] = str(int(total or 0))
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    q = (
        select(ManualApprovalAudit)
        .where(*filters)
        .order_by(ManualApprovalAudit.resolved_at.desc())
        .limit(limit)
    )
    result = await session.execute(q)
    return [ApprovalAuditOut.model_validate(row) for row in result.scalars().all()]
