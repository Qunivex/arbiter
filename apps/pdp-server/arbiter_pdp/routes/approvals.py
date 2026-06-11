"""GET /v1/approvals/{id} — agents poll this after a REQUIRE_APPROVAL verdict."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from arbiter_core.approval import ApprovalService
from arbiter_pdp.auth import CurrentTenant
from arbiter_pdp.deps import DbSession
from arbiter_shared.exceptions import ApprovalError

router = APIRouter()


class ApprovalStatus(BaseModel):
    id: uuid.UUID
    status: str
    action: str
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None
    resolved_by: str | None
    resolution_note: str | None


@router.get("/v1/approvals/{approval_id}", response_model=ApprovalStatus)
async def get_approval(
    approval_id: uuid.UUID,
    db: DbSession,
    tenant: CurrentTenant,
) -> ApprovalStatus:
    try:
        req = await ApprovalService(db).get(approval_id)
    except ApprovalError:
        raise HTTPException(status_code=404, detail="approval not found")
    if req.tenant_id != tenant.id:
        raise HTTPException(status_code=403, detail="forbidden")
    return ApprovalStatus(
        id=req.id,
        status=req.status,
        action=req.action,
        created_at=req.created_at,
        expires_at=req.expires_at,
        resolved_at=req.resolved_at,
        resolved_by=req.resolved_by,
        resolution_note=req.resolution_note,
    )
