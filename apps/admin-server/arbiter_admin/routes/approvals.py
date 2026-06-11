"""Approval queue: list and resolve pending approval requests."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from arbiter_admin.deps import AdminUser, DbSession
from arbiter_core.approval import ApprovalService
from arbiter_shared.exceptions import ApprovalError

router = APIRouter(prefix="/admin/v1", tags=["approvals"])


class ApprovalOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: str
    action: str
    params: dict[str, Any]
    reason: str
    status: str
    created_at: datetime
    expires_at: datetime
    resolved_at: datetime | None
    resolved_by: str | None
    resolution_note: str | None

    model_config = {"from_attributes": True}


class ResolveBody(BaseModel):
    approve: bool
    note: str | None = None


@router.get("/approvals", response_model=list[ApprovalOut])
async def list_approvals(
    session: DbSession,
    _: AdminUser,
    tenant_id: uuid.UUID | None = Query(default=None),
    status: str | None = Query(default=None),
    agent_id: str | None = Query(default=None, description="Agent name string"),
    limit: int = Query(default=100, le=500),
) -> list[ApprovalOut]:
    svc = ApprovalService(session)
    items = await svc.list(tenant_id=tenant_id, status=status, agent_id=agent_id, limit=limit)
    return [ApprovalOut.model_validate(a) for a in items]


@router.get("/approvals/{approval_id}", response_model=ApprovalOut)
async def get_approval(
    approval_id: uuid.UUID, session: DbSession, _: AdminUser
) -> ApprovalOut:
    try:
        return ApprovalOut.model_validate(await ApprovalService(session).get(approval_id))
    except ApprovalError:
        raise HTTPException(status_code=404, detail="approval not found")


@router.post("/approvals/{approval_id}/resolve", response_model=ApprovalOut)
async def resolve_approval(
    approval_id: uuid.UUID,
    body: ResolveBody,
    session: DbSession,
    admin: AdminUser,
) -> ApprovalOut:
    try:
        req = await ApprovalService(session).resolve(
            approval_id, approved=body.approve, resolved_by=admin, note=body.note
        )
    except ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return ApprovalOut.model_validate(req)
