"""Tenants — CRUD and tenant password management."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Body, HTTPException
from pydantic import BaseModel, Field

from arbiter_admin.deps import AdminUser, DbSession
from arbiter_admin.settings import get_settings
from arbiter_shared.exceptions import TenantNotFoundError
from arbiter_tenancy.service import TenancyService

router = APIRouter(prefix="/admin/v1", tags=["tenants"])


def _svc(session: "DbSession") -> TenancyService:
    return TenancyService(session, key_secret=get_settings().key_secret)


class TenantOut(BaseModel):
    id: uuid.UUID
    name: str
    status: str
    created_at: datetime
    has_password: bool = False

    model_config = {"from_attributes": True}

    @classmethod
    def from_orm_tenant(cls, t: object) -> "TenantOut":
        return cls(
            id=t.id,  # type: ignore[attr-defined]
            name=t.name,  # type: ignore[attr-defined]
            status=t.status,  # type: ignore[attr-defined]
            created_at=t.created_at,  # type: ignore[attr-defined]
            has_password=t.access_password_hash is not None,  # type: ignore[attr-defined]
        )


class TenantCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    password: str | None = None


class TenantPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    status: str | None = None


class SetPasswordRequest(BaseModel):
    password: str | None = None  # None = clear password


class VerifyPasswordRequest(BaseModel):
    password: str


@router.get("/tenants", response_model=list[TenantOut])
async def list_tenants(session: DbSession, _: AdminUser) -> list[TenantOut]:
    tenants = await _svc(session).list_tenants()
    return [TenantOut.from_orm_tenant(t) for t in tenants]


@router.post("/tenants", response_model=TenantOut, status_code=201)
async def create_tenant(body: TenantCreate, session: DbSession, _: AdminUser) -> TenantOut:
    svc = _svc(session)
    tenant = await svc.create_tenant(name=body.name)
    if body.password:
        await svc.set_tenant_password(tenant.id, body.password)
    return TenantOut.from_orm_tenant(tenant)


@router.get("/tenants/{tenant_id}", response_model=TenantOut)
async def get_tenant(tenant_id: uuid.UUID, session: DbSession, _: AdminUser) -> TenantOut:
    try:
        t = await _svc(session).get_tenant(tenant_id)
        return TenantOut.from_orm_tenant(t)
    except TenantNotFoundError:
        raise HTTPException(status_code=404, detail="tenant not found")


@router.patch("/tenants/{tenant_id}", response_model=TenantOut)
async def patch_tenant(
    tenant_id: uuid.UUID, body: TenantPatch, session: DbSession, _: AdminUser
) -> TenantOut:
    try:
        tenant = await _svc(session).update_tenant(
            tenant_id, name=body.name, status=body.status
        )
    except TenantNotFoundError:
        raise HTTPException(status_code=404, detail="tenant not found")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return TenantOut.from_orm_tenant(tenant)


@router.delete("/tenants/{tenant_id}", status_code=204)
async def delete_tenant(tenant_id: uuid.UUID, session: DbSession, _: AdminUser) -> None:
    try:
        await _svc(session).delete_tenant(tenant_id)
    except TenantNotFoundError:
        raise HTTPException(status_code=404, detail="tenant not found")


# ── Tenant password ───────────────────────────────────────────────────────────

@router.post("/tenants/{tenant_id}/set-password", status_code=204)
async def set_tenant_password(
    tenant_id: uuid.UUID,
    body: SetPasswordRequest,
    session: DbSession,
    _: AdminUser,
) -> None:
    try:
        if body.password:
            await _svc(session).set_tenant_password(tenant_id, body.password)
        else:
            await _svc(session).clear_tenant_password(tenant_id)
    except TenantNotFoundError:
        raise HTTPException(status_code=404, detail="tenant not found")


@router.post("/tenants/{tenant_id}/verify-password")
async def verify_tenant_password(
    tenant_id: uuid.UUID,
    body: VerifyPasswordRequest,
    session: DbSession,
    _: AdminUser,
) -> dict:
    try:
        ok = await _svc(session).verify_tenant_password(tenant_id, body.password)
    except TenantNotFoundError:
        raise HTTPException(status_code=404, detail="tenant not found")
    if not ok:
        raise HTTPException(status_code=403, detail="incorrect password")
    return {"ok": True}
