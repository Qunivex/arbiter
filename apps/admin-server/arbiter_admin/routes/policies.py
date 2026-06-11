"""Policy bundle upload, activation, deactivation, deletion, and listing."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, HTTPException, Query, Request  # Query kept for api_key_id filter
from pydantic import BaseModel, Field

from arbiter_admin.deps import AdminUser, DbSession
from arbiter_policy.exceptions import PolicyNotFoundError, PolicyValidationError
from arbiter_policy.service import PolicyService

router = APIRouter(prefix="/admin/v1", tags=["policies"])


class PolicyBundleOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    api_key_id: uuid.UUID | None
    version: str
    is_active: bool
    uploaded_at: datetime
    uploaded_by: str | None

    model_config = {"from_attributes": True}


class PolicyBundleDetail(PolicyBundleOut):
    yaml_source: str


class UploadPolicyRequest(BaseModel):
    version: str = Field(min_length=1, max_length=100)
    yaml_source: str = Field(min_length=1, max_length=256 * 1024)
    api_key_id: uuid.UUID


def _svc(session, request: Request) -> PolicyService:
    return PolicyService(session, redis_client=getattr(request.app.state, "redis", None))


@router.get("/tenants/{tenant_id}/policies", response_model=list[PolicyBundleOut])
async def list_policies(
    tenant_id: uuid.UUID,
    session: DbSession,
    request: Request,
    _: AdminUser,
    api_key_id: uuid.UUID | None = Query(default=None),
) -> list[PolicyBundleOut]:
    bundles = await _svc(session, request).list_bundles(tenant_id, api_key_id=api_key_id)
    return [PolicyBundleOut.model_validate(b) for b in bundles]


@router.get(
    "/tenants/{tenant_id}/policies/{bundle_id}",
    response_model=PolicyBundleDetail,
)
async def get_policy(
    tenant_id: uuid.UUID,
    bundle_id: uuid.UUID,
    session: DbSession,
    request: Request,
    _: AdminUser,
) -> PolicyBundleDetail:
    try:
        b = await _svc(session, request).get_bundle(bundle_id)
    except PolicyNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    if b.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="bundle not found")
    return PolicyBundleDetail.model_validate(b)


@router.post(
    "/tenants/{tenant_id}/policies",
    response_model=PolicyBundleOut,
    status_code=201,
)
async def upload_policy(
    tenant_id: uuid.UUID,
    body: UploadPolicyRequest,
    session: DbSession,
    request: Request,
    admin: AdminUser,
) -> PolicyBundleOut:
    try:
        bundle = await _svc(session, request).upload_bundle(
            tenant_id=tenant_id,
            yaml_source=body.yaml_source,
            version=body.version,
            api_key_id=body.api_key_id,
            uploaded_by=admin,
        )
    except PolicyValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return PolicyBundleOut.model_validate(bundle)


@router.post(
    "/tenants/{tenant_id}/policies/{bundle_id}/activate",
    response_model=PolicyBundleOut,
)
async def activate_policy(
    tenant_id: uuid.UUID,
    bundle_id: uuid.UUID,
    session: DbSession,
    request: Request,
    _: AdminUser,
) -> PolicyBundleOut:
    try:
        bundle = await _svc(session, request).activate_bundle(tenant_id, bundle_id)
    except PolicyNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return PolicyBundleOut.model_validate(bundle)


@router.post(
    "/tenants/{tenant_id}/policies/{bundle_id}/deactivate",
    response_model=PolicyBundleOut,
)
async def deactivate_policy(
    tenant_id: uuid.UUID,
    bundle_id: uuid.UUID,
    session: DbSession,
    request: Request,
    _: AdminUser,
) -> PolicyBundleOut:
    try:
        bundle = await _svc(session, request).deactivate_bundle(tenant_id, bundle_id)
    except PolicyNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return PolicyBundleOut.model_validate(bundle)


@router.delete("/tenants/{tenant_id}/policies/{bundle_id}", status_code=204)
async def delete_policy(
    tenant_id: uuid.UUID,
    bundle_id: uuid.UUID,
    session: DbSession,
    request: Request,
    _: AdminUser,
) -> None:
    try:
        await _svc(session, request).delete_bundle(tenant_id, bundle_id)
    except PolicyNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PolicyValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
