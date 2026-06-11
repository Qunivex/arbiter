"""Agents: CRUD, status management, and per-agent API key management."""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Body, HTTPException
from pydantic import BaseModel, Field

from arbiter_admin.deps import AdminUser, DbSession
from arbiter_admin.settings import get_settings
from arbiter_core.agents import AgentNotFoundError, AgentService
from arbiter_shared.exceptions import TenantNotFoundError
from arbiter_tenancy.service import TenancyService

router = APIRouter(prefix="/admin/v1", tags=["agents"])


def _key_svc(session: DbSession) -> TenancyService:
    return TenancyService(session, key_secret=get_settings().key_secret)


# ── Response models ──────────────────────────────────────────────────────────

class AgentOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    display_name: str | None
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AgentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    display_name: str | None = None


class AgentPatch(BaseModel):
    display_name: str | None = None
    status: str | None = None


class ApiKeyOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID | None
    name: str | None
    key_prefix: str
    status: str
    upstream_url: str | None
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None

    model_config = {"from_attributes": True}


class ApiKeyCreateResponse(ApiKeyOut):
    raw_key: str


# ── Agent CRUD ───────────────────────────────────────────────────────────────

@router.get("/tenants/{tenant_id}/agents", response_model=list[AgentOut])
async def list_agents(
    tenant_id: uuid.UUID, session: DbSession, _: AdminUser
) -> list[AgentOut]:
    agents = await AgentService(session).list(tenant_id)
    return [AgentOut.model_validate(a) for a in agents]


@router.post("/tenants/{tenant_id}/agents", response_model=AgentOut, status_code=201)
async def create_agent(
    tenant_id: uuid.UUID,
    body: AgentCreate,
    session: DbSession,
    _: AdminUser,
) -> AgentOut:
    try:
        agent = await AgentService(session).create(
            tenant_id=tenant_id,
            name=body.name,
            display_name=body.display_name,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return AgentOut.model_validate(agent)


@router.get("/tenants/{tenant_id}/agents/{agent_id}", response_model=AgentOut)
async def get_agent(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
) -> AgentOut:
    try:
        agent = await AgentService(session).get(agent_id)
    except AgentNotFoundError:
        raise HTTPException(status_code=404, detail="agent not found")
    if agent.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    return AgentOut.model_validate(agent)


@router.patch("/tenants/{tenant_id}/agents/{agent_id}", response_model=AgentOut)
async def patch_agent(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    body: AgentPatch,
    session: DbSession,
    _: AdminUser,
) -> AgentOut:
    try:
        agent = await AgentService(session).update(
            agent_id,
            display_name=body.display_name,
            status=body.status,
        )
    except AgentNotFoundError:
        raise HTTPException(status_code=404, detail="agent not found")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if agent.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    return AgentOut.model_validate(agent)


@router.delete("/tenants/{tenant_id}/agents/{agent_id}", status_code=204)
async def delete_agent(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
) -> None:
    try:
        agent = await AgentService(session).get(agent_id)
    except AgentNotFoundError:
        raise HTTPException(status_code=404, detail="agent not found")
    if agent.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    await AgentService(session).delete(agent_id)


# ── Per-agent API keys ───────────────────────────────────────────────────────

@router.get(
    "/tenants/{tenant_id}/agents/{agent_id}/api-keys",
    response_model=list[ApiKeyOut],
)
async def list_agent_api_keys(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
) -> list[ApiKeyOut]:
    keys = await _key_svc(session).list_api_keys(tenant_id, agent_id=agent_id)
    return [ApiKeyOut.model_validate(k) for k in keys]


@router.post(
    "/tenants/{tenant_id}/agents/{agent_id}/api-keys",
    response_model=ApiKeyCreateResponse,
    status_code=201,
)
async def create_agent_api_key(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
    body: dict | None = Body(default=None),
) -> ApiKeyCreateResponse:
    name = (body or {}).get("name")
    upstream_url = (body or {}).get("upstream_url") or None
    try:
        key, raw = await _key_svc(session).create_api_key(
            tenant_id, name=name, agent_id=agent_id, upstream_url=upstream_url
        )
    except TenantNotFoundError:
        raise HTTPException(status_code=404, detail="tenant not found")
    return ApiKeyCreateResponse(
        id=key.id,
        tenant_id=key.tenant_id,
        agent_id=key.agent_id,
        name=key.name,
        key_prefix=key.key_prefix,
        status=key.status,
        upstream_url=key.upstream_url,
        created_at=key.created_at,
        last_used_at=key.last_used_at,
        revoked_at=key.revoked_at,
        raw_key=raw,
    )


@router.post(
    "/tenants/{tenant_id}/agents/{agent_id}/api-keys/{key_id}/activate",
    status_code=204,
)
async def activate_agent_api_key(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    key_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
) -> None:
    await _key_svc(session).activate_api_key(key_id)


@router.post(
    "/tenants/{tenant_id}/agents/{agent_id}/api-keys/{key_id}/deactivate",
    status_code=204,
)
async def deactivate_agent_api_key(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    key_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
) -> None:
    await _key_svc(session).deactivate_api_key(key_id)


@router.delete(
    "/tenants/{tenant_id}/agents/{agent_id}/api-keys/{key_id}",
    status_code=204,
)
async def revoke_agent_api_key(
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    key_id: uuid.UUID,
    session: DbSession,
    _: AdminUser,
) -> None:
    await _key_svc(session).revoke_api_key(key_id)
