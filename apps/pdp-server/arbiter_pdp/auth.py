"""API key auth — extracts Bearer token, resolves tenant via TenancyService."""
from __future__ import annotations

from typing import Annotated, NamedTuple

from fastapi import Depends, Header, HTTPException, status

from arbiter_pdp.deps import DbSession
from arbiter_pdp.settings import get_settings
from arbiter_shared.exceptions import (
    InvalidApiKeyError,
    TenantInactiveError,
    TenantNotFoundError,
)
from arbiter_tenancy.models import ApiKey, Tenant
from arbiter_tenancy.service import TenancyService


class AuthContext(NamedTuple):
    tenant: Tenant
    api_key: ApiKey


async def get_auth_context(
    db: DbSession,
    authorization: Annotated[str | None, Header()] = None,
) -> AuthContext:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing Bearer token")
    raw_key = authorization[len("Bearer "):].strip()
    svc = TenancyService(db, key_secret=get_settings().key_secret)
    try:
        tenant, api_key = await svc.resolve_tenant_from_api_key(raw_key)
        return AuthContext(tenant=tenant, api_key=api_key)
    except (InvalidApiKeyError, TenantNotFoundError):
        raise HTTPException(status_code=401, detail="invalid API key")
    except TenantInactiveError:
        raise HTTPException(status_code=403, detail="tenant inactive")


CurrentAuth = Annotated[AuthContext, Depends(get_auth_context)]

# Convenience alias for routes that only need the tenant
async def get_current_tenant(auth: CurrentAuth) -> Tenant:
    return auth.tenant

CurrentTenant = Annotated[Tenant, Depends(get_current_tenant)]
