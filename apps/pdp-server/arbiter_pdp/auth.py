"""
API key authentication for the PDP server.
Extracts the Bearer token from Authorization header and resolves the tenant.
"""
from __future__ import annotations

from typing import Annotated

import structlog
from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from arbiter_pdp.deps import DbSession
from arbiter_shared.exceptions import InvalidApiKeyError, TenantInactiveError, TenantNotFoundError
from arbiter_tenancy.models import Tenant
from arbiter_tenancy.service import TenancyService

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


async def get_current_tenant(
    authorization: Annotated[str, Header()],
    db: DbSession,
) -> Tenant:
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must be 'Bearer <api_key>'",
        )
    raw_key = authorization[len("Bearer "):]
    svc = TenancyService(db)
    try:
        return await svc.resolve_tenant_from_api_key(raw_key)
    except InvalidApiKeyError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
    except TenantNotFoundError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Tenant not found")
    except TenantInactiveError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Tenant is inactive"
        )


CurrentTenant = Annotated[Tenant, Depends(get_current_tenant)]
