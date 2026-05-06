"""
TenancyService: tenant lookup and API key validation.
API keys are hashed with bcrypt (rounds=4) to stay within the latency budget.
Results are cached in L1 (in-process, 5s TTL) to avoid re-hashing on every request.
"""
from __future__ import annotations

import asyncio
import secrets
import uuid
from datetime import datetime, timezone

import structlog
from passlib.hash import bcrypt
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from arbiter_shared.exceptions import InvalidApiKeyError, TenantInactiveError, TenantNotFoundError
from arbiter_tenancy import cache as key_cache
from arbiter_tenancy.models import ApiKey, Tenant

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

_BCRYPT_ROUNDS = 4  # fast enough for latency budget; API keys are already random
_KEY_PREFIX_LEN = 8


class TenancyService:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    # ------------------------------------------------------------------
    # Tenant CRUD
    # ------------------------------------------------------------------

    async def get_tenant(self, tenant_id: uuid.UUID) -> Tenant:
        result = await self._session.execute(
            select(Tenant).where(Tenant.id == tenant_id)
        )
        tenant = result.scalar_one_or_none()
        if tenant is None:
            raise TenantNotFoundError(str(tenant_id))
        return tenant

    async def list_tenants(self) -> list[Tenant]:
        result = await self._session.execute(select(Tenant).order_by(Tenant.created_at))
        return list(result.scalars().all())

    async def create_tenant(
        self,
        name: str,
        billing_plan: str = "free",
        created_by: str | None = None,
    ) -> Tenant:
        tenant = Tenant(
            name=name,
            billing_plan=billing_plan,
            created_by=created_by,
        )
        self._session.add(tenant)
        await self._session.flush()
        logger.info("tenant_created", tenant_id=str(tenant.id), name=name)
        return tenant

    # ------------------------------------------------------------------
    # API key management
    # ------------------------------------------------------------------

    @staticmethod
    def _generate_raw_key() -> str:
        """Returns a cryptographically random API key like: ak_live_<40 hex chars>"""
        return f"ak_live_{secrets.token_hex(20)}"

    @staticmethod
    async def _hash_key(raw_key: str) -> str:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None,
            lambda: bcrypt.using(rounds=_BCRYPT_ROUNDS).hash(raw_key),
        )

    @staticmethod
    async def _verify_key(raw_key: str, key_hash: str) -> bool:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None,
            lambda: bcrypt.verify(raw_key, key_hash),
        )

    async def create_api_key(
        self, tenant_id: uuid.UUID, name: str | None = None
    ) -> tuple[ApiKey, str]:
        """Creates a new API key. Returns (ApiKey record, raw_key). Raw key shown once only."""
        raw_key = self._generate_raw_key()
        key_hash = await self._hash_key(raw_key)
        api_key = ApiKey(
            tenant_id=tenant_id,
            key_hash=key_hash,
            key_prefix=raw_key[:_KEY_PREFIX_LEN],
            name=name,
        )
        self._session.add(api_key)
        await self._session.flush()
        logger.info("api_key_created", tenant_id=str(tenant_id), key_id=str(api_key.id))
        return api_key, raw_key

    async def revoke_api_key(self, key_id: uuid.UUID) -> None:
        await self._session.execute(
            update(ApiKey)
            .where(ApiKey.id == key_id)
            .values(revoked_at=datetime.now(tz=timezone.utc))
        )
        logger.info("api_key_revoked", key_id=str(key_id))

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    async def resolve_tenant_from_api_key(self, raw_key: str) -> Tenant:
        """
        Validates raw_key and returns the associated active Tenant.
        Raises InvalidApiKeyError, TenantNotFoundError, or TenantInactiveError.
        Uses L1 cache to avoid bcrypt on every request.
        """
        # L1 cache hit — skip DB + bcrypt
        cached_tenant_id = key_cache.l1_get_tenant_for_key(raw_key)
        if cached_tenant_id is not None:
            tenant = await self.get_tenant(cached_tenant_id)
            if not tenant.is_active():
                raise TenantInactiveError(str(cached_tenant_id))
            return tenant

        prefix = raw_key[:_KEY_PREFIX_LEN]
        result = await self._session.execute(
            select(ApiKey)
            .where(ApiKey.key_prefix == prefix, ApiKey.revoked_at.is_(None))
        )
        candidates = list(result.scalars().all())

        for api_key in candidates:
            if await self._verify_key(raw_key, api_key.key_hash):
                # Update last_used_at without blocking the response
                await self._session.execute(
                    update(ApiKey)
                    .where(ApiKey.id == api_key.id)
                    .values(last_used_at=datetime.now(tz=timezone.utc))
                )
                tenant = await self.get_tenant(api_key.tenant_id)
                if not tenant.is_active():
                    raise TenantInactiveError(str(tenant.id))
                key_cache.l1_set_tenant_for_key(raw_key, tenant.id)
                return tenant

        raise InvalidApiKeyError("invalid or revoked API key")
