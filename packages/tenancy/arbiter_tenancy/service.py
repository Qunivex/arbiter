"""TenancyService: tenant + API-key management.

API keys are verified via constant-time HMAC-SHA256 lookup — no per-request
bcrypt scan, no key-prefix-collision sweep. The plaintext key is shown to the
operator exactly once at creation; only the HMAC digest is persisted.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timezone

import structlog
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from arbiter_shared.exceptions import (
    InvalidApiKeyError,
    TenantInactiveError,
    TenantNotFoundError,
)
from arbiter_tenancy.models import ApiKey, Tenant

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

_KEY_PREFIX = "ak_"
_KEY_PREFIX_LEN = 11  # "ak_" + first 8 chars of secret


def _hmac(secret: str, raw_key: str) -> str:
    return hmac.new(secret.encode(), raw_key.encode(), hashlib.sha256).hexdigest()


def _bcrypt_hash(password: str) -> str:
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _bcrypt_verify(password: str, hashed: str) -> bool:
    import bcrypt
    return bcrypt.checkpw(password.encode(), hashed.encode())


class TenancyService:
    def __init__(self, session: AsyncSession, key_secret: str) -> None:
        if not key_secret:
            raise ValueError("key_secret must be set (ARBITER_KEY_SECRET)")
        self._session = session
        self._secret = key_secret

    # ------------------------------------------------------------------ Tenants

    async def get_tenant(self, tenant_id: uuid.UUID) -> Tenant:
        result = await self._session.execute(select(Tenant).where(Tenant.id == tenant_id))
        tenant = result.scalar_one_or_none()
        if tenant is None:
            raise TenantNotFoundError(str(tenant_id))
        return tenant

    async def list_tenants(self) -> list[Tenant]:
        result = await self._session.execute(select(Tenant).order_by(Tenant.created_at))
        return list(result.scalars().all())

    async def create_tenant(self, name: str) -> Tenant:
        tenant = Tenant(name=name)
        self._session.add(tenant)
        await self._session.flush()
        logger.info("tenant_created", tenant_id=str(tenant.id), name=name)
        return tenant

    async def update_tenant(
        self,
        tenant_id: uuid.UUID,
        *,
        name: str | None = None,
        status: str | None = None,
    ) -> Tenant:
        tenant = await self.get_tenant(tenant_id)
        if name is not None:
            tenant.name = name
        if status is not None:
            if status not in {"active", "suspended"}:
                raise ValueError("status must be 'active' or 'suspended'")
            tenant.status = status
        # NOTE: status changes do NOT cascade. Children keep their own status.
        # Auth (`resolve_tenant_from_api_key`) walks tenant → agent → key and
        # rejects if any link is inactive, so reactivating the tenant restores
        # only the children that were active before.
        await self._session.flush()
        return tenant

    async def delete_tenant(self, tenant_id: uuid.UUID) -> None:
        tenant = await self.get_tenant(tenant_id)
        # Cascade: policies → api_keys → agents → tenant.
        # Models live in separate DeclarativeBases, so we cascade explicitly.
        await self._session.execute(
            text("DELETE FROM policy_bundles WHERE tenant_id = :t"),
            {"t": str(tenant_id)},
        )
        await self._session.execute(
            delete(ApiKey).where(ApiKey.tenant_id == tenant_id)
        )
        await self._session.execute(
            text("DELETE FROM agents WHERE tenant_id = :t"),
            {"t": str(tenant_id)},
        )
        await self._session.delete(tenant)
        await self._session.flush()
        logger.info("tenant_deleted", tenant_id=str(tenant_id))

    # ------------------------------------------------------------------ Tenant password

    async def set_tenant_password(self, tenant_id: uuid.UUID, password: str) -> None:
        tenant = await self.get_tenant(tenant_id)
        tenant.access_password_hash = _bcrypt_hash(password) if password else None
        await self._session.flush()
        logger.info("tenant_password_set", tenant_id=str(tenant_id))

    async def verify_tenant_password(self, tenant_id: uuid.UUID, password: str) -> bool:
        tenant = await self.get_tenant(tenant_id)
        if tenant.access_password_hash is None:
            return True  # no password set, always passes
        return _bcrypt_verify(password, tenant.access_password_hash)

    async def clear_tenant_password(self, tenant_id: uuid.UUID) -> None:
        tenant = await self.get_tenant(tenant_id)
        tenant.access_password_hash = None
        await self._session.flush()

    # ------------------------------------------------------------------ API keys

    def _generate_raw_key(self) -> str:
        return f"{_KEY_PREFIX}{secrets.token_urlsafe(32)}"

    async def create_api_key(
        self,
        tenant_id: uuid.UUID,
        name: str | None = None,
        agent_id: uuid.UUID | None = None,
        upstream_url: str | None = None,
    ) -> tuple[ApiKey, str]:
        await self.get_tenant(tenant_id)
        raw = self._generate_raw_key()
        api_key = ApiKey(
            tenant_id=tenant_id,
            agent_id=agent_id,
            key_lookup=_hmac(self._secret, raw),
            key_prefix=raw[:_KEY_PREFIX_LEN],
            name=name,
            status="active",
            upstream_url=upstream_url,
        )
        self._session.add(api_key)
        await self._session.flush()
        logger.info(
            "api_key_created",
            tenant_id=str(tenant_id),
            agent_id=str(agent_id) if agent_id else None,
            key_id=str(api_key.id),
        )
        return api_key, raw

    async def activate_api_key(self, key_id: uuid.UUID) -> None:
        await self._session.execute(
            update(ApiKey).where(ApiKey.id == key_id).values(status="active")
        )
        logger.info("api_key_activated", key_id=str(key_id))

    async def deactivate_api_key(self, key_id: uuid.UUID) -> None:
        await self._session.execute(
            update(ApiKey).where(ApiKey.id == key_id).values(status="inactive")
        )
        logger.info("api_key_deactivated", key_id=str(key_id))

    async def revoke_api_key(self, key_id: uuid.UUID) -> None:
        await self._session.execute(
            update(ApiKey)
            .where(ApiKey.id == key_id)
            .values(revoked_at=datetime.now(tz=timezone.utc))
        )
        logger.info("api_key_revoked", key_id=str(key_id))

    async def list_api_keys(
        self,
        tenant_id: uuid.UUID,
        agent_id: uuid.UUID | None = None,
    ) -> list[ApiKey]:
        q = (
            select(ApiKey)
            .where(ApiKey.tenant_id == tenant_id)
            .order_by(ApiKey.created_at)
        )
        if agent_id is not None:
            q = q.where(ApiKey.agent_id == agent_id)
        result = await self._session.execute(q)
        return list(result.scalars().all())

    async def get_api_key(self, key_id: uuid.UUID) -> ApiKey:
        result = await self._session.execute(
            select(ApiKey).where(ApiKey.id == key_id)
        )
        key = result.scalar_one_or_none()
        if key is None:
            raise InvalidApiKeyError(f"api key {key_id} not found")
        return key

    # ------------------------------------------------------------------ Auth

    async def resolve_tenant_from_api_key(self, raw_key: str) -> tuple[Tenant, ApiKey]:
        if not raw_key or not raw_key.startswith(_KEY_PREFIX):
            raise InvalidApiKeyError("malformed API key")
        digest = _hmac(self._secret, raw_key)
        result = await self._session.execute(
            select(ApiKey).where(ApiKey.key_lookup == digest, ApiKey.revoked_at.is_(None))
        )
        api_key = result.scalar_one_or_none()
        if api_key is None:
            raise InvalidApiKeyError("invalid or revoked API key")
        if api_key.status != "active":
            raise InvalidApiKeyError("API key is inactive")

        tenant = await self.get_tenant(api_key.tenant_id)
        if not tenant.is_active():
            raise TenantInactiveError(str(tenant.id))

        # If the key is tied to an agent, the agent must also be active.
        # Status lives in the agents table (separate DeclarativeBase) so we
        # use a raw query to avoid a cross-base ORM import.
        if api_key.agent_id is not None:
            row = (
                await self._session.execute(
                    text("SELECT status FROM agents WHERE id = :id"),
                    {"id": str(api_key.agent_id)},
                )
            ).first()
            if row is None or row[0] != "active":
                raise InvalidApiKeyError("agent is inactive")

        await self._session.execute(
            update(ApiKey)
            .where(ApiKey.id == api_key.id)
            .values(last_used_at=datetime.now(tz=timezone.utc))
        )
        return tenant, api_key
