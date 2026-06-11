"""PolicyService — upload, activate, deactivate, delete, cache, and load bundles."""
from __future__ import annotations

import uuid

import structlog
import yaml as _yaml
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from arbiter_policy.exceptions import PolicyNotFoundError, PolicyValidationError
from arbiter_policy.models import PolicyBundleRecord
from arbiter_policy.schema import PolicyBundle

try:
    import redis.asyncio as aioredis
except ImportError:
    aioredis = None  # type: ignore[assignment]

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

_CACHE_PREFIX = "arbiter:policy:"
_CACHE_TTL_S = 30


def _cache_key(tenant_id: uuid.UUID, api_key_id: uuid.UUID | None) -> str:
    if api_key_id:
        return f"{_CACHE_PREFIX}{tenant_id}:key:{api_key_id}"
    return f"{_CACHE_PREFIX}{tenant_id}"


class PolicyService:
    def __init__(
        self,
        session: AsyncSession,
        redis_client: "aioredis.Redis | None" = None,
    ) -> None:
        self._session = session
        self._redis = redis_client

    # ── read ──────────────────────────────────────────────────────────────

    async def get_active_bundle(
        self,
        tenant_id: uuid.UUID,
        api_key_id: uuid.UUID | None = None,
    ) -> PolicyBundle:
        """Return the active policy for this API key. Raises PolicyNotFoundError (default deny) if none found."""
        cache_key = _cache_key(tenant_id, api_key_id)

        if self._redis:
            raw = await self._redis.get(cache_key)
            if raw:
                return PolicyBundle.model_validate_json(raw)

        result = await self._session.execute(
            select(PolicyBundleRecord).where(
                PolicyBundleRecord.tenant_id == tenant_id,
                PolicyBundleRecord.api_key_id == api_key_id,
                PolicyBundleRecord.is_active.is_(True),
            )
        )
        record = result.scalar_one_or_none()
        if record is None:
            raise PolicyNotFoundError(f"no active policy for api key {api_key_id}")

        bundle = PolicyBundle.model_validate(record.parsed_json)
        if self._redis:
            await self._redis.setex(cache_key, _CACHE_TTL_S, bundle.model_dump_json())
        return bundle

    async def get_bundle(self, bundle_id: uuid.UUID) -> PolicyBundleRecord:
        result = await self._session.execute(
            select(PolicyBundleRecord).where(PolicyBundleRecord.id == bundle_id)
        )
        record = result.scalar_one_or_none()
        if record is None:
            raise PolicyNotFoundError(f"bundle {bundle_id} not found")
        return record

    async def list_bundles(
        self,
        tenant_id: uuid.UUID,
        api_key_id: uuid.UUID | None = None,
    ) -> list[PolicyBundleRecord]:
        q = (
            select(PolicyBundleRecord)
            .where(
                PolicyBundleRecord.tenant_id == tenant_id,
                PolicyBundleRecord.api_key_id == api_key_id,
            )
            .order_by(PolicyBundleRecord.uploaded_at.desc())
        )
        result = await self._session.execute(q)
        return list(result.scalars().all())

    # ── write ─────────────────────────────────────────────────────────────

    async def upload_bundle(
        self,
        tenant_id: uuid.UUID,
        yaml_source: str,
        version: str,
        api_key_id: uuid.UUID,
        uploaded_by: str | None = None,
    ) -> PolicyBundleRecord:
        if len(yaml_source) > 256 * 1024:
            raise PolicyValidationError("policy YAML too large (>256KB)")
        try:
            raw = _yaml.safe_load(yaml_source)
        except _yaml.YAMLError as exc:
            raise PolicyValidationError(f"invalid YAML: {exc}") from exc
        if not isinstance(raw, dict):
            raise PolicyValidationError("policy must be a YAML mapping")
        try:
            bundle = PolicyBundle.model_validate(raw)
        except Exception as exc:
            raise PolicyValidationError(f"schema error: {exc}") from exc

        record = PolicyBundleRecord(
            tenant_id=tenant_id,
            api_key_id=api_key_id,
            version=version,
            yaml_source=yaml_source,
            parsed_json=bundle.model_dump(mode="json"),
            is_active=False,
            uploaded_by=uploaded_by,
        )
        self._session.add(record)
        await self._session.flush()
        logger.info("policy_uploaded", tenant_id=str(tenant_id), api_key_id=str(api_key_id), version=version)
        return record

    async def activate_bundle(
        self, tenant_id: uuid.UUID, bundle_id: uuid.UUID
    ) -> PolicyBundleRecord:
        result = await self._session.execute(
            select(PolicyBundleRecord).where(
                PolicyBundleRecord.id == bundle_id,
                PolicyBundleRecord.tenant_id == tenant_id,
            )
        )
        record = result.scalar_one_or_none()
        if record is None:
            raise PolicyNotFoundError(f"bundle {bundle_id} not found")

        # Only one bundle per API key can be active — deactivate any existing one
        await self._session.execute(
            update(PolicyBundleRecord)
            .where(
                PolicyBundleRecord.tenant_id == tenant_id,
                PolicyBundleRecord.api_key_id == record.api_key_id,
            )
            .values(is_active=False)
        )
        record.is_active = True
        await self._session.flush()

        await self._invalidate_cache(tenant_id, record.api_key_id)
        logger.info("policy_activated", tenant_id=str(tenant_id), api_key_id=str(record.api_key_id), version=record.version)
        return record

    async def deactivate_bundle(
        self, tenant_id: uuid.UUID, bundle_id: uuid.UUID
    ) -> PolicyBundleRecord:
        result = await self._session.execute(
            select(PolicyBundleRecord).where(
                PolicyBundleRecord.id == bundle_id,
                PolicyBundleRecord.tenant_id == tenant_id,
            )
        )
        record = result.scalar_one_or_none()
        if record is None:
            raise PolicyNotFoundError(f"bundle {bundle_id} not found")

        record.is_active = False
        await self._session.flush()

        await self._invalidate_cache(tenant_id, record.api_key_id)
        logger.info(
            "policy_deactivated",
            tenant_id=str(tenant_id),
            api_key_id=str(record.api_key_id),
            version=record.version,
        )
        return record

    async def delete_bundle(
        self, tenant_id: uuid.UUID, bundle_id: uuid.UUID
    ) -> None:
        result = await self._session.execute(
            select(PolicyBundleRecord).where(
                PolicyBundleRecord.id == bundle_id,
                PolicyBundleRecord.tenant_id == tenant_id,
            )
        )
        record = result.scalar_one_or_none()
        if record is None:
            raise PolicyNotFoundError(f"bundle {bundle_id} not found")
        if record.is_active:
            raise PolicyValidationError(
                "cannot delete an active policy bundle; deactivate it first"
            )
        await self._session.delete(record)
        await self._session.flush()
        logger.info("policy_deleted", tenant_id=str(tenant_id), bundle_id=str(bundle_id))

    # ── internal ──────────────────────────────────────────────────────────

    async def _invalidate_cache(self, tenant_id: uuid.UUID, api_key_id: uuid.UUID | None) -> None:
        if self._redis:
            await self._redis.delete(_cache_key(tenant_id, api_key_id))
