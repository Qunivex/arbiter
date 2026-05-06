"""
L1 (in-process) + L2 (Redis) caching for tenant and API key lookups.
L1 TTL: 5 seconds.  L2 TTL: 60 seconds.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any

import structlog

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

# L1 cache: sha256(raw_key) -> {"tenant_id": str, "key_id": str, "ts": float}
_key_cache: dict[str, dict[str, Any]] = {}
_L1_TTL = 5.0  # seconds


def _cache_key_for(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def l1_get_tenant_for_key(raw_key: str) -> uuid.UUID | None:
    ck = _cache_key_for(raw_key)
    entry = _key_cache.get(ck)
    if entry and (time.monotonic() - entry["ts"]) < _L1_TTL:
        return uuid.UUID(entry["tenant_id"])
    if entry:
        del _key_cache[ck]
    return None


def l1_set_tenant_for_key(raw_key: str, tenant_id: uuid.UUID) -> None:
    ck = _cache_key_for(raw_key)
    _key_cache[ck] = {"tenant_id": str(tenant_id), "ts": time.monotonic()}


def l1_invalidate_key(raw_key: str) -> None:
    ck = _cache_key_for(raw_key)
    _key_cache.pop(ck, None)


def l1_clear() -> None:
    _key_cache.clear()
