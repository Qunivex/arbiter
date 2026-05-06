"""
Integration tests for POST /v1/decide.
These run against real postgres + redis (docker-compose.test.yml).
"""
from __future__ import annotations

import uuid

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from arbiter_audit_basic.models import Decision
from arbiter_tenancy.service import TenancyService

pytestmark = pytest.mark.anyio


@pytest_asyncio.fixture
async def tenant_with_key(session_factory: async_sessionmaker) -> tuple[str, str]:  # type: ignore[type-arg]
    """Creates a fresh tenant + API key; returns (tenant_id_str, raw_key)."""
    async with session_factory() as session:
        svc = TenancyService(session)
        tenant = await svc.create_tenant(name=f"Test Tenant {uuid.uuid4().hex[:6]}")
        _, raw_key = await svc.create_api_key(tenant.id, name="test")
        await session.commit()
        return str(tenant.id), raw_key


async def test_decide_returns_allow(
    pdp_client: AsyncClient,
    tenant_with_key: tuple[str, str],
) -> None:
    tenant_id, raw_key = tenant_with_key
    resp = await pdp_client.post(
        "/v1/decide",
        json={"agent_id": "test-bot", "action": "send_email", "params": {"to": "x@y.com"}},
        headers={"Authorization": f"Bearer {raw_key}"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["type"] == "ALLOW"
    assert "request_id" in body
    assert "latency_ms" in body
    assert body["latency_ms"] < 100  # acceptance criterion: < 100ms


async def test_two_tenants_get_separate_decisions(
    pdp_client: AsyncClient,
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    async with session_factory() as session:
        svc = TenancyService(session)

        t1 = await svc.create_tenant(name="Tenant Alpha")
        _, key1 = await svc.create_api_key(t1.id)

        t2 = await svc.create_tenant(name="Tenant Beta")
        _, key2 = await svc.create_api_key(t2.id)

        await session.commit()

    payload = {"agent_id": "bot", "action": "delete_record", "params": {}}

    r1 = await pdp_client.post(
        "/v1/decide", json=payload, headers={"Authorization": f"Bearer {key1}"}
    )
    r2 = await pdp_client.post(
        "/v1/decide", json=payload, headers={"Authorization": f"Bearer {key2}"}
    )

    assert r1.status_code == 200
    assert r2.status_code == 200
    # Different request IDs
    assert r1.json()["request_id"] != r2.json()["request_id"]


async def test_invalid_key_returns_401(pdp_client: AsyncClient) -> None:
    resp = await pdp_client.post(
        "/v1/decide",
        json={"agent_id": "bot", "action": "x", "params": {}},
        headers={"Authorization": "Bearer ak_live_invalid000000000000000000000000000000"},
    )
    assert resp.status_code == 401


async def test_missing_auth_returns_422(pdp_client: AsyncClient) -> None:
    resp = await pdp_client.post(
        "/v1/decide",
        json={"agent_id": "bot", "action": "x", "params": {}},
    )
    # FastAPI returns 422 for missing required header
    assert resp.status_code == 422


async def test_healthz(pdp_client: AsyncClient) -> None:
    resp = await pdp_client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


async def test_decisions_persisted(
    pdp_client: AsyncClient,
    tenant_with_key: tuple[str, str],
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    tenant_id, raw_key = tenant_with_key
    resp = await pdp_client.post(
        "/v1/decide",
        json={"agent_id": "audit-bot", "action": "send_sms", "params": {"to": "+1555"}},
        headers={"Authorization": f"Bearer {raw_key}"},
    )
    assert resp.status_code == 200
    request_id = resp.json()["request_id"]

    # Give the async writer a moment to flush
    import asyncio
    await asyncio.sleep(1.5)

    async with session_factory() as session:
        result = await session.execute(
            select(Decision).where(Decision.id == uuid.UUID(request_id))
        )
        decision = result.scalar_one_or_none()

    assert decision is not None
    assert decision.agent_id == "audit-bot"
    assert decision.action == "send_sms"
    assert decision.verdict == "ALLOW"
    assert str(decision.tenant_id) == tenant_id
