"""Seed a demo tenant + sample policy + API key. Prints the raw key once.

Run after migrations:
    uv run python tools/seed_demo.py
"""
from __future__ import annotations

import asyncio
import os

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from arbiter_policy.service import PolicyService
from arbiter_tenancy.service import TenancyService

DATABASE_URL = os.environ.get(
    "ARBITER_DATABASE_URL",
    "postgresql+asyncpg://arbiter:arbiter@localhost:5432/arbiter",
)
KEY_SECRET = os.environ.get("ARBITER_KEY_SECRET", "dev-key-secret-change-in-prod-please")

DEMO_POLICY = """
version: "v1"
rules:
  - name: allow_safe_reads
    when:
      - field: action
        op: in
        value: [list_users, get_user, search_orders]
    verdict: ALLOW
    reason: read-only operations are safe

  - name: cap_large_refunds
    when:
      - field: action
        op: eq
        value: process_refund
      - field: params.amount
        op: gt
        value: 500
    verdict: TRANSFORM
    transform:
      amount: 500
    reason: refund cap

  - name: approve_huge_refunds
    when:
      - field: params.amount
        op: gt
        value: 5000
    verdict: REQUIRE_APPROVAL
    reason: large refund requires manager approval

  - name: default_deny
    verdict: DENY
    reason: not on the allow list
""".strip()


async def main() -> None:
    engine = create_async_engine(DATABASE_URL)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async with factory() as session:
        tenancy = TenancyService(session, key_secret=KEY_SECRET)
        policy = PolicyService(session)

        tenant = await tenancy.create_tenant(name="Demo Co.")
        api_key, raw = await tenancy.create_api_key(tenant.id, name="seed")
        bundle = await policy.upload_bundle(
            tenant_id=tenant.id,
            yaml_source=DEMO_POLICY,
            version="v1",
            uploaded_by="seed",
        )
        await policy.activate_bundle(tenant.id, bundle.id)
        await session.commit()

    print("Demo tenant seeded.")
    print(f"  tenant_id : {tenant.id}")
    print(f"  api_key   : {raw}    (save now — it will not be shown again)")
    print()
    print("Try it:")
    print(
        f"  curl -s http://localhost:8000/v1/decide \\\n"
        f"    -H 'Authorization: Bearer {raw}' \\\n"
        f"    -H 'Content-Type: application/json' \\\n"
        f"    -d '{{\"agent_id\":\"demo\",\"action\":\"process_refund\",\"params\":{{\"amount\":750}}}}'"
    )

    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
