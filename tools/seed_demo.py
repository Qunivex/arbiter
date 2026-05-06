"""
Seed script: creates two demo tenants with API keys and prints the raw keys.
Run after migrations:
    uv run python tools/seed_demo.py
"""
from __future__ import annotations

import asyncio
import os
import sys

# Ensure packages are importable when run from repo root
sys.path.insert(0, ".")

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from arbiter_tenancy.service import TenancyService

DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql+asyncpg://arbiter:arbiter@localhost:5432/arbiter",
)

TENANTS = [
    {"name": "Acme Corp", "plan": "starter"},
    {"name": "Globex AI", "plan": "growth"},
]


async def main() -> None:
    engine = create_async_engine(DATABASE_URL, echo=False)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    print("=" * 60)
    print("Arbiter — demo seed")
    print("=" * 60)

    async with factory() as session:
        svc = TenancyService(session)

        for spec in TENANTS:
            tenant = await svc.create_tenant(
                name=spec["name"],
                billing_plan=spec["plan"],
                created_by="seed_script",
            )
            api_key_record, raw_key = await svc.create_api_key(
                tenant_id=tenant.id,
                name="default",
            )
            await session.commit()

            print(f"\nTenant  : {tenant.name}")
            print(f"  ID    : {tenant.id}")
            print(f"  Plan  : {tenant.billing_plan}")
            print(f"  API key (save this — shown once): {raw_key}")

    print("\n" + "=" * 60)
    print("Seed complete. Use the keys above with:")
    print('  curl -H "Authorization: Bearer <key>" \\')
    print("       -X POST http://localhost:8000/v1/decide \\")
    print("       -H 'Content-Type: application/json' \\")
    print('       -d \'{"agent_id":"demo","action":"send_email","params":{}}\'')
    print("=" * 60)

    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
