"""
Admin Server — placeholder for Week 1.
Full tenant/entitlement/policy routes added in Week 2+.
"""
from __future__ import annotations

from fastapi import FastAPI

app = FastAPI(
    title="Arbiter Admin",
    version="0.1.0",
    description="Admin API — tenant, entitlement, policy management",
)


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/admin/v1/status")
async def status() -> dict[str, str]:
    return {"status": "placeholder — full admin API coming in Week 2"}
