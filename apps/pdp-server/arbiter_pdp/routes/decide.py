from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel

from arbiter_pdp.auth import CurrentTenant
from arbiter_shared.verdicts import Verdict

router = APIRouter()


class DecisionRequest(BaseModel):
    agent_id: str
    action: str
    params: dict[str, Any] = {}
    metadata: dict[str, Any] | None = None


@router.post("/v1/decide", response_model=Verdict)
async def decide(
    body: DecisionRequest,
    request: Request,
    tenant: CurrentTenant,
) -> Verdict:
    pdp = request.app.state.pdp
    return await pdp.decide(
        tenant=tenant,
        agent_id=body.agent_id,
        action=body.action,
        params=body.params,
        request_metadata=body.metadata or {},
    )
