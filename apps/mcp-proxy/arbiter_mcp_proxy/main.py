"""Arbiter MCP Proxy.

Sits between an MCP client (an AI agent) and an upstream MCP server. Every
`tools/call` is gated through the Arbiter PDP — only ALLOW (or TRANSFORM, with
overridden args) is forwarded upstream. DENY and unresolved REQUIRE_APPROVAL
return JSON-RPC errors.

Auth: the agent sends `Authorization: Bearer <arbiter_api_key>`. The proxy
forwards that to the PDP, which resolves the tenant. Optional headers:
  X-Arbiter-Agent-Id   identifier for the agent (default: "default")

Configuration (env, all prefixed ARBITER_):
  PDP_URL              required, e.g. http://pdp:8000
  UPSTREAM_URL         required, e.g. http://my-mcp-server:9001/mcp
  UPSTREAM_AUTH        optional, full Authorization header to send upstream
  FAIL_MODE            "closed" (default) | "open"
  APPROVAL_WAIT_SECONDS  how long to poll on REQUIRE_APPROVAL (default 0 = return immediately)
  APPROVAL_POLL_INTERVAL  seconds between polls (default 2.0)
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import structlog
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic_settings import BaseSettings, SettingsConfigDict

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class ProxySettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ARBITER_", extra="ignore")

    pdp_url: str = "http://localhost:8000"
    upstream_url: str = ""
    upstream_auth: str | None = None
    fail_mode: str = "closed"
    approval_wait_seconds: float = 0.0
    approval_poll_interval: float = 2.0
    request_timeout: float = 30.0


settings = ProxySettings()
_client: httpx.AsyncClient | None = None


def _client_get() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=settings.request_timeout)
    return _client


def _err(rpc_id: Any, code: int, message: str, data: Any = None) -> dict:
    e: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": rpc_id, "error": e}


async def _decide(api_key: str, agent_id: str, action: str, params: dict) -> dict:
    try:
        r = await _client_get().post(
            f"{settings.pdp_url.rstrip('/')}/v1/decide",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"agent_id": agent_id, "action": action, "params": params},
        )
        if r.status_code == 401:
            raise HTTPException(status_code=401, detail="invalid Arbiter API key")
        if r.status_code == 403:
            raise HTTPException(status_code=403, detail="tenant inactive")
        r.raise_for_status()
        return r.json()
    except HTTPException:
        raise
    except Exception as exc:
        if settings.fail_mode == "open":
            logger.warning("pdp_unreachable_fail_open", error=str(exc))
            return {"type": "ALLOW", "reason": "fail-open: PDP unreachable"}
        logger.error("pdp_unreachable_fail_closed", error=str(exc))
        raise HTTPException(status_code=503, detail="PDP unreachable") from exc


async def _poll_approval(api_key: str, approval_id: str) -> str:
    deadline = asyncio.get_event_loop().time() + settings.approval_wait_seconds
    while True:
        r = await _client_get().get(
            f"{settings.pdp_url.rstrip('/')}/v1/approvals/{approval_id}",
            headers={"Authorization": f"Bearer {api_key}"},
        )
        r.raise_for_status()
        status = r.json().get("status", "pending")
        if status != "pending":
            return status
        if asyncio.get_event_loop().time() >= deadline:
            return "pending"
        await asyncio.sleep(settings.approval_poll_interval)


async def _forward(body: dict) -> dict:
    headers = {"Content-Type": "application/json"}
    if settings.upstream_auth:
        headers["Authorization"] = settings.upstream_auth
    r = await _client_get().post(settings.upstream_url, headers=headers, json=body)
    r.raise_for_status()
    return r.json()


app = FastAPI(title="Arbiter MCP Proxy", version="0.2.0")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


def _verdict_headers(
    verdict_type: str,
    *,
    reason: str | None = None,
    transformed_args: dict | None = None,
    approval_id: str | None = None,
) -> dict[str, str]:
    """Build the X-Arbiter-* response headers carrying the verdict.

    Headers are the source of truth for the verdict so clients don't have to
    diff request vs response bodies to detect TRANSFORM. Header values are
    constrained to ASCII; the transformed-args header is compact JSON.
    """
    h: dict[str, str] = {"X-Arbiter-Verdict": verdict_type}
    if reason:
        # Strip non-ASCII to stay header-safe.
        h["X-Arbiter-Reason"] = reason.encode("ascii", "replace").decode("ascii")
    if transformed_args is not None:
        h["X-Arbiter-Transformed-Args"] = json.dumps(transformed_args, separators=(",", ":"))
    if approval_id:
        h["X-Arbiter-Approval-Id"] = approval_id
    return h


@app.post("/mcp")
async def mcp(
    request: Request,
    authorization: str | None = Header(default=None),
    x_arbiter_agent_id: str | None = Header(default=None),
) -> JSONResponse:
    if not settings.upstream_url:
        raise HTTPException(status_code=500, detail="ARBITER_UPSTREAM_URL not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing Bearer api key")

    api_key = authorization[len("Bearer "):].strip()
    agent_id = x_arbiter_agent_id or "default"

    body = await request.json()
    method = body.get("method")
    rpc_id = body.get("id")
    params = body.get("params") or {}

    # Pass-through methods (initialize, tools/list, ping, etc.) — no verdict
    # to attach, no headers to set.
    if method != "tools/call":
        try:
            return JSONResponse(content=await _forward(body))
        except httpx.HTTPError as exc:
            return JSONResponse(content=_err(rpc_id, -32000, f"upstream error: {exc}"))

    tool_name = params.get("name")
    arguments = params.get("arguments") or {}
    if not tool_name:
        return JSONResponse(content=_err(rpc_id, -32602, "tools/call: missing 'name'"))

    verdict = await _decide(api_key, agent_id, tool_name, arguments)
    vtype = verdict.get("type")
    reason = verdict.get("reason")

    if vtype == "ALLOW":
        return JSONResponse(
            content=await _forward(body),
            headers=_verdict_headers("ALLOW", reason=reason),
        )

    if vtype == "TRANSFORM":
        transformed = verdict.get("transformed_params") or arguments
        body["params"]["arguments"] = transformed
        return JSONResponse(
            content=await _forward(body),
            headers=_verdict_headers("TRANSFORM", reason=reason, transformed_args=transformed),
        )

    if vtype == "REQUIRE_APPROVAL":
        approval_id = verdict.get("approval_request_id")
        if approval_id and settings.approval_wait_seconds > 0:
            status = await _poll_approval(api_key, approval_id)
            if status == "approved":
                # Approval resolved — the effective verdict is now ALLOW, but
                # we keep the approval id in the headers for auditability.
                return JSONResponse(
                    content=await _forward(body),
                    headers=_verdict_headers("ALLOW", reason=reason, approval_id=approval_id),
                )
            return JSONResponse(
                content=_err(
                    rpc_id, -32001, f"approval {status}",
                    {"approval_id": approval_id, "status": status, "reason": reason},
                ),
                headers=_verdict_headers("REQUIRE_APPROVAL", reason=reason, approval_id=approval_id),
            )
        return JSONResponse(
            content=_err(
                rpc_id, -32001, "approval required",
                {"approval_id": approval_id, "reason": reason},
            ),
            headers=_verdict_headers("REQUIRE_APPROVAL", reason=reason, approval_id=approval_id),
        )

    # DENY or unknown verdict
    return JSONResponse(
        content=_err(
            rpc_id, -32002, "denied by policy",
            {"reason": reason, "request_id": verdict.get("request_id")},
        ),
        headers=_verdict_headers("DENY", reason=reason),
    )


@app.on_event("shutdown")
async def _shutdown() -> None:
    if _client is not None:
        await _client.aclose()
