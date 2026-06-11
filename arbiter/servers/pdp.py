"""The PDP server — the decision API agents and proxies call.

    POST /v1/decide                  the hot path (Bearer ak_… key)
    GET  /v1/approvals/{id}          poll an approval
    GET  /v1/decisions/{id}/explain  why did I get that verdict?
    GET  /v1/policy/etag             cheap freshness check for local caches
    POST /v1/inspect                 response-side inspection (proxy)
    POST /v1/manifests/check         tool-manifest pinning (proxy)
    POST /v1/proxy/heartbeat         fail-open visibility (proxy)
    GET  /healthz

Fail-closed: every error path inside /v1/decide resolves to DENY before it
resolves to anything else.
"""
from __future__ import annotations

import logging
from typing import Any

from arbiter.config import Config
from arbiter.httpkit import HttpError, Request, Router
from arbiter.service import Arbiter
from arbiter.store import AuthError, NotFound

log = logging.getLogger("arbiter.pdp")


def _auth(arb: Arbiter, req: Request) -> dict[str, Any]:
    raw = req.bearer()
    if not raw:
        raise HttpError(401, "missing Bearer API key")
    try:
        return arb.tenants.resolve_api_key(raw)
    except AuthError as exc:
        raise HttpError(401, str(exc)) from exc


def build_router(arb: Arbiter, cfg: Config) -> Router:
    router = Router()

    @router.route("GET", "/healthz")
    def healthz(req: Request):
        return 200, {"status": "ok", "service": "arbiter-pdp"}

    @router.route("POST", "/v1/decide")
    def decide(req: Request):
        auth = _auth(arb, req)
        body = req.json()
        action = body.get("action")
        if not action or not isinstance(action, str):
            raise HttpError(400, "missing 'action'")
        params = body.get("params") or {}
        if not isinstance(params, dict):
            raise HttpError(400, "'params' must be an object")

        # Optional replay protection: callers send a unique X-Arbiter-Nonce.
        nonce = req.headers.get("x-arbiter-nonce")
        if cfg.replay_protection and not nonce:
            raise HttpError(400, "replay protection enabled: X-Arbiter-Nonce required")
        if nonce and not arb.audit.check_nonce(nonce):
            raise HttpError(409, "replayed request (nonce already seen)")

        verdict = arb.decide(
            tenant=auth["tenant"],
            api_key=auth["api_key"],
            bound_agent_name=auth["bound_agent_name"],
            agent_id=body.get("agent_id") or req.headers.get("x-arbiter-agent-id", ""),
            action=action,
            params=params,
            metadata=body.get("metadata") or {},
            explain=req.headers.get("x-arbiter-explain") == "1",
        )
        return 200, verdict.as_dict()

    @router.route("GET", "/v1/approvals/{id}")
    def get_approval(req: Request):
        auth = _auth(arb, req)
        try:
            approval = arb.approvals.get(req.params["id"])
        except NotFound as exc:
            raise HttpError(404, "approval not found") from exc
        if approval["tenant_id"] != auth["tenant"]["id"]:
            raise HttpError(403, "forbidden")
        return 200, {k: approval[k] for k in
                     ("id", "status", "action", "created_at", "expires_at",
                      "resolved_at", "resolved_by", "note")}

    @router.route("GET", "/v1/decisions/{id}/explain")
    def explain(req: Request):
        auth = _auth(arb, req)
        out = arb.explain(req.params["id"])
        if out is None or out["tenant_id"] != auth["tenant"]["id"]:
            raise HttpError(404, "decision not found")
        return 200, out

    @router.route("GET", "/v1/policy/etag")
    def policy_etag(req: Request):
        auth = _auth(arb, req)
        dep = arb.policies.get_deployment(auth["tenant"]["id"])
        return 200, {"etag": dep["etag"],
                     "deployed": dep["current_bundle_id"] is not None}

    @router.route("POST", "/v1/inspect")
    def inspect(req: Request):
        auth = _auth(arb, req)
        body = req.json()
        verdict = arb.inspect_response(
            tenant=auth["tenant"], api_key=auth["api_key"],
            agent_id=body.get("agent_id", ""), action=body.get("action", ""),
            params=body.get("params") or {}, result=body.get("result") or {},
        )
        return 200, verdict.as_dict()

    @router.route("POST", "/v1/manifests/check")
    def manifest_check(req: Request):
        auth = _auth(arb, req)
        body = req.json()
        status = arb.audit.check_manifest(
            auth["tenant"]["id"], body.get("upstream", "default"),
            body.get("hash", ""), body.get("tools") or [])
        return 200, {"status": status, "pinning_required": cfg.manifest_pinning}

    @router.route("POST", "/v1/proxy/heartbeat")
    def proxy_heartbeat(req: Request):
        _auth(arb, req)
        body = req.json()
        arb.audit.proxy_heartbeat(
            body.get("proxy_id", "proxy"), body.get("fail_mode", "closed"),
            int(body.get("fail_open_count", 0)))
        return 200, {"ok": True}

    return router
