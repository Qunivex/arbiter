"""The admin server — operator REST API + the dark-console UI.

Everything the UI can do exists as a documented JSON endpoint under /admin/v1
(API-first: the UI calls only this API, so GitOps/CLI automation is never
second-class). Auth is a signed session cookie (login) or the static
ARBITER_ADMIN_TOKEN header for CI/CLI clients.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from pathlib import Path
from typing import Any

from arbiter.config import Config
from arbiter.engine.conditions import PolicyValidationError
from arbiter.engine.linter import lint_source
from arbiter.httpkit import HttpError, Request, Router
from arbiter.notify import verify_callback
from arbiter.service import Arbiter
from arbiter.store import ApprovalError, NotFound

log = logging.getLogger("arbiter.admin")

COOKIE = "arbiter_admin_session"
_LOGIN_WINDOW_S, _LOGIN_MAX_FAILS = 60.0, 5


class _Sessions:
    """In-memory sessions with HMAC-signed cookie values."""

    def __init__(self, secret: str, ttl: int = 86_400) -> None:
        self._secret = secret.encode()
        self._ttl = ttl
        self._store: dict[str, dict[str, Any]] = {}

    def _sign(self, token: str) -> str:
        return hmac.new(self._secret, token.encode(), hashlib.sha256).hexdigest()

    def create(self, email: str) -> str:
        token = secrets.token_urlsafe(32)
        self._store[token] = {"email": email, "exp": time.time() + self._ttl}
        return f"{token}.{self._sign(token)}"

    def resolve(self, cookie_value: str | None) -> str | None:
        if not cookie_value or "." not in cookie_value:
            return None
        token, sig = cookie_value.rsplit(".", 1)
        if not hmac.compare_digest(sig, self._sign(token)):
            return None
        data = self._store.get(token)
        if data is None or time.time() > data["exp"]:
            self._store.pop(token, None)
            return None
        return data["email"]

    def destroy(self, cookie_value: str | None) -> None:
        if cookie_value and "." in cookie_value:
            self._store.pop(cookie_value.rsplit(".", 1)[0], None)


def build_router(arb: Arbiter, cfg: Config, ui_dir: Path | None = None) -> Router:
    router = Router()
    sessions = _Sessions(cfg.session_secret)
    login_fails: dict[str, list[float]] = {}

    if ui_dir and ui_dir.is_dir():
        router.static_dir = ui_dir

    # ── auth ──────────────────────────────────────────────────────────────────

    def require_admin(req: Request) -> str:
        if cfg.admin_token and req.headers.get("x-arbiter-admin-token") == cfg.admin_token:
            return "api-token"
        email = sessions.resolve(req.cookie(COOKIE))
        if email is None:
            raise HttpError(401, "authentication required")
        return email

    @router.route("POST", "/admin/v1/auth/login")
    def login(req: Request):
        now = time.time()
        fails = [t for t in login_fails.get(req.client_ip, []) if now - t < _LOGIN_WINDOW_S]
        login_fails[req.client_ip] = fails
        if len(fails) >= _LOGIN_MAX_FAILS:
            raise HttpError(429, "too many failed attempts; wait a minute")
        body = req.json()
        email_ok = secrets.compare_digest(body.get("email", ""), cfg.admin_email)
        pass_ok = secrets.compare_digest(body.get("password", ""), cfg.admin_password)
        if not (email_ok and pass_ok):
            fails.append(now)
            raise HttpError(401, "invalid credentials")
        cookie = sessions.create(body["email"])
        return 200, {"email": body["email"]}, {
            "Set-Cookie": f"{COOKIE}={cookie}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400"
        }

    @router.route("POST", "/admin/v1/auth/logout")
    def logout(req: Request):
        sessions.destroy(req.cookie(COOKIE))
        return 200, {"ok": True}, {
            "Set-Cookie": f"{COOKIE}=; HttpOnly; Path=/; Max-Age=0"}

    @router.route("GET", "/admin/v1/auth/me")
    def me(req: Request):
        return 200, {"email": require_admin(req)}

    # ── overview ──────────────────────────────────────────────────────────────

    @router.route("GET", "/admin/v1/overview")
    def overview(req: Request):
        require_admin(req)
        since = time.time() - 24 * 3600
        stats = arb.audit.stats(since=since)
        pending = arb.approvals.list(status="pending", limit=500)
        return 200, {
            "tenants": len(arb.tenants.list_tenants()),
            "stats_24h": stats,
            "pending_approvals": len(pending),
            "freezes": [vars(f) | {"scope": f.scope.value}
                        for f in arb.engine.freeze.list_all()],
            "proxies": arb.audit.proxy_statuses(),
        }

    # ── tenants ───────────────────────────────────────────────────────────────

    @router.route("GET", "/admin/v1/tenants")
    def list_tenants(req: Request):
        require_admin(req)
        return 200, arb.tenants.list_tenants()

    @router.route("POST", "/admin/v1/tenants")
    def create_tenant(req: Request):
        actor = require_admin(req)
        name = req.json().get("name", "").strip()
        if not name:
            raise HttpError(400, "name required")
        tenant = arb.tenants.create_tenant(name)
        arb.db.log_event(tenant_id=tenant["id"], type_="tenant_created",
                         actor=actor, payload={"name": name})
        return 201, tenant

    @router.route("GET", "/admin/v1/tenants/{tid}")
    def get_tenant(req: Request):
        require_admin(req)
        return 200, _or_404(lambda: arb.tenants.get_tenant(req.params["tid"]))

    @router.route("PATCH", "/admin/v1/tenants/{tid}")
    def patch_tenant(req: Request):
        require_admin(req)
        body = req.json()
        try:
            return 200, arb.tenants.update_tenant(
                req.params["tid"], name=body.get("name"), status=body.get("status"))
        except ValueError as exc:
            raise HttpError(400, str(exc)) from exc
        except NotFound as exc:
            raise HttpError(404, str(exc)) from exc

    @router.route("DELETE", "/admin/v1/tenants/{tid}")
    def delete_tenant(req: Request):
        actor = require_admin(req)
        _or_404(lambda: arb.tenants.delete_tenant(req.params["tid"]))
        arb.db.log_event(tenant_id=req.params["tid"], type_="tenant_deleted", actor=actor)
        return 200, {"ok": True}

    # ── agents ────────────────────────────────────────────────────────────────

    @router.route("GET", "/admin/v1/tenants/{tid}/agents")
    def list_agents(req: Request):
        require_admin(req)
        agents = arb.tenants.list_agents(req.params["tid"])
        frozen = {(f.scope.value, f.value) for f in arb.engine.freeze.list_all()}
        for a in agents:
            a["frozen"] = ("agent", a["name"]) in frozen
        return 200, agents

    @router.route("POST", "/admin/v1/tenants/{tid}/agents")
    def create_agent(req: Request):
        require_admin(req)
        body = req.json()
        if not body.get("name"):
            raise HttpError(400, "name required")
        try:
            return 201, arb.tenants.create_agent(
                req.params["tid"], body["name"], body.get("display_name"))
        except Exception as exc:
            raise HttpError(400, str(exc)) from exc

    @router.route("PATCH", "/admin/v1/tenants/{tid}/agents/{aid}")
    def patch_agent(req: Request):
        require_admin(req)
        body = req.json()
        try:
            return 200, arb.tenants.update_agent(
                req.params["aid"], display_name=body.get("display_name"),
                status=body.get("status"))
        except (NotFound, ValueError) as exc:
            raise HttpError(404 if isinstance(exc, NotFound) else 400, str(exc)) from exc

    @router.route("DELETE", "/admin/v1/tenants/{tid}/agents/{aid}")
    def delete_agent(req: Request):
        require_admin(req)
        _or_404(lambda: arb.tenants.delete_agent(req.params["aid"]))
        return 200, {"ok": True}

    # ── freeze (kill switch) ──────────────────────────────────────────────────

    @router.route("POST", "/admin/v1/freeze")
    def freeze(req: Request):
        actor = require_admin(req)
        body = req.json()
        scope, value = body.get("scope"), body.get("value")
        reason = body.get("reason", "")
        if scope not in ("tenant", "agent", "api_key") or not value:
            raise HttpError(400, "scope (tenant|agent|api_key) and value required")
        if not reason:
            raise HttpError(400, "a reason is required to freeze")
        arb.freeze(scope, value, reason=reason, actor=actor)
        return 200, {"ok": True}

    @router.route("POST", "/admin/v1/unfreeze")
    def unfreeze(req: Request):
        actor = require_admin(req)
        body = req.json()
        ok = arb.unfreeze(body.get("scope", ""), body.get("value", ""), actor=actor)
        return 200, {"ok": ok}

    @router.route("GET", "/admin/v1/freezes")
    def list_freezes(req: Request):
        require_admin(req)
        return 200, [vars(f) | {"scope": f.scope.value}
                     for f in arb.engine.freeze.list_all()]

    # ── api keys ──────────────────────────────────────────────────────────────

    @router.route("GET", "/admin/v1/tenants/{tid}/keys")
    def list_keys(req: Request):
        require_admin(req)
        keys = arb.tenants.list_api_keys(req.params["tid"])
        for k in keys:
            k.pop("key_lookup", None)
        return 200, keys

    @router.route("POST", "/admin/v1/tenants/{tid}/keys")
    def create_key(req: Request):
        actor = require_admin(req)
        body = req.json()
        try:
            key, raw = arb.tenants.create_api_key(
                req.params["tid"], name=body.get("name"), agent_id=body.get("agent_id"))
        except NotFound as exc:
            raise HttpError(404, str(exc)) from exc
        key.pop("key_lookup", None)
        arb.db.log_event(tenant_id=req.params["tid"], type_="api_key_created",
                         actor=actor, payload={"key_id": key["id"]})
        return 201, {**key, "raw_key": raw}   # shown exactly once

    @router.route("DELETE", "/admin/v1/tenants/{tid}/keys/{kid}")
    def revoke_key(req: Request):
        actor = require_admin(req)
        arb.tenants.revoke_api_key(req.params["kid"])
        arb.db.log_event(tenant_id=req.params["tid"], type_="api_key_revoked",
                         actor=actor, payload={"key_id": req.params["kid"]})
        return 200, {"ok": True}

    # ── policies: bundles + lint + simulate ───────────────────────────────────

    @router.route("GET", "/admin/v1/tenants/{tid}/policies")
    def list_policies(req: Request):
        require_admin(req)
        bundles = arb.policies.list_bundles(req.params["tid"])
        dep = arb.policies.get_deployment(req.params["tid"])
        for b in bundles:
            b["is_current"] = b["id"] == dep.get("current_bundle_id")
            b["is_shadow"] = b["id"] == dep.get("shadow_bundle_id")
        return 200, bundles

    @router.route("GET", "/admin/v1/tenants/{tid}/policies/{bid}")
    def get_policy(req: Request):
        require_admin(req)
        bundle = _or_404(lambda: arb.policies.get_bundle(req.params["bid"]))
        if bundle["tenant_id"] != req.params["tid"]:
            raise HttpError(404, "bundle not found")
        return 200, bundle

    @router.route("POST", "/admin/v1/tenants/{tid}/policies")
    def upload_policy(req: Request):
        actor = require_admin(req)
        body = req.json()
        source, version = body.get("source", ""), body.get("version", "")
        if not source or not version:
            raise HttpError(400, "source and version required")
        findings, _ = lint_source(source)
        errors = [f for f in findings if f.level == "error"]
        if errors:
            return 422, {"detail": "policy failed lint",
                         "findings": [f.as_dict() for f in findings]}
        try:
            bundle = arb.policies.upload_bundle(req.params["tid"], source, version, actor)
        except PolicyValidationError as exc:
            raise HttpError(422, str(exc)) from exc
        arb.db.log_event(tenant_id=req.params["tid"], type_="policy_uploaded",
                         actor=actor, payload={"bundle_id": bundle["id"], "version": version})
        return 201, {**bundle, "findings": [f.as_dict() for f in findings]}

    @router.route("DELETE", "/admin/v1/tenants/{tid}/policies/{bid}")
    def delete_policy(req: Request):
        require_admin(req)
        try:
            arb.policies.delete_bundle(req.params["tid"], req.params["bid"])
        except PolicyValidationError as exc:
            raise HttpError(409, str(exc)) from exc
        return 200, {"ok": True}

    @router.route("POST", "/admin/v1/lint")
    def lint(req: Request):
        require_admin(req)
        findings, policy = lint_source(req.json().get("source", ""))
        return 200, {"ok": not any(f.level == "error" for f in findings),
                     "findings": [f.as_dict() for f in findings],
                     "mode": policy.mode if policy else None}

    @router.route("POST", "/admin/v1/tenants/{tid}/simulate")
    def simulate(req: Request):
        require_admin(req)
        body = req.json()
        try:
            return 200, arb.simulate(
                req.params["tid"], body.get("source", ""),
                since=body.get("since"), limit=int(body.get("limit", 10_000)))
        except PolicyValidationError as exc:
            raise HttpError(422, str(exc)) from exc

    # ── deployments (the pointer) ─────────────────────────────────────────────

    @router.route("GET", "/admin/v1/tenants/{tid}/deployment")
    def get_deployment(req: Request):
        require_admin(req)
        dep = arb.policies.get_deployment(req.params["tid"])
        dep["history"] = arb.policies.history(req.params["tid"])
        return 200, dep

    @router.route("POST", "/admin/v1/tenants/{tid}/deploy")
    def deploy(req: Request):
        actor = require_admin(req)
        body = req.json()
        if not body.get("bundle_id"):
            raise HttpError(400, "bundle_id required")
        dep = _or_404(lambda: arb.policies.deploy(
            req.params["tid"], body["bundle_id"], actor=actor, note=body.get("note")))
        return 200, dep

    @router.route("POST", "/admin/v1/tenants/{tid}/rollback")
    def rollback(req: Request):
        actor = require_admin(req)
        return 200, _or_404(lambda: arb.policies.rollback(req.params["tid"], actor=actor))

    @router.route("POST", "/admin/v1/tenants/{tid}/shadow")
    def set_shadow(req: Request):
        actor = require_admin(req)
        return 200, _or_404(lambda: arb.policies.set_shadow(
            req.params["tid"], req.json().get("bundle_id"), actor=actor))

    @router.route("POST", "/admin/v1/tenants/{tid}/promote-shadow")
    def promote_shadow(req: Request):
        actor = require_admin(req)
        return 200, _or_404(lambda: arb.policies.promote_shadow(
            req.params["tid"], actor=actor))

    @router.route("GET", "/admin/v1/tenants/{tid}/shadow-diff")
    def shadow_diff(req: Request):
        require_admin(req)
        since = float(req.query["since"]) if "since" in req.query else None
        return 200, arb.audit.shadow_diff(req.params["tid"], since=since)

    @router.route("GET", "/admin/v1/tenants/{tid}/draft-from-traffic")
    def draft(req: Request):
        require_admin(req)
        since = float(req.query["since"]) if "since" in req.query else None
        return 200, {"source": arb.policies.draft_from_traffic(
            req.params["tid"], since=since)}

    # ── approvals ─────────────────────────────────────────────────────────────

    @router.route("GET", "/admin/v1/approvals")
    def list_approvals(req: Request):
        require_admin(req)
        return 200, arb.approvals.list(
            tenant_id=req.query.get("tenant_id"), status=req.query.get("status"),
            agent_id=req.query.get("agent_id"),
            limit=int(req.query.get("limit", "100")))

    @router.route("POST", "/admin/v1/approvals/{id}/resolve")
    def resolve_approval(req: Request):
        actor = require_admin(req)
        body = req.json()
        try:
            return 200, arb.approvals.resolve(
                req.params["id"], approved=bool(body.get("approve")),
                resolved_by=actor, note=body.get("note"))
        except ApprovalError as exc:
            raise HttpError(409, str(exc)) from exc
        except NotFound as exc:
            raise HttpError(404, str(exc)) from exc

    @router.route("GET", "/admin/v1/approvals/{id}/callback")
    def approval_callback(req: Request):
        """Signed one-click callback from Slack/webhook — no session needed."""
        op, exp, sig = (req.query.get(k, "") for k in ("op", "exp", "sig"))
        if op not in ("approve", "deny") or not verify_callback(
                cfg.webhook_secret, req.params["id"], op, exp, sig):
            raise HttpError(403, "invalid or expired callback signature")
        try:
            arb.approvals.resolve(req.params["id"], approved=(op == "approve"),
                                  resolved_by=f"webhook:{op}")
        except ApprovalError as exc:
            return 200, f"Approval already resolved: {exc}"
        except NotFound:
            raise HttpError(404, "approval not found") from None
        return 200, f"Done — request {op}d. You can close this tab."

    # ── audit ─────────────────────────────────────────────────────────────────

    @router.route("GET", "/admin/v1/audit")
    def audit(req: Request):
        require_admin(req)
        q = req.query
        return 200, arb.audit.query_decisions(
            tenant_id=q.get("tenant_id"), agent_id=q.get("agent_id"),
            verdict=q.get("verdict"), action=q.get("action"),
            since=float(q["since"]) if "since" in q else None,
            until=float(q["until"]) if "until" in q else None,
            deny_queue=q.get("deny_queue") == "1",
            limit=int(q.get("limit", "100")))

    @router.route("GET", "/admin/v1/audit/stats")
    def audit_stats(req: Request):
        require_admin(req)
        q = req.query
        return 200, arb.audit.stats(
            tenant_id=q.get("tenant_id"),
            since=float(q["since"]) if "since" in q else None)

    @router.route("GET", "/admin/v1/audit/{id}/explain")
    def audit_explain(req: Request):
        require_admin(req)
        out = arb.explain(req.params["id"])
        if out is None:
            raise HttpError(404, "decision not found")
        return 200, out

    @router.route("GET", "/admin/v1/tenants/{tid}/verify-chain")
    def verify_chain(req: Request):
        require_admin(req)
        return 200, arb.audit.verify_chain(req.params["tid"])

    # ── manifests / proxies / events ──────────────────────────────────────────

    @router.route("GET", "/admin/v1/tenants/{tid}/manifests")
    def list_manifests(req: Request):
        require_admin(req)
        return 200, arb.audit.list_manifests(req.params["tid"])

    @router.route("POST", "/admin/v1/manifests/{mid}/decide")
    def decide_manifest(req: Request):
        actor = require_admin(req)
        arb.audit.decide_manifest(req.params["mid"],
                                  approve=bool(req.json().get("approve")), actor=actor)
        return 200, {"ok": True}

    @router.route("GET", "/admin/v1/proxies")
    def proxies(req: Request):
        require_admin(req)
        return 200, arb.audit.proxy_statuses()

    @router.route("GET", "/admin/v1/events")
    def events(req: Request):
        require_admin(req)
        return 200, arb.db.query(
            "SELECT * FROM events ORDER BY created_at DESC LIMIT ?",
            (int(req.query.get("limit", "100")),))

    @router.route("GET", "/healthz")
    def healthz(req: Request):
        return 200, {"status": "ok", "service": "arbiter-admin"}

    return router


def _or_404(fn):
    try:
        return fn()
    except NotFound as exc:
        raise HttpError(404, str(exc)) from exc
