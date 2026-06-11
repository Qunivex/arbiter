"""The Arbiter service — one object wiring the engine to the stores.

This is the whole decision pipeline, in order:

    auth (server layer) → identity binding → policy load → grant check
    → engine (freeze / rules / limits / content / behavior)
    → approval creation → shadow evaluation → durable hash-chained audit

Both servers (PDP and admin) and the offline simulator construct one
`Arbiter` and call methods on it. There is no other path to a verdict.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Callable

from arbiter.engine.behavior import BehaviorLayer
from arbiter.engine.context import Ctx, Decision, Verdict
from arbiter.engine.engine import DecisionEngine
from arbiter.engine.freeze import FreezeRegistry, FreezeScope
from arbiter.engine.limits import LimitLayer
from arbiter.engine.policy import Policy, load_policy
from arbiter.engine.content import redact, scan
from arbiter.store import (
    ApprovalStore,
    AuditStore,
    Database,
    PolicyStore,
    SqliteBaselineStore,
    SqliteCounterStore,
    SqliteFreezeStore,
    TenantStore,
)

log = logging.getLogger("arbiter.service")


class Arbiter:
    def __init__(
        self,
        db: Database,
        *,
        key_secret: str,
        audit_secret: str,
        on_approval_created: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.db = db
        self.tenants = TenantStore(db, key_secret)
        self.policies = PolicyStore(db)
        self.approvals = ApprovalStore(db)
        self.audit = AuditStore(db, audit_secret)
        self.engine = DecisionEngine(
            freeze=FreezeRegistry(SqliteFreezeStore(db)),
            limits=LimitLayer(SqliteCounterStore(db)),
            behavior=BehaviorLayer(SqliteBaselineStore(db)),
        )
        self._on_approval_created = on_approval_created

    # ── the decision path ─────────────────────────────────────────────────────

    def decide(
        self,
        *,
        tenant: dict[str, Any],
        api_key: dict[str, Any],
        bound_agent_name: str | None,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        metadata: dict[str, Any] | None = None,
        explain: bool = False,
    ) -> Verdict:
        t0 = time.perf_counter()
        meta = dict(metadata or {})
        tenant_id = tenant["id"]

        # Identity binding: a key bound to an agent overrides the claimed id.
        if bound_agent_name is not None:
            if agent_id and agent_id != bound_agent_name:
                meta["claimed_agent_id"] = agent_id
            agent_id = bound_agent_name
            meta["agent_verified"] = True
        agent_id = agent_id or "default"

        ctx = Ctx(tenant_id=tenant_id, agent_id=agent_id, action=action,
                  params=params, metadata=meta, api_key_id=api_key["id"])

        loaded = self.policies.get_active_policy(tenant_id)
        if loaded is None:
            verdict = Verdict(Decision.DENY, "no deployed policy (default deny)",
                              policy_version="none")
            self._persist(ctx, verdict, params)
            return verdict
        policy, etag = loaded

        verdict = self.engine.decide(policy, ctx, explain=explain)
        verdict.policy_etag = etag

        # One-time execution grants: a previously-approved identical call
        # (same tenant, agent, action, exact params) converts to ALLOW once.
        if verdict.decision == Decision.REQUIRE_APPROVAL:
            grant = self.approvals.consume_grant(tenant_id, agent_id, action, params)
            if grant is not None:
                verdict.decision = Decision.ALLOW
                verdict.reason = f"approved: grant {grant['id'][:8]} consumed (single-use)"
                verdict.matched_layer = "grants"
            else:
                ra = self._approval_settings(policy, verdict.matched_rule)
                approval = self.approvals.create(
                    tenant_id=tenant_id, agent_id=agent_id, action=action,
                    params=self._safe_params(policy, params), reason=verdict.reason,
                    timeout_minutes=ra["timeout_minutes"], api_key_id=api_key["id"],
                    grant_ttl=ra["grant_ttl_seconds"],
                )
                verdict.approval_id = approval["id"]
                if self._on_approval_created is not None:
                    try:
                        self._on_approval_created(approval)
                    except Exception:
                        log.warning("approval_notify_failed", exc_info=True)

        # Shadow: evaluate the candidate bundle; never affect the live verdict.
        try:
            shadow_policy = self.policies.get_shadow_policy(tenant_id)
            if shadow_policy is not None:
                shadow = self.engine.decide(shadow_policy, ctx)
                self.audit.write_shadow_result(
                    decision_id=verdict.request_id, tenant_id=tenant_id,
                    agent_id=agent_id, action=action, live=verdict, shadow=shadow)
        except Exception:
            log.warning("shadow_eval_failed", exc_info=True)

        self._persist(ctx, verdict, params, policy)
        verdict.timings = verdict.timings or []
        # Total wall time including stores (the engine timings cover layers only).
        meta["total_ms"] = round((time.perf_counter() - t0) * 1000, 3)
        return verdict

    def inspect_response(self, *, tenant: dict[str, Any], api_key: dict[str, Any],
                         agent_id: str, action: str, params: dict[str, Any],
                         result: dict[str, Any]) -> Verdict:
        """Response-side inspection (proxy calls this when the verdict said so)."""
        loaded = self.policies.get_active_policy(tenant["id"])
        if loaded is None:
            return Verdict(Decision.DENY, "no deployed policy (default deny)")
        policy, etag = loaded
        ctx = Ctx(tenant_id=tenant["id"], agent_id=agent_id or "default",
                  action=action, params=params, api_key_id=api_key["id"])
        verdict = self.engine.inspect_response(policy, ctx, result)
        verdict.policy_etag = etag
        if verdict.decision != Decision.ALLOW:
            self._persist(ctx, verdict, params, policy,
                          metadata={"phase": "response"})
        return verdict

    # ── explanations ──────────────────────────────────────────────────────────

    def explain(self, decision_id: str) -> dict[str, Any] | None:
        """Reconstruct why a stored decision happened: re-evaluate the bundle
        that was live at that etag with tracing on. Bundles are immutable, so
        the re-evaluation is deterministic (modulo time/limit-state layers)."""
        row = self.audit.get_decision(decision_id)
        if row is None:
            return None
        source = self._bundle_source_at_etag(row["tenant_id"], row["policy_etag"])
        trace = None
        if source is not None:
            try:
                policy = load_policy(source)
                ctx = Ctx(tenant_id=row["tenant_id"], agent_id=row["agent_id"],
                          action=row["action"], params=row["params"],
                          metadata=row["metadata"], now=row["issued_at"])
                replay = DecisionEngine().decide(policy, ctx, explain=True)
                trace = [
                    {"rule": t.rule, "matched": t.matched, "conditions": t.conditions}
                    for t in (replay.trace or [])
                ]
            except Exception:
                log.warning("explain_replay_failed", exc_info=True)
        return {**row, "trace": trace}

    def _bundle_source_at_etag(self, tenant_id: str, etag: int) -> str | None:
        row = self.db.one(
            "SELECT to_bundle FROM policy_deployment_history WHERE tenant_id=?"
            " AND etag_after<=? AND event IN ('deploy','rollback','promote')"
            " ORDER BY etag_after DESC LIMIT 1", (tenant_id, etag))
        if row is None or row["to_bundle"] is None:
            return None
        try:
            return self.policies.get_bundle(row["to_bundle"])["source"]
        except Exception:
            return None

    # ── simulator ─────────────────────────────────────────────────────────────

    def simulate(self, tenant_id: str, source: str, *, since: float | None = None,
                 limit: int = 10_000) -> dict[str, Any]:
        """Replay stored decisions against a draft policy; report the diff."""
        draft = load_policy(source)
        rows = self.audit.query_decisions(tenant_id=tenant_id, since=since, limit=limit)
        engine = DecisionEngine()  # fresh in-memory state: limits/behavior neutral
        changed: list[dict[str, Any]] = []
        transitions: dict[str, int] = {}
        for row in reversed(rows):  # oldest first, like real traffic
            ctx = Ctx(tenant_id=tenant_id, agent_id=row["agent_id"],
                      action=row["action"], params=row["params"], now=row["issued_at"])
            new = engine.decide(draft, ctx)
            old_verdict = row["would_verdict"] or row["verdict"]
            new_verdict = new.would_decision or new.decision.value
            if new_verdict != old_verdict:
                key = f"{old_verdict}->{new_verdict}"
                transitions[key] = transitions.get(key, 0) + 1
                if len(changed) < 50:
                    changed.append({
                        "id": row["id"], "action": row["action"],
                        "agent_id": row["agent_id"], "old": old_verdict,
                        "new": new_verdict, "new_rule": new.matched_rule,
                    })
        return {"replayed": len(rows), "changed": sum(transitions.values()),
                "by_transition": transitions, "samples": changed}

    # ── freeze management ─────────────────────────────────────────────────────

    def freeze(self, scope: str, value: str, *, reason: str, actor: str) -> None:
        self.engine.freeze.freeze(FreezeScope(scope), value, reason=reason, actor=actor)
        self.db.log_event(tenant_id=None, type_="freeze", actor=actor,
                          payload={"scope": scope, "value": value, "reason": reason})

    def unfreeze(self, scope: str, value: str, *, actor: str) -> bool:
        ok = self.engine.freeze.unfreeze(FreezeScope(scope), value, actor=actor)
        self.db.log_event(tenant_id=None, type_="unfreeze", actor=actor,
                          payload={"scope": scope, "value": value})
        return ok

    # ── internals ─────────────────────────────────────────────────────────────

    def _approval_settings(self, policy: Policy, rule_name: str) -> dict[str, int]:
        for rule in policy.rules:
            if rule.name == rule_name and rule.require_approval is not None:
                return {"timeout_minutes": rule.require_approval.timeout_minutes,
                        "grant_ttl_seconds": rule.require_approval.grant_ttl_seconds}
        return {"timeout_minutes": 30, "grant_ttl_seconds": 600}

    def _safe_params(self, policy: Policy | None, params: dict[str, Any]) -> dict[str, Any]:
        """Redact detected secrets before params are persisted anywhere —
        the audit log must never become the secret store."""
        if policy is None or not policy.detect.enabled:
            return params
        findings = scan(params, policy.detect.categories)
        return redact(params, findings) if findings else params

    def _persist(self, ctx: Ctx, verdict: Verdict, params: dict[str, Any],
                 policy: Policy | None = None,
                 metadata: dict[str, Any] | None = None) -> None:
        self.audit.write_decision(
            tenant_id=ctx.tenant_id, agent_id=ctx.agent_id, action=ctx.action,
            params=self._safe_params(policy, params), verdict=verdict,
            api_key_id=ctx.api_key_id, metadata={**ctx.metadata, **(metadata or {})},
        )
