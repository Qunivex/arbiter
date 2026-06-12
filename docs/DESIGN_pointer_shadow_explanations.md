# Design: Pointer Model, Shadow Mode, and Policy Explanations

Status: proposal
Author: Nik
Target: `arbiter_policy`, `arbiter_core`, `arbiter_audit_basic`, `arbiter_admin`, `arbiter_pdp`
Migrations: `0008_policy_deployments`, `0009_simulated_decisions`, `0010_decision_explanations`

## Background

Three changes are proposed against the current Arbiter system:

1. **Pointer model for policy deployments** — eliminate the read window that today's "deactivate-then-activate" workflow opens, give us atomic switches, instant rollback, and a permanent history of "which version was live at time T".
2. **Shadow / simulation mode** — let a pending policy run alongside the live one, recording what *would have happened*, without affecting any real verdict.
3. **First-class policy explanations** — propagate `matched_rule` and a condition-level trace through the `Verdict` and the `decisions` table so denies are always self-explanatory.

All three plug into the existing surface — `PolicyService`, `run_pipeline`, `Verdict`, `AuditWriter`, the admin REST routes — without redesigning the PDP. The existing `policy_bundles` table stays as the immutable artifact store; we layer the new structures on top of it.

---

## 1. Pointer model (zero-downtime policy switch)

### Today's problem

`PolicyService.activate_bundle` runs two writes:

```python
# packages/policy/arbiter_policy/service.py
await self._session.execute(
    update(PolicyBundleRecord)
    .where(... api_key_id == record.api_key_id)
    .values(is_active=False)
)
record.is_active = True
await self._session.flush()
```

Both writes happen inside one SQLAlchemy session, so on Postgres they're already part of a single transaction — but the bigger issue is that **`is_active` is mutable state on the bundle row itself**, and the Redis cache (`_CACHE_TTL_S = 30`) plus the partial unique index `idx_policy_active_api_key` together create three brittle invariants the app has to defend:

- "exactly one bundle has `is_active = TRUE` per (tenant, api_key)"
- "the cache is invalidated synchronously on every flip"
- "no concurrent activate races land between the two updates"

There's also no history of "which version was live yesterday at 14:02". `decisions.policy_version` captures the *string* but you can't reconstruct the bundle without trusting that string is unique forever.

### Proposed schema

Add a new table that holds the pointer. `policy_bundles` becomes an immutable artifact store; `is_active` is deprecated (kept for one release, then dropped in a later migration once everything reads through the pointer).

```sql
-- alembic/versions/0008_policy_deployments.py

CREATE TABLE policy_deployments (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID NOT NULL,
    api_key_id            UUID,                    -- NULL = tenant-wide fallback
    current_bundle_id     UUID NOT NULL REFERENCES policy_bundles(id),
    previous_bundle_id    UUID         REFERENCES policy_bundles(id),
    shadow_bundle_id      UUID         REFERENCES policy_bundles(id),  -- §2
    current_etag          BIGINT NOT NULL DEFAULT 1,                   -- monotonic per row
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by            TEXT
);

-- One deployment row per scope. Two partial unique indexes so tenant-wide
-- (api_key_id IS NULL) and per-key (api_key_id IS NOT NULL) deployments
-- can coexist, mirroring the existing pattern from migration 0007.
CREATE UNIQUE INDEX uq_policy_deployment_tenant
    ON policy_deployments (tenant_id) WHERE api_key_id IS NULL;
CREATE UNIQUE INDEX uq_policy_deployment_api_key
    ON policy_deployments (tenant_id, api_key_id) WHERE api_key_id IS NOT NULL;

-- History of pointer flips. Append-only, never deleted.
CREATE TABLE policy_deployment_history (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    deployment_id     UUID NOT NULL REFERENCES policy_deployments(id),
    tenant_id         UUID NOT NULL,
    api_key_id        UUID,
    from_bundle_id    UUID REFERENCES policy_bundles(id),  -- NULL on first deploy
    to_bundle_id      UUID NOT NULL REFERENCES policy_bundles(id),
    etag_after        BIGINT NOT NULL,
    changed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    changed_by        TEXT,
    note              TEXT
);
CREATE INDEX idx_dep_history_tenant_time
    ON policy_deployment_history (tenant_id, changed_at DESC);
```

**Data migration**: for every row in `policy_bundles` with `is_active = TRUE`, insert a corresponding `policy_deployments` row with `current_bundle_id = that bundle.id`, `current_etag = 1`. The active flag stays in place (read-only fallback) until migration `0011` drops it.

### New service API

`PolicyService` gets a new write surface and the read path moves to the deployment table.

```python
# packages/policy/arbiter_policy/service.py  (new methods)

async def get_active_bundle(
    self,
    tenant_id: uuid.UUID,
    api_key_id: uuid.UUID | None = None,
) -> tuple[PolicyBundle, int]:               # (bundle, etag)
    """Resolve current pointer → bundle, with Redis cache keyed by (tenant, key, etag)."""

async def deploy(
    self,
    tenant_id: uuid.UUID,
    api_key_id: uuid.UUID | None,
    bundle_id: uuid.UUID,
    *,
    deployed_by: str | None,
    note: str | None = None,
) -> DeploymentRecord:
    """Atomic single-statement pointer move.

    Implementation: an UPSERT on policy_deployments that sets previous_bundle_id =
    current_bundle_id, current_bundle_id = :bundle_id, current_etag = current_etag + 1,
    and on the same transaction inserts the history row. One round-trip, one
    Postgres transaction; no in-between read state is observable to anyone."""

async def rollback(
    self,
    tenant_id: uuid.UUID,
    api_key_id: uuid.UUID | None,
    *,
    rolled_back_by: str | None,
) -> DeploymentRecord:
    """Swap current_bundle_id and previous_bundle_id. Same atomic semantics."""

async def set_shadow(
    self,
    tenant_id: uuid.UUID,
    api_key_id: uuid.UUID | None,
    shadow_bundle_id: uuid.UUID | None,
) -> DeploymentRecord:
    """Attach/clear the shadow pointer for §2."""
```

The SQL underlying `deploy` is the single statement you want:

```sql
INSERT INTO policy_deployments (tenant_id, api_key_id, current_bundle_id,
                                previous_bundle_id, current_etag, updated_by)
VALUES (:tenant, :key, :new, NULL, 1, :who)
ON CONFLICT (tenant_id, api_key_id) DO UPDATE
SET previous_bundle_id = policy_deployments.current_bundle_id,
    current_bundle_id  = EXCLUDED.current_bundle_id,
    current_etag       = policy_deployments.current_etag + 1,
    updated_at         = now(),
    updated_by         = EXCLUDED.updated_by
RETURNING *;
```

Wrap that and the history insert in `BEGIN/COMMIT` and switching policies is **one network round-trip, one txn, zero observable gap**.

### Cache + propagation

Today's key is `arbiter:policy:{tenant}[:key:{key}]` with a fixed 30s TTL. Change two things:

1. **Key includes etag.** `arbiter:policy:{tenant}[:key:{key}]:v{etag}`. New etag → new key → old value just ages out. No invalidation race during a deploy.
2. **`/v1/decide` returns `policy_etag` on every response.** Agents and proxies that cache policies locally can poll a lightweight `GET /v1/policy/etag` (cost: one Redis read) and refresh on mismatch. For aggressive setups we can add Redis pub/sub on `arbiter:policy-events` later; the etag mechanism alone gets us to "stale within one request" without any extra infra.

### Backward compatibility

- `is_active` stays on `policy_bundles` for one release, kept in sync by `deploy` (a trigger or service-level write). All reads move to the pointer immediately.
- `PolicyService.activate_bundle` and `deactivate_bundle` are kept as thin wrappers that call `deploy` / `deploy(previous)` and emit a deprecation warning. The admin UI keeps working.
- New admin routes: `POST /admin/v1/tenants/{tid}/deployments` and `POST /admin/v1/tenants/{tid}/deployments/rollback`. The old activate/deactivate routes continue to work for one release.
- Pipeline change (`packages/core/arbiter_core/pipeline.py`): replace `bundle = await policy_svc.get_active_bundle(...)` with the new `(bundle, etag) = ...` and thread `etag` into the `Verdict`.

### Failure mode hardening (requested separately)

Today an empty result throws and the agent crashes. Add a `policy_resolution_mode` setting per deployment: `FAIL_CLOSED` (current behavior; deny + audit) or `BAKED_IN_DEFAULT` (use a system-built minimal policy that denies-with-explanation). Default stays `FAIL_CLOSED` so behavior doesn't change unless someone opts in.

---

## 2. Shadow / simulation mode

### Goal

Let a customer "turn on the new policy in observe mode" — every real `/v1/decide` call evaluates **both** the active bundle (whose verdict is returned) and the shadow bundle (whose verdict is only recorded). After 1–14 days they look at a diff report and decide whether to promote.

This is implemented purely on top of the pointer model.

### Schema

```sql
-- alembic/versions/0009_simulated_decisions.py

CREATE TABLE simulated_decisions (
    id                  UUID PRIMARY KEY,                  -- == decisions.id
    tenant_id           UUID NOT NULL,
    api_key_id          UUID,
    agent_id            TEXT NOT NULL,
    action              TEXT NOT NULL,
    -- live side
    live_bundle_id      UUID NOT NULL REFERENCES policy_bundles(id),
    live_verdict        TEXT NOT NULL,
    live_matched_rule   TEXT,
    -- shadow side
    shadow_bundle_id    UUID NOT NULL REFERENCES policy_bundles(id),
    shadow_verdict      TEXT NOT NULL,
    shadow_matched_rule TEXT,
    shadow_reason       TEXT,
    -- diff
    verdicts_match      BOOLEAN NOT NULL,
    issued_at           TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_sim_tenant_time   ON simulated_decisions (tenant_id, issued_at DESC);
CREATE INDEX idx_sim_disagreement  ON simulated_decisions (tenant_id, verdicts_match, issued_at DESC)
    WHERE verdicts_match = FALSE;
```

We keep the row to ~200 bytes by not storing the full params again — they're already in `decisions` keyed by the same `id`. Joins recover full context for the diff UI.

### Pipeline change

`run_pipeline` is the only hot-path edit. Diff is small:

```python
# packages/core/arbiter_core/pipeline.py

bundle, etag, shadow_bundle = await policy_svc.get_deployment(tenant.id, api_key_id=api_key_id)

ctx = DecisionContext(...)
decision = evaluate_policy(bundle, ctx)        # live — unchanged

if shadow_bundle is not None and _should_shadow(tenant, agent_id):
    try:
        shadow = evaluate_policy(shadow_bundle, ctx)
        audit_writer.write_shadow_async(
            request_id=request_id,
            live=decision, live_bundle_id=bundle_id,
            shadow=shadow, shadow_bundle_id=shadow_bundle_id,
            tenant_id=tenant.id, api_key_id=api_key_id,
            agent_id=agent_id, action=action,
            issued_at=now,
        )
    except Exception:
        logger.warning("shadow_eval_failed", request_id=str(request_id), exc_info=True)
        # Shadow MUST NEVER affect the live verdict, including by raising.
```

Hard rules:

- **Shadow evaluation is wrapped in a broad except.** A bad shadow policy can never break production.
- **Shadow write is fire-and-forget** (same pattern as `AuditWriter.write_async`) — it must not add to live `latency_ms`.
- **Sampling**: `_should_shadow` returns `True` for 100% of traffic by default, configurable per deployment (`shadow_sample_pct`). For very high-RPS tenants we want a knob without re-shaping the API.

### Sales / UX surface

Two new admin endpoints make this usable without writing SQL:

```
POST   /admin/v1/tenants/{tid}/deployments/shadow
       body: { "api_key_id": ..., "bundle_id": ..., "sample_pct": 100 }

GET    /admin/v1/tenants/{tid}/deployments/shadow/diff?since=...&until=...
       returns: {
         total_requests: N,
         disagreements: M,
         by_transition: {
           "ALLOW→DENY":   { count, sample_request_ids[10] },
           "ALLOW→TRANSFORM": ...,
           "DENY→ALLOW":   { count, sample_request_ids[10] },
           ...
         },
         by_matched_rule: { "<rule_name>": { count, ... } }
       }
```

That diff endpoint is the demo. "Turn it on, watch what it would have blocked for two weeks, then decide" maps directly to `POST .../shadow` + `GET .../diff`.

### Promotion path

`POST /admin/v1/tenants/{tid}/deployments/promote-shadow` — atomic pointer move where `current = shadow`, `shadow = NULL`, and a `policy_deployment_history` row is written with `note = "promoted from shadow"`. Same single-statement semantics as a normal deploy.

---

## 3. Policy explanations

### What's already there

The evaluator already returns `matched_rule` and `reason`:

```python
# packages/policy/arbiter_policy/evaluator.py
@dataclass
class PolicyDecision:
    verdict_type: VerdictType
    reason: str
    matched_rule: str = ""
    ...
```

But the public `Verdict` model (`packages/shared/arbiter_shared/verdicts.py`) drops `matched_rule`, and the `decisions` table doesn't store it either. So a customer who got a `DENY` has no way to find out *which rule* matched without an admin going to the logs.

### Minimal change

```python
# packages/shared/arbiter_shared/verdicts.py
class Verdict(BaseModel):
    type: VerdictType
    reason: str
    matched_rule: str | None = None            # NEW
    policy_etag: int | None = None             # NEW (from §1)
    request_id: uuid.UUID
    policy_version: str
    ...
```

```sql
-- alembic/versions/0010_decision_explanations.py

ALTER TABLE decisions
    ADD COLUMN matched_rule    TEXT,
    ADD COLUMN policy_etag     BIGINT,
    ADD COLUMN condition_trace JSONB;          -- structured per-condition trace, optional
```

Wire it through:

- `run_pipeline` already has `decision.matched_rule` — copy into the `Verdict`.
- `AuditWriter._write` adds the two new columns.
- `evaluate_policy` gains an optional `collect_trace: bool` parameter. When set, the returned `PolicyDecision` includes `condition_trace: list[ConditionTrace]` where each item is `{rule_name, condition_index, field, op, expected, actual, passed}`. This is **off** on the hot path (default `False`) and turned **on** when a request includes the header `X-Arbiter-Explain: 1` or when an admin pulls the explanation after the fact.

### Public-facing explanation API

```
GET /v1/decisions/{request_id}/explain         (tenant-auth)
GET /admin/v1/decisions/{request_id}/explain   (admin-auth, cross-tenant for ops)
```

Returns:

```json
{
  "request_id": "...",
  "verdict": "DENY",
  "reason": "matched 'cap_large_refund'",
  "matched_rule": "cap_large_refund",
  "policy_version": "v17",
  "policy_etag": 42,
  "condition_trace": [
    {"rule": "approve_huge_refund", "matched": false,
     "conditions": [{"field": "params.amount", "op": "gt", "expected": 5000, "actual": 800, "passed": false}]},
    {"rule": "cap_large_refund", "matched": true,
     "conditions": [
       {"field": "action", "op": "eq", "expected": "process_refund", "actual": "process_refund", "passed": true},
       {"field": "params.amount", "op": "gt", "expected": 500, "actual": 800, "passed": true}
     ]}
  ]
}
```

If `condition_trace` wasn't captured at decision time, the endpoint can **re-evaluate** the cached bundle against `decisions.params` + `decisions.request_metadata` to produce the trace lazily. That keeps the hot path free of trace work while still letting devs see "why" for any historical request — at the cost of an extra Redis/DB read for the bundle. Bundles are immutable in the new model so this re-evaluation is deterministic.

### Why this is cheap

- The evaluator already computes everything we need — we just stop throwing it away.
- One column on `decisions`, one on `Verdict`, no new table.
- Lazy trace reconstruction means we don't pay storage for the 99% of requests no one will ever look at.
- Auditability falls out for free: `(decisions.matched_rule, decisions.policy_version, decisions.policy_etag)` is the structured record a compliance team can query.

---

## Rollout plan

Order matters; each step is independently shippable.

1. **0008 + pointer service** — write-through compat with the old `is_active` flag. Cache key gets the etag suffix. All reads go through the new pointer. `is_active` stays read-write for one release as a fallback.
2. **Explanations** — `matched_rule` + `policy_etag` in `Verdict` and `decisions`. Lazy trace endpoint. No DSL or evaluator changes; this is wiring only.
3. **Shadow mode** — `simulated_decisions` table, dual-eval in pipeline behind a per-deployment toggle (off by default), diff endpoint.
4. **Drop `is_active`** in `0011_drop_legacy_active_flag` once all deployments have a row in `policy_deployments`.

Each step has its own migration and can be reverted in isolation. No step requires touching the DSL, the evaluator's matching logic, or any of the existing approvals code.

## Open questions

- **Per-rule shadow** (only run shadow for actions matching some filter) — useful for very high-volume integrations but adds API surface. Punt to v2.
- **Replaying historical traffic** against a candidate bundle as an offline batch job (alternative to live shadow). Same `simulated_decisions` schema works; just a different writer.
- **Streaming shadow results to the admin UI** via SSE so customers can watch the diff fill up live. Nice demo, but the polling diff endpoint is enough for an MVP.
