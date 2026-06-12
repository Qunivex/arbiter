# 03 — Build Plan

> The path from today's codebase to [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md),
> sequenced into phases. Tasks are sized for an entry-level engineer (E = a few days,
> M = ~1–2 weeks, L = 2+ weeks or needs a design review first). Every task lists
> acceptance criteria — done means *all* boxes check.
>
> Rule for the whole plan: **no phase ships without its tests.** The evaluator is the
> safety-critical core; treat it like flight software.

---

## Phase 0 — Safety net (do first, ~1–2 weeks)

Nothing else lands until the core has tests. These tasks teach the codebase while building the harness.

**P0.1 (M) Table-driven tests for the DSL and evaluator.**
`packages/policy/tests/`. Every operator × {matching, non-matching, missing field, wrong type, null}; rule ordering; default deny; TRANSFORM merge semantics; REQUIRE_APPROVAL defaults.
- [ ] ≥ 95% line coverage on `dsl.py`, `evaluator.py`, `schema.py`
- [ ] A failing case exists for the type-confusion crash (T2) — expected to fail until P1.1

**P0.2 (E) Integration test: full decide path.**
Spin up Postgres in CI (the workflow exists in `.github/workflows/ci.yml`), seed a tenant + policy via `tools/seed_demo.py` patterns, hit `/v1/decide`, assert verdict + audit row.
- [ ] Runs in CI on every PR; red CI blocks merge

**P0.3 (E) Proxy contract tests.**
Fake upstream + fake PDP (httpx mock). Assert: ALLOW forwards, TRANSFORM rewrites arguments, DENY returns `-32002`, PDP 5xx → fail-closed 503, fail-open path logs a warning.
- [ ] All five behaviors pinned

---

## Phase 1 — Harden what exists (closes A1–A5, T2, T6, T9, T11)

**P1.1 (E) Crash-proof condition evaluation.**
Wrap `evaluate_condition` so any exception → `False` + structured log with rule name and field.
- [ ] Type-confused params produce DENY-by-default, never a 500
- [ ] P0.1's failing test now passes

**P1.2 (E) Bounded regex.**
Validate `matches` patterns at policy upload (compile + complexity/length caps); cap matched input length at evaluation.
- [ ] Hostile pattern is rejected at upload with a clear error
- [ ] Evaluation of `matches` on a 10 MB string completes < 5 ms (input is truncated)

**P1.3 (M) Durable audit via outbox.**
New `audit_outbox` table written in the same transaction as the decision; background flusher with retry moves rows to `decisions`; remove bare `asyncio.create_task`.
- [ ] Kill -9 the PDP between verdict and flush → record still appears after restart
- [ ] p99 decide latency regression < 5 ms

**P1.4 (E) Enforce key↔agent binding.**
The `Agent` entity already exists (`packages/core/arbiter_core/agents.py`) and `api_keys.agent_id` already links keys to agents — but `routes/decide.py` trusts the caller-supplied `agent_id` string regardless. If the key is bound, the PDP must override/reject any conflicting caller-supplied agent id; the proxy header becomes advisory only.
- [ ] Spoofed `X-Arbiter-Agent-Id` cannot impersonate a bound agent (test proves it)

**P1.5 (M) One-time execution grants for approvals.**
`execution_grants` table: `sha256(tenant, agent, action, canonical_params)`, single-use, TTL. Proxy/agent presents the grant; PDP consumes it atomically.
- [ ] Same approval cannot authorize two executions (concurrent test)
- [ ] Approval with modified params is rejected

**P1.6 (E) Make fail-open loud.**
UI banner when any proxy reports fail-open; `fail_open: true` stamped into `request_metadata` on affected audit rows; hourly warning log.
- [ ] Operator can see fail-open status without reading env vars

**P1.7 (E) Per-layer latency instrumentation.**
Verdict gains `auth_ms`, `policy_load_ms`, `eval_ms` (alongside existing `latency_ms`); exported as histograms. Prerequisite for all performance work — measure before optimizing (02 §8.1).
- [ ] Breakdown visible per decision and as p50/p99 dashboards

---

## Phase 2 — The runtime firewall (STRATEGY Tier 1; closes T3, T4, T8, T19)

**P2.1 (L) Rate & spend limits.**
DSL: `limit: {calls_per_min, calls_per_day, sum_per_day: {field, max}}`. Redis sliding-window counters keyed `(tenant, agent, action)`. New decision layer after rules.
- [ ] Loop of 1,000 allowed calls trips the limit at the configured threshold
- [ ] Redis outage → limits skip with loud log (configurable to DENY instead)
- [ ] Decision latency budget: +2 ms p99

**P2.2 (M) Secret/PII detection in params.**
Detector pass over `params.*` strings: AWS key shapes, JWTs, card numbers (Luhn), SSN/email/phone regexes, entropy check. Policy chooses DENY or redact-TRANSFORM per category.
- [ ] Card number in params → redacted before upstream *and* before audit persistence
- [ ] False-positive rate measured against a seeded corpus and documented

**P2.3 (M) Slack approval routing.**
Webhook adapter: approval created → Slack message with Approve/Deny buttons → signed callback (HMAC, timestamp, replay-protected) resolves via existing `ApprovalService.resolve`.
- [ ] Approval round-trip from Slack works end-to-end; forged callback rejected
- [ ] `resolved_by` records the Slack principal

**P2.4 (E) Reviewer-safe params rendering.**
Admin UI renders params as escaped structured tree; provenance label ("agent-supplied"); truncation with expand.
- [ ] HTML/markdown in params renders inert; screenshot test

**P2.5 (M) Hot-path Tier 1: compiled bundles + in-process caches.**
Compile at activation (pre-compiled regexes, field-path accessors); in-process bundle cache keyed (tenant, version) with Redis pub/sub invalidation; short-TTL API-key→tenant cache with revocation pub/sub. See 02 §8.1.
- [ ] p99 `/v1/decide` ≤ 2 ms in the integration benchmark (excluding client network)
- [ ] Policy activation and key revocation propagate to all PDP replicas < 2 s (test with two replicas)

**P2.6 (M) Emergency freeze.**
`freezes` table + layer-0 check in the pipeline (02 §10); scopes agent/api_key/tenant; Redis pub/sub propagation; UI freeze button with mandatory reason; freeze/unfreeze audited.
- [ ] Frozen agent's next call is DENY within 5 s of the click, even when a rule says ALLOW (integration test, two PDP replicas)
- [ ] Unfreeze requires `admin`; both events appear in the audit trail with actor + reason
- [ ] Pending approvals in scope are suspended while frozen

**P2.7 (E) Approval fatigue telemetry.**
Per-reviewer metrics: approvals/day, median time-to-decision, %-approved-without-expanding-params; dashboard panel + threshold alert (02 §9).
- [ ] Rubber-stamp signal computable from existing `manual_approval_audit` + UI events; alert fires in a seeded test

---

## Phase 3 — Policy lifecycle + proxy depth (closes T5, T16; STRATEGY Tier 2)

**P3.1 (M) Shadow policies.**
Candidate bundle evaluates after the active one (off the latency path — async); divergences stored in `policy_shadow_results`; UI report "would have changed N% of verdicts."
- [ ] Shadow never affects returned verdicts (test)

**P3.2 (M) Policy simulator.**
Replay stored decisions against a draft bundle → verdict diff table in UI.
- [ ] 10k historical decisions simulated < 10 s

**P3.3 (E) Policy linter.**
Upload-time checks: unreachable rules (shadowed by earlier match-alls), missing default rule, `when: []` + ALLOW warning, unbounded regex (shares P1.2).
- [ ] Each lint has a test fixture; warnings shown in editor, blocking errors block activation

**P3.4 (L) Multi-upstream proxy with namespacing.**
`vendor.tool` action names; per-upstream auth config; policy field `action` matches namespaced names.
- [ ] Two upstreams behind one proxy, policies route per-namespace; pass-through methods fan to the right upstream

**P3.5 (M) Tool-manifest pinning.**
Proxy hashes `tools/list` responses per upstream; first sight requires operator approval in UI; changed descriptions re-trigger approval and block `tools/call` to changed tools until approved.
- [ ] Mutated tool description blocks calls to that tool with a clear error (tool-poisoning test)

**P3.6 (E) Egress allow-lists for HTTP tools.**
Policy field support for `params.url` host extraction + tenant domain allow-list operator (`host_in`).
- [ ] `http_request` to non-allow-listed host → DENY; subdomain tricks (`evil.com#good.com`, userinfo@) covered by tests

**P3.7 (M) Enforcement modes + deny queue.**
Per-policy `mode: monitor | shadow | enforce` (02 §7). Monitor logs would-be-DENYs without enforcing; deny queue UI lists recent (would-be-)denies with one-click "add ALLOW rule."
- [ ] Monitor mode never blocks a call; every would-be-DENY is auditable with the rule name
- [ ] UI banner while monitor is active; audit rows stamped `mode: monitor`; nudge after configurable N days
- [ ] Deny-queue click produces a valid rule appended to a draft bundle, never auto-activated

**P3.8 (E) Policy drafting from traffic.**
From a monitor/shadow window, generate a draft bundle: observed actions → ALLOW rules, sorted by frequency, default-deny appended.
- [ ] Draft from 7 days of demo traffic round-trips through the linter cleanly

**P3.9 (M) Action globs + condition groups.**
`action: stripe.read_*` glob matching; `any:` / `all:` / `not:` condition groups in the schema and evaluator. Deterministic; first-match-wins unchanged.
- [ ] Table-driven tests for glob precedence vs exact-match rules and nested groups (≥ 95% coverage maintained)

**P3.10 (M) Batch approval grants.**
Reviewer answers a recurring approval with "allow this action shape for this agent for 1 hour / N occurrences" → TTL'd, count-limited temporary rule (02 §9); audited like a policy change; auto-expires.
- [ ] Grant absorbs matching approvals until TTL/count exhausts, then approvals resume
- [ ] Grants are visible/revocable in the UI and never persist into the active bundle

---

## Phase 4 — Enterprise trust (closes T10, T12, T14, T17; STRATEGY Tiers 2–3)

**P4.1 (L) Hash-chained, signed audit.** Per-tenant chain (`prev_hash`, `row_hash`, Ed25519 sig); `verify-chain` CLI.
- [ ] Tampered row detected by CLI; chain survives concurrent writers

**P4.2 (M) SIEM export.** S3-Parquet sink first (covers warehouses); Splunk HEC second.
- [ ] Outbox-driven, at-least-once, idempotent on the consumer side

**P4.3 (M) OIDC for operators + roles.** `viewer/approver/policy_author/admin`; separation of duties (author ≠ sole activator option).
- [ ] Role matrix enforced server-side on every admin route (tests per route)

**P4.4 (M) mTLS proxy↔PDP.** Static certs first; SPIFFE optional later.
- [ ] PDP rejects non-mTLS callers when enabled

**P4.5 (M) HA: signed policy snapshots + degraded modes.** PDP-local cache; documented degradation table; replica deployment manifest.
- [ ] Postgres stopped mid-test → rule-only decisions continue from cache; approval-gated actions DENY; behavior matches the documented table exactly

**P4.6 (E) Replay protection on `/v1/decide`.** Timestamp window + nonce cache (Redis), idempotency keys for TRANSFORM.
- [ ] Replayed request within window rejected; clock-skew tolerance documented

**P4.7 (M) Policy-as-code: `arbiter` CLI + API-first apply.** `arbiter lint | simulate | apply | rollback` against the admin API; CI-friendly exit codes; policies live in customer git ([05_ENTERPRISE_READINESS](05_ENTERPRISE_READINESS.md) §2).
- [ ] A GitHub Action example in `deploy/` lints + simulates on PR and applies on merge

**P4.8 (E) Two-person rule on activation.** Optional per-tenant setting: bundle author cannot be its activator; activation events get their own audit trail (05 §3).
- [ ] Enforced server-side; UI shows pending-activation state

---

## Phase 5 — Full-loop governance (STRATEGY Tier 3 + plane 3)

**P5.1 (L) Response inspection.** `response_policy` in the bundle (fields rooted `result.*`); proxy evaluates upstream responses; redact/deny verdicts.
**P5.2 (M) Behavioral anomaly layer.** Rolling per-(tenant, agent, action) baselines; z-score escalation to REQUIRE_APPROVAL.
**P5.3 (M) Sandbox deployment kit + runtime attestation.** Reference Docker/K8s configs where the proxy is the only egress; the kit provisions a workload identity inside the sandbox, validated by the PDP and surfaced to policies as `runtime.attested` / `runtime.posture` (02 §4). This is what makes "runs safely in any environment" a deployable claim, not a slogan.
- [ ] Policy requiring `runtime.attested == true` denies an unattested caller (integration test)
- [ ] Attestation is bound to workload identity — spoofing via headers/env is proven impossible in tests
**P5.4 (E) Policy template marketplace seed.** Templates for Stripe, GitHub, Salesforce in-repo; one-click install in the editor.
**P5.5 (M) Rule indexing.** Compile-time action→rule-bucket hash map with ordered wildcard merge (02 §8.1 Tier 2). Only schedule when a real policy exceeds ~1k rules — measure first (P1.7).
**P5.6 (L) Data-plane evaluator (Tier 3).** Embed the compiled evaluator in the proxy; control plane pushes signed policy snapshots; local decisions, async audit via outbox. Design review required — this is the control/data-plane split of 02 §8.1 and the hybrid-deployment unlock of 05 §4.
**P5.7 (L) Delegation grants.** Attenuation-only multi-agent delegation per 02 §11: `POST /v1/delegations`, signed scoped grants, intersection semantics, `delegation.*` policy fields, full chain in audit. Design review required. **Note:** reserve the optional `delegation` field in the decide schema during Phase 1 (one-line change alongside P1.5) so this lands non-breaking.
**P5.8 (M) Session flow rules.** `session.sources` Redis set per (tenant, agent, session) recorded by the proxy; `flow:` rules deny send-capable actions after sensitive reads (02 §5.6). Document the non-guarantees verbatim from 02 §12.

---

## Sequencing rules

1. Phases 0–1 are strictly ordered. After that, tasks within a phase parallelize; phases can overlap one-out.
2. Every task touching the decision path includes a latency check against the p99 < 25 ms budget.
3. Every PR answers the threat-model question (01 §6).
4. Demo cadence: end of each phase produces a scripted demo (the P2 demo — runaway loop stopped + card number redacted + Slack approval — is the sales demo).
