# 02 — Target Architecture

> Where Arbiter is going: a defense-in-depth runtime governance platform.
> Everything here evolves the existing codebase — no rewrite. Each section names
> the packages it touches and links to threats in [01_THREAT_MODEL](01_THREAT_MODEL.md).

---

## 1. Design principles (non-negotiable)

1. **Fail closed.** Ambiguity, errors, and outages resolve to DENY. Fail-open is an explicit, loud, audited exception.
2. **Enforcement outside the agent.** Nothing the model can be talked into changes the verdict.
3. **Deterministic and explainable.** Every verdict names the rule, policy version, and inputs that produced it.
4. **Audit is evidence.** If the action happened, the record exists and can be proven untampered.
5. **Simple by default.** Five-minute setup stays. Advanced layers are additive, never prerequisites.

## 2. Target system shape

```
                            ┌─────────────────────────────────────────────┐
                            │              GOVERNED ZONE                  │
 ┌─────────┐   MCP          │  ┌───────────┐        ┌──────────────────┐  │
 │  Agent  │────────────────┼─►│ MCP Proxy │───────►│ Upstream MCP × N │  │
 │ runtime │   (only path   │  │ multi-    │        └──────────────────┘  │
 │(sandbox)│    out)        │  │ upstream  │   ┌──────────────────┐       │
 └─────────┘                │  │           │──►│ Egress gateway   │──► allow-listed
                            │  └─────┬─────┘   │ (http_request)   │       domains
                            │        │         └──────────────────┘       │
                            └────────┼────────────────────────────────────┘
                                     │ /v1/decide (mTLS)
                              ┌──────┴───────┐
                              │  PDP (× N)   │  decision layers, in order:
                              │  policy cache│  0 freeze   1 identity  2 rules
                              └──────┬───────┘  3 limits  4 content  5 behavior  6 flow
                          ┌──────────┼──────────────┐
                   ┌──────┴────┐ ┌───┴────────┐ ┌───┴────────────┐
                   │ Postgres  │ │ Audit chain│ │ Approvals +    │
                   │ (HA)      │ │ → SIEM/S3  │ │ Slack/webhook  │
                   └───────────┘ └────────────┘ └────────────────┘
```

## 3. Enforcement planes (closes T5, T18, T20)

The platform grows from one plane to three. The proxy stays a thin PEP (policy enforcement point); all judgment lives in the PDP.

**Plane 1 — Tool-call gating (exists).** `tools/call` → `/v1/decide`. Extended with: multi-upstream namespacing (`stripe.create_refund`), gating of `resources/read`, and **tool-manifest pinning** — the proxy hashes `tools/list` responses; a changed tool description requires operator re-approval before agents see it (kills tool poisoning at the boundary).

**Plane 2 — Response inspection.** The verdict gains a `response_policy` (same DSL, fields rooted at `result.*`). The proxy evaluates upstream responses before they reach the model: redact PII, deny oversized payloads, strip instruction-shaped text from tool results.

**Plane 3 — Egress governance.** For generic tools (`http_request`, `fetch`), the destination URL becomes a first-class policy field (`params.url` host matched against tenant allow-lists). The deployment pattern documented for production: agent runtime runs in a network-restricted sandbox whose **only** egress is the proxy. That is the honest answer to "agents breaking out" — Arbiter cannot retrofit containment onto an open runtime; it can be the chokepoint of a closed one. Provide reference configs (Docker network policy, Kubernetes NetworkPolicy) in `deploy/`.

## 4. Identity (closes T6, T14; partial T17)

| Today | Target |
|---|---|
| Tenant ← API key (HMAC, solid) | unchanged |
| Agent = self-asserted header | **Phase 1:** server-side key↔agent binding (column exists; enforce it). **Phase 2:** signed agent identity — per-agent JWT issued by the admin server, verified by the PDP; audit rows record the verified identity |
| Proxy↔PDP = same bearer key, plain HTTP | mTLS (SPIFFE/SVID or static certs) between proxy and PDP |
| Operators = email/password | OIDC (Okta/Google), roles: `viewer` / `approver` / `policy_author` / `admin`. Policy activation and key creation require `admin`; approving requires `approver` — separation of duties |

**Runtime attestation — making containment verifiable, not just recommended.**
Arbiter cannot mandate how customers deploy their runtimes; it can make containment a
condition policies *verify*. The sandbox kit (Build Plan P5.3) provisions a workload
identity inside the contained runtime (K8s service-account token / SPIFFE SVID — never a
caller-supplied header). The PDP validates it and exposes the result as policy fields:
`runtime.attested` (bool) and `runtime.posture` (e.g. `sandboxed-egress-locked`). Policies
then express "high-risk actions require an attested runtime":

```yaml
- name: require_containment_for_writes
  when:
    - field: action
      op: matches
      value: "^(delete_|create_|update_)"
    - field: runtime.attested
      op: ne
      value: true
  verdict: DENY
  reason: destructive actions require a contained runtime
```

Unattested callers degrade to read-only by default in the sample policies. This closes the
gap between "please deploy this correctly" and "the policy knows whether you did" (T18).

## 5. Decision layers in the PDP (closes T2, T3, T4)

`run_pipeline` becomes an ordered chain; each layer can short-circuit to DENY:

0. **Freeze** — is this tenant/agent/key frozen (§10)? Evaluated before everything,
   overridable by nothing. A frozen scope denies even if every rule says ALLOW.
1. **Identity** — key valid, tenant active, agent binding verified, runtime attestation resolved (§4).
2. **Rules** — existing YAML evaluation, hardened: exceptions inside a condition evaluate to `false` and are logged, never thrown; regex pre-validated and bounded; transforms gain dot-path targets and `clamp`/`min`/`max` ops.
3. **Limits** — DSL extension evaluated against Redis counters (sliding window): `limit: { calls_per_min, calls_per_day, sum_per_day: {field: params.amount, max: 5000} }`. Catches runaway loops that per-call rules can't see.
4. **Content** — detectors over `params.*`: secrets (entropy + known shapes: AWS keys, JWTs, card numbers via Luhn), PII (email/SSN/phone). Verdict per detector: DENY or redact-TRANSFORM.
5. **Behavior** — per `(tenant, agent, action)` baseline over a rolling window; z-score spike on novel or high-frequency destructive actions auto-escalates to REQUIRE_APPROVAL (and may auto-freeze, §10). No ML required.
6. **Flow** — coarse exfiltration tripwires: the proxy records which action namespaces a
   session has *read from* (`session.sources`, Redis set, TTL'd); flow rules deny
   send-capable actions after sensitive reads, e.g. "deny `http_request`/`send_email` if
   `session.sources` contains `crm.*`". **Honest limit:** this is not taint tracking —
   data can be laundered across sessions or agents. It raises the bar against the common
   read-then-exfiltrate pattern; it does not prove data provenance (see §12).

Layers 3–6 are additive: absent config means skip, so the five-minute quickstart is untouched.

## 6. Evidential audit (closes T9, T10)

- **Durability:** decision row written through an outbox in the same transaction as the verdict; background flusher with retry replaces fire-and-forget. The verdict is not returned until the record is durable.
- **Tamper evidence:** each decision row carries `prev_hash` and `row_hash` (per-tenant hash chain) and an Ed25519 signature with a per-tenant key. A `verify-chain` CLI command proves integrity of any range.
- **Export:** streaming sinks — S3 (Parquet), Splunk HEC, Datadog. Arbiter's Postgres is the system of record; SIEM is the system of consumption.
- **Redaction at write:** content layer (§5.4) findings are masked *before* persistence, so the audit log never becomes the secret store (T8/A8).

## 7. Policy lifecycle (closes T16; the adoption unlock)

The #1 adoption blocker for enforcement products is fear of default-deny: "what if I can't
enumerate every allow rule and my agent breaks?" The answer is never to weaken default-deny
or bloat the language — it is to make **enforcement a dial, not a switch** (the
WAF / Kubernetes-admission / SELinux-permissive pattern):

- **Enforcement modes, per policy:** `monitor` (everything allowed, every would-be-DENY
  logged with the rule that fired) → `shadow` (candidate bundle evaluates alongside the
  active one; divergences reported, never enforced) → `enforce`. New tenants start in
  monitor. Monitor mode is itself a risk (T19's cousin): UI banner while active, audit rows
  stamped `mode: monitor`, and a nudge after N days to promote.
- **Deny queue:** recently denied / would-be-denied actions surfaced like the approvals
  queue, each with one-click "add ALLOW rule for this action." Turns every false DENY from
  a support ticket into a ten-second fix.
- **Policy drafting from traffic:** after a monitor period, generate a draft — "your agent
  used these 23 actions; accept as ALLOW rules?" Nobody hand-enumerates; they observe,
  then promote.
- **Simulator:** replay historical decisions (already stored) against a draft → verdict diff table in the UI.
- **Linter:** static checks at upload — unreachable rules, missing default, over-broad ALLOWs (`when: []` + ALLOW), unbounded regex.
- **Versioned activation with instant rollback** (bundles are already versioned — add one-click revert and an activation audit trail).

**Language growth path** (deterministic at every step, in this order and no further):

1. Today: flat rules, 13 operators, implicit AND across `when`.
2. Near-term: **globs on action names** (`stripe.read_*`) and **condition groups**
   (`any:` / `all:` / `not:`) — covers ~95% of real policies.
3. Later, only on demand: per-condition **CEL expression escape hatch** for the power 5%.
4. Never: a Turing-complete policy language. Simple YAML is the wedge against OPA/Rego
   (see STRATEGY §2.1); operators must be able to predict verdicts by reading the file.

## 8. Performance and availability (closes T12)

### 8.1 The latency truth

Rule evaluation is not the bottleneck and will not be for a long time: a linear scan of
1,000 compiled in-memory rules costs well under 1 ms. The hot path's real costs are I/O —
the proxy→PDP network hop, the API-key DB lookup, and the policy fetch. Optimize in this
order, and only as scale demands:

**Tier 1 — kill I/O on the hot path (cheap, do early).** Compile bundles at *activation*,
not per request: pre-compile regexes, pre-resolve field paths into accessor functions.
Cache the compiled bundle in-process keyed by (tenant, version), invalidated via Redis
pub/sub. Same pattern for API-key→tenant resolution (short-TTL in-process cache +
revocation pub/sub). Prerequisite: per-layer timings (`auth_ms`, `policy_load_ms`,
`eval_ms`) in every verdict — measure before optimizing. Gets p99 to ~1–2 ms.

**Tier 2 — rule indexing (only when policies get huge).** At compile time, bucket rules
by `action` into a hash map; wildcard/glob rules live in a separate ordered list, merged
with the bucket by original priority at evaluation. First-match-wins semantics preserved
exactly; evaluation becomes O(rules matching this action), not O(all rules). This is how
firewalls and OPA's rule index work.

**Tier 3 — control plane / data plane split (the enterprise end state).** The control
plane (admin, policy storage, approvals, audit sink) distributes **signed, compiled policy
snapshots**; the data plane — the proxy with an embedded evaluator — decides *locally*:
zero network hop, ~100 µs decisions, audit shipped async through the outbox. The PDP
service remains for direct-API callers. This is the Envoy/OPA/LaunchDarkly architecture,
and it simultaneously solves availability (control plane down ≠ decisions stop) and the
hybrid-deployment requirement in [05_ENTERPRISE_READINESS](05_ENTERPRISE_READINESS.md) §4
(params never leave the customer's network).

### 8.2 Availability

Fail-closed only works if the decision path (almost) never fails:

- **Stateless PDP replicas** behind a load balancer (the PDP is already stateless per-request; remove anything that isn't).
- **Signed policy snapshots** cached in each PDP and in the proxy (Tier 3 makes this the primary mode). Postgres down ⇒ decisions continue from cache for rule evaluation; approvals and limits degrade explicitly (configurable: approval-required actions DENY during degradation).
- **Defined degraded modes** — a table in ops docs: which layers operate during a Postgres outage, a Redis outage, a total PDP outage (proxy: deny with a clear error). No silent behavior changes.
- SLO: p99 decision latency < 25 ms with layers 1–4 active (< 5 ms after Tier 1; sub-ms in the data plane after Tier 3); availability 99.95%.

## 9. Approvals at scale (closes T7, T8)

- **Routing:** Slack/Teams/webhook adapters with signed callbacks (HMAC on the callback payload).
- **Step-up routing:** approval rules name a required role or group by stakes (`<$1k: any approver; >$10k: admin`).
- **One-time execution grants:** approval issues a grant bound to `sha256(tenant, agent, action, canonical_params)`, single-use, short TTL, consumed atomically.
- **Reviewer safety:** params rendered as escaped structured data with provenance labels; never rendered as markdown; long strings truncated with full value behind a click.

**Reviewer attention is a budgeted resource.** A control that humans rubber-stamp is
theater. Three mechanisms keep approval volume honest:

- **Risk-scored queue:** each approval carries a computed score (amount fields, behavioral
  novelty from layer 5, content-detector hits); the queue sorts by it and routing keys off
  it — high scores page someone, low scores wait in a batch view.
- **Batch grants:** a reviewer can answer a recurring approval with "allow this action
  shape for this agent for the next hour / next N occurrences" — implemented as a TTL'd,
  count-limited, audited temporary rule, never a permanent policy edit.
- **Fatigue telemetry:** approvals per reviewer per day, median time-to-decision, and
  %-approved-without-expanding-params (the rubber-stamp signal). Sustained high volume is
  surfaced as a *policy* defect: the linter suggests rules that would absorb the
  most-approved action shapes.

## 10. Emergency stop (freeze)

This deliberately reverses the rebuild's "no kill switches — just policies" decision.
That reasoning conflated two different problems: policies express *steady-state intent*;
incident response needs *speed under stress*. At 3am during an incident nobody writes
YAML.

- **Scopes:** freeze an `agent`, an `api_key`, or a whole `tenant`. One click in the UI,
  one API call, mandatory reason field.
- **Semantics:** layer 0 of the decision chain (§5). A freeze denies everything in scope —
  no rule, transform, or pending approval overrides it. Pending approvals in scope are
  suspended.
- **Propagation:** ≤ 5 seconds globally — Redis pub/sub to PDP in-process caches; data-plane
  proxies (§8.1 Tier 3) subscribe to a freeze side-channel that bypasses the slower policy-
  snapshot cycle. Freeze state is also embedded in snapshots so a freshly booted proxy
  starts frozen-aware.
- **Authority:** any `approver` or `admin` can freeze (freezing must be fast and cheap);
  *unfreezing* requires `admin`, and optionally the two-person rule (05 §3). Both events
  are audited into the hash chain with actor and reason.
- **Auto-freeze:** the behavioral layer (§5.5) and limits layer can be configured to
  freeze instead of merely deny — "an agent that trips 3 anomaly escalations in 10 minutes
  freezes itself."
- **Abuse case:** freeze is itself a DoS lever for a malicious insider (T21 note in the
  threat model) — hence audited, role-gated, reason-required, and alerting on freeze events.

## 11. Multi-agent delegation

Advanced deployments have agents spawning sub-agents. Without delegation semantics,
audit answers "agent B did X" but not "because agent A asked it to," and a sub-agent's
authority is whatever its own key allows — identity laundering by architecture (ASI10).

- **Delegation grants:** a governed agent requests `POST /v1/delegations` before spawning:
  scoped to an action subset, TTL'd, depth-limited, signed by the PDP. The child presents
  the grant with its calls.
- **Attenuation-only, enforced by intersection:** the effective permission set of a
  delegated call is the *intersection* of every policy along the chain — a child can never
  exceed its parent (macaroon/biscuit-style attenuation). No grant ⇒ the child is just an
  ordinary agent with its own key and no inherited authority.
- **Policy surface:** new fields `delegation.depth`, `delegation.originator`,
  `delegation.chain`. Policies can require `delegation.depth == 0` for sensitive actions,
  cap depth, or deny specific originators.
- **Audit:** every decision records the full chain — incidents trace to the originating
  authority, not the leaf agent.
- **Sequencing:** build in Phase 5 (P5.7), but the `delegation` field is *reserved as
  optional in the decide schema during Phase 1* so adding it later breaks nothing.

## 12. What we deliberately do not build

- **Jailbreak/prompt-injection detection on model I/O** — complementary market (Lakera et al.); offer a pre-decision webhook so customers can plug one in.
- **Credential custody / OAuth brokering** — Composio's bet, not ours; we never hold upstream credentials beyond a pass-through header.
- **An agent framework.** Arbiter governs agents; it does not run them.
- **Full data taint tracking.** Proving "this byte came from system X" across model
  invocations is beyond any runtime gateway today — the model itself launders data. We ship
  flow tripwires (§5.6) and say exactly what they do and don't guarantee. Overclaiming here
  would be a credibility-ending move with security buyers.

## 13. End-state data model

Existing tables (including `agents`, which is already first-class in `arbiter_core/agents.py` — it just isn't enforced at decide-time yet), plus: `execution_grants`, `audit_outbox`, `policy_shadow_results`, `tool_manifests` (pinned hashes), `freezes` (scope, reason, actor, lifted_by), `delegation_grants`, `limit_counters` and `session_sources` (both Redis, not Postgres). Everything else stays.
