# 00 — Assessment of Arbiter Today

> Honest evaluation of the idea, the architecture, and the code as of June 2026.
> Companion docs: [01_THREAT_MODEL](01_THREAT_MODEL.md) · [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md) · [03_BUILD_PLAN](03_BUILD_PLAN.md) · [04_ONBOARDING](04_ONBOARDING.md)

---

## 1. Verdict on the idea

**The idea is correct and well-timed.** Arbiter sits at the *action plane* — the point where an agent's intent becomes a real-world effect. This is exactly where OWASP's Top 10 for Agentic Applications (2026) locates the highest-impact risks: Agent Goal Hijack (ASI01), Tool Misuse & Exploitation (ASI02), Identity & Privilege Abuse (ASI03), and Rogue Agents (ASI10). Text-level guardrails cannot stop a `delete_user(id=42)` call once a jailbreak succeeds; an external, fail-closed policy decision point can.

**One honest scoping caveat.** Arbiter governs what flows *through it* — the MCP tool-call channel. An agent runtime with direct filesystem, shell, or network access has channels Arbiter never sees. "Breakout" incidents are containment failures at the *runtime* layer, not the tool-call layer. To be a true runtime governance platform (not just a tool-call firewall), Arbiter must either (a) be deployed inside an egress-controlled sandbox so it is the *only* path out, or (b) grow enforcement at the egress plane. This is the single most important strategic gap and is addressed in [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md) §3.

---

## 2. What is already right

| Strength | Where |
|---|---|
| Fail-closed everywhere: no policy ⇒ DENY; unmatched rule ⇒ DENY; PDP unreachable ⇒ proxy denies | `pipeline.py`, `evaluator.py`, `mcp-proxy/main.py` |
| External enforcement — out-of-process, framework-agnostic, can't be prompt-injected away | architecture |
| Constant-time HMAC-SHA256 key lookup, one-time reveal, revocation | `tenancy/models.py`, `tenancy/service.py` |
| Deterministic first-match-wins evaluation — auditable, explainable verdicts | `evaluator.py` |
| Pydantic-validated policy schema rejects malformed YAML before activation | `policy/schema.py` |
| TTL'd approvals with a dedicated manual-approval audit trail | `core/approval.py` |
| Tenant isolation enforced at the auth layer on every PDP route | `pdp-server/auth.py` |
| Drop-in MCP proxy — no agent code changes | `mcp-proxy/main.py` |
| Small, legible codebase (~1,200 lines of core logic) an entry-level engineer can hold in their head | everywhere |

The simplicity bias is a real asset. Do not lose it while executing the roadmap.

---

## 3. Code-level findings

Ordered by severity. Each maps to a task in [03_BUILD_PLAN](03_BUILD_PLAN.md).

### High

**A1. Audit writes are fire-and-forget and can be silently lost.**
`audit_basic/writer.py` uses `asyncio.create_task` with no strong reference held, no retry, no queue. If the process crashes, restarts, or the DB write fails, the decision record is gone — but the action may already have executed. For a governance product the audit trail is the product; it must be at least as durable as the action. (The README also claims "batched" writes; the code is not batched.)
*Fix:* durable write-ahead (write the decision row inside the same transaction as the verdict, or an outbox table flushed by a background worker), plus hold task references and add retry.

**A2. The policy evaluator can crash on type-mismatched comparisons.**
In `policy/dsl.py`, `lt/gt/lte/gte/between` apply Python `<`/`>` directly. If `params.amount` arrives as `"750"` (string) and the rule compares against `500` (int), Python raises `TypeError`, which propagates out of `evaluate_policy` → 500 error. The proxy fails closed on a 5xx (good), but a direct PDP caller gets an unexplained 500, and a hostile agent can *deliberately* send type-confused params to force errors instead of clean DENYs.
*Fix:* wrap condition evaluation; any exception inside a condition ⇒ condition is `False` (and log it). Add type coercion rules to the DSL spec.

**A3. `matches` runs user-supplied regex on the hot path → ReDoS.**
`re.search` with catastrophic-backtracking patterns (e.g. `(a+)+$`) against attacker-controlled `params.*` strings can pin a CPU. A malicious or careless policy author can DoS the PDP for the whole tenant — and since the system fails closed, for every agent behind it.
*Fix:* validate patterns at policy-upload time, use `re2`/`regex` with a timeout, or cap input length before matching.

**A4. Agent identity is a self-asserted header.**
The proxy reads `X-Arbiter-Agent-Id` from the caller. Any holder of the API key can claim any agent identity, polluting the audit trail and dodging per-agent rules. This is OWASP ASI03 (Identity & Privilege Abuse) in one line of code.
*Fix:* short-term, bind agent_id to the API key server-side (the `api_keys.agent_id` column already exists — enforce it). Long-term, signed agent identity (JWT/SPIFFE), see 02 §4.

**A5. Approvals are not bound to a single execution.**
An approval is granted for `(action, params)` but nothing cryptographically ties the approval to one execution of exactly those params. A direct-API agent that receives "approved" executes the action itself — nothing prevents executing it twice, or with slightly different params.
*Fix:* on approval, issue a one-time execution grant bound to a hash of `(tenant, agent, action, canonical_params)`, consumed atomically on use.

### Medium

**A6. The proxy gates only `tools/call`.** `resources/read`, `prompts/get`, and notifications pass through unexamined. Resources can exfiltrate data; `tools/list` responses carry tool descriptions straight to the model — the classic tool-poisoning vector (malicious instructions hidden in tool metadata). At minimum, `tools/list` responses should be inspectable/pinnable.

**A7. No request-side resource limits.** No rate limit per key on `/v1/decide`, no cap on `params` size (JSONB will store whatever arrives), no per-tenant quotas. A runaway agent loop is exactly the failure mode this product exists to stop — and Arbiter itself currently has no defense against it. (Already Tier-1 #1 in STRATEGY.md; this assessment promotes it to a correctness issue, not just a feature.)

**A8. Sensitive params are stored verbatim in the audit log.** `decisions.params` and `approval_requests.params` persist raw arguments — secrets, PII, card numbers — indefinitely, and render in the admin UI. The audit log becomes the juiciest target in the system, and approval params shown to humans are an ASI09 (Human-Agent Trust Exploitation) channel: injected text in params can social-engineer the reviewer.
*Fix:* redaction-at-write for known secret/PII shapes; render params as data (escaped, structured), never as markdown/HTML, in the UI.

**A9. `TRANSFORM` merge is shallow and static.** `{**ctx.params, **transform}` cannot rewrite nested fields and cannot express "cap at 500" (it sets `amount: 500` even when the agent asked for 200, because the rule's `when` guards it — but only if the policy author remembered the guard). Document the semantics; add dot-path targeting and `min`/`max`/`clamp` transforms.

**A10. `ARBITER_FAIL_MODE=open` is a one-env-var bypass of the entire product.** Keep it (some customers need availability over safety) but make it loud: warning banner in the UI, `fail_open=true` stamped on every audit row, periodic log warnings.

### Low

- `tenancy/models.py` uses naive `datetime.utcnow` for defaults while the rest of the codebase is timezone-aware. Unify.
- `time.hour`/`time.weekday` resolve `now()` per-condition; two conditions in one rule can observe different times across a boundary. Resolve once per decision (the timestamp already exists in `DecisionContext` — use it).
- In-memory session fallback in the admin server breaks with >1 replica. Fine for dev; refuse to start multi-replica without Redis.
- Effectively no test suite (`packages/tenancy/tests/` is empty). For a security product, the evaluator and DSL need exhaustive table-driven tests before anything else is built. This is task #1 in the build plan.

---

## 4. Strategic gaps (beyond code)

These are the distance between "good MCP policy proxy" and "world-class runtime governance platform":

1. **Single enforcement plane.** Tool-call gating only. No egress/network governance, no runtime-sandbox integration, no response-side inspection. → 02 §3.
2. **Identity stops at the API key.** No operator SSO, no workload identity, no signed agent identity. → 02 §4.
3. **Audit is informative, not evidential.** Rows in Postgres, mutable by anyone with DB access. Compliance (SOC 2, EU AI Act Art. 12 logging) wants tamper-evidence: hash-chained, signed, exportable. → 02 §6.
4. **No behavioral layer.** Per-call rules can't see "this agent has called `delete_*` 47 times in 5 minutes." Rate/spend limits and simple anomaly detection close most of this gap without ML. → 02 §5.
5. **Policy lifecycle is upload-and-pray.** No shadow mode, no simulator, no linter, no dry-run against historical traffic. This is the #1 adoption blocker for enforcement products. → 02 §7.
6. **Availability story.** Fail-closed + single PDP + single Postgres = governance outage halts every agent. HA PDP with cached policies and a defined degraded mode is required before any serious production deployment. → 02 §8.

---

## 5. Bottom line

Arbiter's bones are good: right layer, right defaults, right size. The work ahead is (1) hardening what exists — durable audit, crash-proof evaluator, real agent identity, execution-bound approvals; (2) adding the behavioral and lifecycle layers that make policies trustworthy to operate; and (3) extending enforcement beyond the tool-call channel so the product's claim matches the threat model. The build plan sequences all of this into entry-level-engineer-sized tasks.

# 01 — Threat Model

> What we protect, from whom, across which boundaries. Threats are mapped to the
> OWASP Top 10 for Agentic Applications (2026) where applicable, and each row says
> whether Arbiter mitigates it **today**, **partially**, or **not yet** (with the fix's home).

---

## 1. System and trust boundaries

```
                        TB1                TB2                 TB3
   ┌─────────────┐      │   ┌───────────┐  │  ┌─────────┐      │   ┌──────────────┐
   │ Agent       │──MCP─┼─► │ MCP Proxy │──┼─►│   PDP   │      │   │ Upstream MCP │
   │ (untrusted) │      │   │  :9000    │◄─┼──│  :8000  │      │   │ (semi-trusted)│
   └─────────────┘      │   └─────┬─────┘  │  └────┬────┘      │   └──────▲───────┘
                        │         │ ALLOW/TRANSFORM │               │
                        │         └─────────────────┼───────────────┘
                        │                           │
                        │                    ┌──────┴──────┐   TB4   ┌──────────┐
                        │                    │ Postgres +  │    │    │ Operator │
                        │                    │ Redis       │    │    │ (admin   │
                        │                    └──────┬──────┘    │    │  UI/API) │
                        │                           └───────────┼────┴──────────┘
```

| Boundary | Between | Crossing |
|---|---|---|
| **TB1** | Untrusted agent ↔ proxy/PDP | Bearer API key over HTTP(S); self-asserted `X-Arbiter-Agent-Id` |
| **TB2** | Proxy ↔ PDP | Plain HTTP + same bearer key (no mTLS, no workload identity) |
| **TB3** | Proxy ↔ upstream MCP server | Optional static `ARBITER_UPSTREAM_AUTH` header |
| **TB4** | Operator ↔ admin server | Email/password login, signed session cookie, per-IP login rate limit |
| **TB5** (implicit) | Agent runtime ↔ the world | **Outside Arbiter entirely** — whatever the host allows (network, fs, shell) |

TB5 is the boundary people mean when they say "the agent broke out." Arbiter only governs TB1 traffic. Deployment guidance (02 §3) makes Arbiter the *only* allowed egress so TB5 collapses into TB1.

## 2. Assets

1. **Upstream side effects** — money moved, data deleted, emails sent. The thing policies exist to control.
2. **The audit trail** — `decisions`, `manual_approval_audit`. Its integrity is the product's evidential value.
3. **Active policies** — whoever writes policy controls the agent's blast radius.
4. **API keys** (`ak_…`) and `ARBITER_KEY_SECRET` — rotation of the secret invalidates every key.
5. **Approval queue integrity** — a fooled reviewer is an authorized attack.
6. **PDP availability** — fail-closed means PDP downtime is an outage for every governed agent.
7. **Params in flight and at rest** — may contain PII/secrets.

## 3. Adversaries

| Adversary | Capabilities | Canonical move |
|---|---|---|
| **AD1 Hijacked agent** | Valid API key; crafts arbitrary tool calls; influenced by prompt injection (ASI01) | High-value call dressed up as routine; param type-confusion; flooding |
| **AD2 Malicious/compromised upstream** | Controls tool results and `tools/list` metadata | Tool poisoning: instructions in tool descriptions/results steer the agent's *next* call |
| **AD3 External network attacker** | Reaches exposed ports; no key | Credential stuffing on admin login; replaying captured requests |
| **AD4 Malicious insider / leaked key** | Holds `ak_` key or operator session | Cross-tenant probing; quiet policy weakening; audit tampering |
| **AD5 Careless operator** | Legitimate admin access | Over-broad ALLOW rules; fail-open in prod; approving without reading |

## 4. Threat register

Status: ✅ mitigated today · 🟡 partial · ❌ not yet (→ where it gets fixed)

| # | Threat | OWASP ASI | Status | Mitigation / gap |
|---|---|---|---|---|
| T1 | Injected agent attempts destructive tool call | ASI01/02 | ✅ | Policy DENY / REQUIRE_APPROVAL; default deny; enforcement is out-of-process so the model can't talk its way past it |
| T2 | Call disguised by **type confusion** (`amount: "750"`) | ASI02 | ❌ | Evaluator raises on mixed-type compare (00 §A2) → safe-fail conditions + coercion rules, Build Plan P1 |
| T3 | **Runaway loop** — thousands of individually-allowed calls | ASI02/10 | ❌ | No rate/spend limits → DSL `limit:` blocks, P2 |
| T4 | **Data exfiltration** via allowed tool (params smuggle secrets out) | ASI02 | ❌ | PII/secret detection on `params.*` with DENY/redact-TRANSFORM, P2 |
| T5 | **Tool poisoning** — malicious `tools/list` descriptions reach the model | ASI02 | ❌ | Proxy passes `tools/list` through untouched → tool-manifest pinning + description scanning, P3 |
| T6 | **Agent identity spoofing** via `X-Arbiter-Agent-Id` | ASI03 | 🟡 | Key→tenant binding is solid; agent binding exists in schema but unenforced → enforce key↔agent binding, P1; signed identity, P4 |
| T7 | **Approval replay / drift** — approval used twice or with altered params | ASI03 | 🟡 | Proxy path forwards the original body once; direct-API path unbound → one-time execution grants bound to params hash, P2 |
| T8 | **Reviewer manipulation** — injected text in params social-engineers the approver | ASI09 | 🟡 | UI shows raw params → escaped structured rendering, size caps, "this text came from the agent" framing, P2 |
| T9 | **Audit loss** — crash between action and audit write | — | ❌ | Fire-and-forget write (00 §A1) → durable write-ahead/outbox, P1 |
| T10 | **Audit tampering** by DB-level insider | — | ❌ | Plain rows → hash-chained, signed, exportable log, P4 |
| T11 | **ReDoS** via hostile policy regex | — | ❌ | → pattern validation at upload + bounded matching, P1 |
| T12 | **PDP outage as DoS** (fail-closed amplifies) | — | 🟡 | Single PDP/Postgres → HA PDP, policy cache with signed snapshots, defined degraded mode, P4 |
| T13 | Credential stuffing on admin login | — | ✅ | Per-IP rate limit, HMAC-signed httponly/samesite cookies |
| T14 | Stolen API key | ASI03 | 🟡 | HMAC-at-rest, revocation, one-time reveal — but keys are long-lived bearer tokens → short-lived credentials/mTLS, P4 |
| T15 | Cross-tenant data access | ASI03 | ✅ | Tenant resolved from key on every route; 403 on cross-tenant approval polling |
| T16 | Malicious policy upload (oversized / hostile YAML) | — | 🟡 | 256 KB cap + Pydantic validation; no semantic lint ("does this allow everything?") → policy linter, P3 |
| T17 | **Replay of captured `/v1/decide`** requests | — | ❌ | → nonce + timestamp + idempotency keys, P4 |
| T18 | **Ungoverned side channels** — agent acts outside MCP (shell, raw HTTP) | ASI10 | ❌ | Out of scope for the proxy by design → egress-governance deployment pattern + `http_request` URL allow-lists, P3/P5 |
| T19 | Fail-open quietly left on in prod | — | 🟡 | Documented env var → loud UI banner + audit stamping, P2 |
| T20 | Response-side data leak — upstream returns data the agent shouldn't see | ASI02 | ❌ | Request-only gating → bidirectional inspection, P5 |

## 5. Assumptions and out-of-scope

- **Assumed:** TLS termination in front of all public endpoints; Postgres/Redis not exposed; host OS integrity; the operator's browser is not compromised.
- **Out of scope (for now):** model-layer attacks (jailbreak prevention is a complementary product, not this one); supply-chain attacks on Arbiter's own dependencies (handled by normal SCA in CI); physical access.
- **Honest limit:** Arbiter reduces the blast radius of a misbehaving agent to "what its policies allow through governed channels." It does not make a fundamentally unsafe runtime safe — pair it with sandboxing and egress control (02 §3).

## 6. Standing review rule

Every new feature PR must answer in its description: *which trust boundary does this touch, which threat row(s) does it affect, and does it add a new asset or adversary capability?* If a feature adds a new boundary, this document gets updated in the same PR.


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
                              │  policy cache│  1 identity  2 rules  3 limits
                              └──────┬───────┘  4 content   5 behavior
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

## 5. Decision layers in the PDP (closes T2, T3, T4)

`run_pipeline` becomes an ordered chain; each layer can short-circuit to DENY:

1. **Identity** — key valid, tenant active, agent binding verified.
2. **Rules** — existing YAML evaluation, hardened: exceptions inside a condition evaluate to `false` and are logged, never thrown; regex pre-validated and bounded; transforms gain dot-path targets and `clamp`/`min`/`max` ops.
3. **Limits** — DSL extension evaluated against Redis counters (sliding window): `limit: { calls_per_min, calls_per_day, sum_per_day: {field: params.amount, max: 5000} }`. Catches runaway loops that per-call rules can't see.
4. **Content** — detectors over `params.*`: secrets (entropy + known shapes: AWS keys, JWTs, card numbers via Luhn), PII (email/SSN/phone). Verdict per detector: DENY or redact-TRANSFORM.
5. **Behavior** — per `(tenant, agent, action)` baseline over a rolling window; z-score spike on novel or high-frequency destructive actions auto-escalates to REQUIRE_APPROVAL. No ML required.

Layers 3–5 are additive: absent config means skip, so the five-minute quickstart is untouched.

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

## 10. What we deliberately do not build

- **Jailbreak/prompt-injection detection on model I/O** — complementary market (Lakera et al.); offer a pre-decision webhook so customers can plug one in.
- **Credential custody / OAuth brokering** — Composio's bet, not ours; we never hold upstream credentials beyond a pass-through header.
- **An agent framework.** Arbiter governs agents; it does not run them.

## 11. End-state data model

Existing tables (including `agents`, which is already first-class in `arbiter_core/agents.py` — it just isn't enforced at decide-time yet), plus: `execution_grants`, `audit_outbox`, `policy_shadow_results`, `tool_manifests` (pinned hashes), `limit_counters` (Redis, not Postgres). Everything else stays.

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
**P5.3 (M) Sandbox deployment kit.** Reference Docker/K8s configs where the proxy is the only egress; `deploy/` examples + docs. This is what makes "runs safely in any environment" a deployable claim, not a slogan.
**P5.4 (E) Policy template marketplace seed.** Templates for Stripe, GitHub, Salesforce in-repo; one-click install in the editor.
**P5.5 (M) Rule indexing.** Compile-time action→rule-bucket hash map with ordered wildcard merge (02 §8.1 Tier 2). Only schedule when a real policy exceeds ~1k rules — measure first (P1.7).
**P5.6 (L) Data-plane evaluator (Tier 3).** Embed the compiled evaluator in the proxy; control plane pushes signed policy snapshots; local decisions, async audit via outbox. Design review required — this is the control/data-plane split of 02 §8.1 and the hybrid-deployment unlock of 05 §4.

---

## Sequencing rules

1. Phases 0–1 are strictly ordered. After that, tasks within a phase parallelize; phases can overlap one-out.
2. Every task touching the decision path includes a latency check against the p99 < 25 ms budget.
3. Every PR answers the threat-model question (01 §6).
4. Demo cadence: end of each phase produces a scripted demo (the P2 demo — runaway loop stopped + card number redacted + Slack approval — is the sales demo).


# 04 — Engineer Onboarding

> You're new to Arbiter (and maybe to production engineering). This guide gets you
> from zero to your first merged PR. Read [00_ASSESSMENT](00_ASSESSMENT.md) for context
> and skim [01_THREAT_MODEL](01_THREAT_MODEL.md) — you'll need its vocabulary in PRs.

---

## 1. What this product is, in three sentences

AI agents act by calling tools. Arbiter sits between the agent and its tools and decides, for every single call, whether it's allowed — based on rules a human wrote, not on anything the model says. If Arbiter is down or unsure, the answer is no (**fail-closed**).

## 2. Vocabulary

| Term | Meaning |
|---|---|
| **PDP** | Policy Decision Point — the service that evaluates rules and returns a verdict (`apps/pdp-server`) |
| **PEP** | Policy Enforcement Point — the thing that obeys the verdict; here, the MCP proxy (`apps/mcp-proxy`) |
| **MCP** | Model Context Protocol — JSON-RPC standard agents use to call tools; `tools/call` is the method we gate |
| **Verdict** | One of `ALLOW`, `DENY`, `TRANSFORM` (rewrite the params), `REQUIRE_APPROVAL` (a human decides) |
| **Tenant** | One customer/team/environment; owns its keys, policy, approvals, audit log |
| **Policy bundle** | Versioned YAML of ordered rules; one active per tenant; first match wins; no match ⇒ DENY |
| **Fail-closed** | Errors/outages → DENY. The product's core promise |
| **Tool poisoning** | Attack where tool descriptions/results carry hidden instructions to the model |
| **Prompt injection** | Attack where input text hijacks the model's goal. We don't detect it; we contain its blast radius |

## 3. The life of one request (trace this before writing any code)

Agent calls a tool → what happens, file by file:

1. **`apps/mcp-proxy/arbiter_mcp_proxy/main.py`** — receives MCP JSON-RPC. Non-`tools/call` methods pass through. For `tools/call`, it POSTs `/v1/decide` to the PDP.
2. **`apps/pdp-server/arbiter_pdp/auth.py`** — resolves the Bearer `ak_…` key to a tenant (HMAC lookup in `packages/tenancy/arbiter_tenancy/service.py`).
3. **`apps/pdp-server/arbiter_pdp/routes/decide.py`** — parses the request, calls the PDP core.
4. **`packages/core/arbiter_core/pdp.py`** → **`pipeline.py`** — loads the active policy bundle (`packages/policy/arbiter_policy/service.py`, Redis-cached), builds a `DecisionContext`.
5. **`packages/policy/arbiter_policy/evaluator.py`** — walks rules top-to-bottom; **`dsl.py`** evaluates each condition. First matching rule wins; none ⇒ DENY.
6. If `REQUIRE_APPROVAL`: **`packages/core/arbiter_core/approval.py`** creates a TTL'd `ApprovalRequest`; an operator resolves it in the admin UI.
7. **`packages/audit_basic/arbiter_audit_basic/writer.py`** — writes the decision row (today: fire-and-forget; you may be the one fixing this — see P1.3).
8. The proxy obeys: ALLOW/TRANSFORM forwards upstream; DENY/unapproved returns a JSON-RPC error to the agent.

Repo map beyond the hot path: `apps/admin-server` (operator REST + React UI), `alembic/` (migrations), `deploy/` (Dockerfiles + compose), `tools/seed_demo.py` (demo data).

## 4. Dev environment

Follow "Local development (no Docker)" in the root [README](../README.md). Checklist:

- [ ] Postgres 15 + Redis 7 running (two `docker run` commands)
- [ ] `uv sync` then `uv run alembic upgrade head`
- [ ] PDP on :8000, admin on :8001, both healthy (`/healthz`)
- [ ] Log into the UI, create a tenant, activate the sample policy, create a key
- [ ] `curl` a decision (README §"Calling the PDP directly") and find its row in the audit viewer

If all boxes check, you understand the product better than most prospects do.

## 5. House rules

1. **Fail-closed is sacred.** If your change can't decide, it denies. Any code path that could ALLOW on error is a blocking review issue.
2. **The hot path is `/v1/decide`.** Budget p99 < 25 ms. No new DB round-trips or network calls on it without a design conversation.
3. **Every PR answers the threat-model question** (01 §6): which boundary, which threat rows, any new assets?
4. **Tests are table-driven where possible.** A policy-evaluation bug is a security bug; the evaluator's behavior gets pinned by `packages/policy/tests/` (created in build-plan task P0.1 — it may be your first contribution).
5. **Never log or persist raw secrets/PII** once P2.2 lands; until then, be conscious that `params` may contain anything.
6. **Migrations:** one alembic revision per PR, reversible, reviewed by someone who has run it locally.
7. Lint/format: `ruff` (config in `.ruff.toml`); CI must be green.

## 6. Your first weeks

| Step | Task | Why |
|---|---|---|
| 1 | Trace §3 with a debugger or logging; write nothing | Mental model first |
| 2 | Pick a P0.1 operator (e.g. `between`) and write its full test table | Small, real, merged in days |
| 3 | Take a Phase 0/1 task from [03_BUILD_PLAN](03_BUILD_PLAN.md) — P1.1 (crash-proof conditions) and P1.6 (loud fail-open) are ideal first features | Sized for you; acceptance criteria are the spec |
| 4 | Write a policy for a fake "payments agent" in the UI and try to break it (type confusion, huge params, weird unicode) | Attacker mindset is the job |

## 7. How to think about this domain

- **You are building the thing that says no.** Most software fails toward availability; this product fails toward safety. When in doubt, deny — a false DENY is a support ticket; a false ALLOW might be an incident report.
- **Assume the agent is hostile.** Not because it is, but because prompt injection means anyone who can get text in front of the model can borrow its permissions (OWASP ASI01). Every input from TB1 (agent side) is attacker-controlled input.
- **Determinism beats cleverness.** Operators must be able to predict verdicts from the YAML. Resist features that make evaluation context-dependent or fuzzy; put fuzziness (anomaly scores) in layers that *escalate* (to approval) rather than silently decide.
- **Read these once:** OWASP Top 10 for Agentic Applications (2026); the NSA/CISA guidance on MCP security; the MCP spec's authorization section (OAuth 2.1 + PKCE). They are the external standards this product is measured against.

## 8. Glossary of repo-specific gotchas

- `key_lookup` is an HMAC-SHA256 hex digest of the raw key — the raw key exists only at creation time, in the response body, once.
- `policy_bundles` are immutable once activated; "editing" a policy creates a new version.
- The proxy's `ARBITER_FAIL_MODE=open` exists for availability-over-safety customers. It bypasses the product. Treat any PR that touches it as security-sensitive.
- `decisions.id` *is* the request_id of the verdict — one row per decision, manual approvals get a second dedicated row in `manual_approval_audit`.
- Two `DeclarativeBase` classes exist (tenancy vs approval/audit models); FKs across them live only in migrations, not in the ORM. Don't "fix" this by merging bases without reading the note in `tenancy/models.py`.


# 05 — Enterprise Readiness

> The objections an enterprise security/platform team will raise, in roughly the order
> they arrive, and the designs that answer them. Companion to
> [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md) (which covers identity, HA,
> evidential audit) — this doc covers what that one doesn't.

---

## 1. The objection timeline

| When | Objection | Answer |
|---|---|---|
| First demo | "Can policies live in git, behind our CI?" | §2 |
| Security review | "Who governs the governor?" | §3 |
| Procurement | "Tool-call params are our data; they can't leave our network" | §4 |
| Rollout | "We have 40 teams and 300 agents" | §5 |
| Architecture board | "What if MCP isn't the standard in two years?" | §6 |
| Contract | "SOC 2 report, retention controls, RTO/RPO?" | §7 |

## 2. Policy-as-code / GitOps (Build Plan P4.7)

Enterprises do not click "Activate" in a UI. The UI remains the viewer/approver surface;
the source of truth moves to the customer's git:

- **CLI:** `arbiter lint` (P3.3 checks, CI exit codes), `arbiter simulate --against last-30d`
  (P3.2 over the API), `arbiter apply --env staging`, `arbiter rollback`.
- **API-first:** every UI capability exists as a documented admin API; the UI calls only
  that API. Anything UI-only is a bug.
- **Environments and promotion:** bundles target `dev → staging → prod` per tenant;
  promotion is an API call recorded in the activation audit trail. Same YAML, different
  blast radius.
- **Terraform provider** once the API surface stabilizes — platform teams will ask within
  the first month of a serious deployment.

## 3. Governance of the governor (Build Plan P4.8)

Policy change is the most privileged operation in the system — more privileged than any
tool call, because it moves the boundary for *all* tool calls.

- **Two-person rule:** per-tenant option — the author of a bundle cannot activate it.
  Pairs with the P4.3 roles (`policy_author` ≠ sole activator).
- **Activation audit trail:** who uploaded, who activated, diff vs previous version,
  when, from where. Rendered in the UI; exported with the decision log (02 §6).
- **Instant rollback** (02 §7) with the same two-person option for re-activation.
- **Break-glass:** a documented emergency path (activate-with-one-admin + mandatory
  reason) that pages the org and stamps every subsequent audit row until reviewed.
  Enterprises trust systems that plan for their own bypass.

## 4. Deployment models — hybrid is the unlock (Build Plan P5.6)

Three models, one codebase:

1. **Self-hosted** (exists today): everything in the customer's infra.
2. **SaaS:** control plane + data plane hosted; fastest start, hardest sell to regulated buyers.
3. **Hybrid:** control plane (admin, policy storage, approvals, audit sink) hosted by us;
   **data plane** — proxy with the embedded evaluator (02 §8.1 Tier 3) — inside the
   customer's network. Signed compiled policy snapshots flow down; decisions happen
   locally; **params never leave the customer's network** (audit export is
   customer-configurable: redacted-to-us, full-to-their-SIEM).

Hybrid is the model that wins regulated industries, and it falls out of the Tier 3
performance work rather than being a separate build. Design both together.

## 5. Organization scale: hierarchy + SCIM

Flat tenants stop working around the first 500-person customer.

- **Hierarchy:** organization → projects/environments → agents. Policies attach at any
  level; effective policy = nearest-ancestor active bundle (no merging across levels —
  merging destroys predictability; a project either inherits or overrides whole).
- **RBAC across the hierarchy:** P4.3 roles scoped to org or project.
- **SCIM provisioning** alongside OIDC (P4.3): joiners/leavers managed by the customer's
  IdP, not by Arbiter admins.
- **Per-tenant QoS** in shared deployments: decision-rate quotas per tenant so one
  customer's runaway agent can't degrade another's p99 (the noisy-neighbor version of T3).

## 6. Don't marry MCP

MCP is the right first transport, not the architecture. The PDP core is already
protocol-agnostic — `(agent, action, params)` in, verdict out. Keep it that way:

- The proxy becomes one **adapter** among several behind a small interface:
  `extract_actions(request) → [(action, params)]` + `apply_verdict(verdict, request)`.
- Candidate adapters as the market moves: A2A, OpenAI tool-calling shims, computer-use
  action streams, plain REST gateways.
- Protocol-specific logic (manifest pinning P3.5, response inspection P5.1) lives in the
  adapter; nothing protocol-shaped leaks into `arbiter_core` or `arbiter_policy`.

The bet: action governance outlives any single agent protocol.

## 7. Operational table stakes

Not differentiators — preconditions for the contract signature:

- **Certifications:** SOC 2 Type II as soon as a hosted offering exists (procurement asks
  for the report before the demo); ISO 27001 next; FedRAMP only with public-sector pull.
- **Data retention:** per-tenant retention windows and purge API for `decisions` /
  `approval_requests` (GDPR erasure; conflicts with audit immutability are resolved by
  redacting params while keeping the hash-chained envelope — design with 02 §6, not after it).
- **Multi-region:** documented RTO/RPO; control plane region failover; data plane (Tier 3)
  keeps deciding through control-plane outages by design.
- **Pen-test cadence:** annual third-party test with a publishable summary; the threat
  model ([01](01_THREAT_MODEL.md)) is the scoping document.
- **Status page + SLA:** 99.95% on the decision path (02 §8.2), with the degraded-modes
  table as the published behavior contract.

## 8. Sequencing

Nothing here preempts Phases 0–2 of the [build plan](03_BUILD_PLAN.md) — a fast, correct,
durable decision path is the product. But three items deserve early *design* attention
because retrofitting them is expensive: the API-first rule (§2 — enforce from the next PR
onward), hierarchy assumptions in new tables (§5 — every new table carries `tenant_id`
today; make sure nothing assumes tenant = org), and the adapter boundary (§6 — review any
PR that imports MCP types outside the proxy).
