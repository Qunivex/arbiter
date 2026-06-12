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
