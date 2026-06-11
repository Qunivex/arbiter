# 02 — Architecture

> How Arbiter is built. It is a defense-in-depth **runtime governance** layer for
> AI agents: every tool call passes through a layered decision chain before it can
> have an effect. Section references point at threats in
> [01_THREAT_MODEL](01_THREAT_MODEL.md).

---

## 1. Design principles (non-negotiable)

1. **Fail closed.** Ambiguity, errors, and outages resolve to DENY. Fail-open is an explicit, loud, audited exception.
2. **Enforcement outside the agent.** Nothing the model can be talked into changes the verdict — the decision runs out-of-process.
3. **Deterministic and explainable.** Every verdict names the rule, layer, policy version, and the inputs that produced it.
4. **Audit is evidence.** If the action happened, the record exists and can be proven untampered.
5. **Simple by default.** Five-minute setup; zero infrastructure. Advanced layers are additive, never prerequisites.

## 2. System shape

```
                       ┌──────────────────── GOVERNED ZONE ───────────────────┐
 ┌─────────┐  MCP /    │  ┌───────────┐                ┌──────────────────┐   │
 │  Agent  │  SDK /    │  │ MCP Proxy │───ALLOW/───────►│ Upstream MCP × N │   │
 │ runtime │  HTTP     │  │  :9000    │   TRANSFORM    └──────────────────┘   │
 │(sandbox)│──────────►│  └─────┬─────┘   (egress allow-listed by host_in)    │
 └─────────┘           │        │ /v1/decide                                  │
                       └────────┼─────────────────────────────────────────────┘
                          ┌─────┴──────┐   decision layers, in order:
                          │    PDP     │   0 freeze   1 rules   2 limits
                          │   :8000    │   3 content  4 behavior  (+ response)
                          └─────┬──────┘
                       ┌────────┼─────────────────┐
                ┌──────┴───┐ ┌──┴──────────┐ ┌────┴──────────┐
                │  SQLite  │ │ Audit chain │ │  Admin console│
                │ one file │ │ (signed)    │ │    :8001      │
                └──────────┘ └─────────────┘ └───────────────┘
```

Three small servers over one SQLite file, all pure standard library:

| Server | Port | Role |
|---|---|---|
| **PDP** | 8000 | the decision API (`/v1/decide`, approvals, explain, etag) |
| **Admin console** | 8001 | operator REST API + the dark-console UI |
| **MCP proxy** | 9000 | drop-in gateway: gates `tools/call`, fans out to N upstreams |

They can run in one process (`python -m arbiter run`) or separately against a
shared file/volume — SQLite WAL mode keeps them consistent. There is no other
path to a verdict than the engine, so the proxy, the SDK, the direct API, and the
offline simulator all enforce identically.

## 3. The codebase, by responsibility

```
arbiter/
  engine/      pure decision logic, no I/O — the same code runs everywhere
    conditions.py  hardened operators (crash-proof, ReDoS-safe, spoof-resistant host_in)
    policy.py      the policy model + loader + transforms
    limits.py      sliding-window rate & spend counters
    content.py     secret/PII detectors (Luhn, entropy, known shapes)
    behavior.py    novel/spike escalation (deterministic, no ML)
    freeze.py      the layer-0 kill switch
    engine.py      the layered chain + response inspection
    linter.py      upload-time static checks
  store/         SQLite persistence: tenants, policies(+pointer), approvals(+grants), audit
  servers/       pdp, admin, proxy, run
  service.py     wires the engine to the stores — the one decision pipeline
  sdk.py         the Python client (guard / wrap_tools / OpenAI shim)
  cli.py         the `arbiter` command
  notify.py      Slack / webhook approval routing with signed callbacks
  httpkit.py     a ~200-line stdlib HTTP micro-kit
  ui/            the no-build console (index.html + app.js + style.css)
```

## 4. The decision chain (closes T1–T4, T21, T22)

`DecisionEngine.decide` runs an ordered chain; each layer can short-circuit. Later
layers are additive — absent config means skip, so a one-rule policy stays one rule.

0. **Freeze** — is this tenant/agent/key frozen (§7)? Evaluated first, overridable by nothing. A frozen scope denies even if every rule says ALLOW.
1. **Rules** — first-match YAML policy. Hardened: an exception inside a condition evaluates to `false` and is logged, never thrown (T2); regex is pre-validated and bounded (T11); transforms support dot-paths and `clamp_max/clamp_min/set/remove`. Action matching supports exact names, lists, and globs; conditions support `any`/`all`/`not` groups.
2. **Limits** — sliding-window rate & spend caps per (tenant, agent, action). Catches runaway loops a per-call rule can't see (T3).
3. **Content** — detectors over `params.*`: credit cards (Luhn), AWS keys, JWTs, SSNs, private keys, high-entropy secrets. Verdict per policy: DENY or redact-TRANSFORM — applied even on allow-listed egress (T4).
4. **Behavior** — per (tenant, agent, action): a first-ever watched action, or a spike beyond a threshold in a window, auto-escalates to REQUIRE_APPROVAL or DENY (T22). Deterministic; no ML.

**Response inspection** (closes T20). When the policy declares a `response` block,
the proxy sends the upstream result back to `/v1/inspect`; the same engine
evaluates `result.*` fields and can redact PII or deny oversized/disallowed
payloads before the model ever sees them.

**Enforcement modes.** `mode: monitor` computes the real verdict, records what it
*would* have done (`would_decision`), but returns ALLOW — so a new tenant observes
before enforcing. `enforce` blocks for real. The console shows a banner while a
monitor policy is live.

## 5. Identity (closes T6, T15)

- **Tenant ← API key.** `ak_…` keys are persisted only as an HMAC-SHA256 digest; lookup is constant-time and indexed. Rotating `ARBITER_KEY_SECRET` invalidates every key.
- **Agent ← bound key.** A key bound to an agent makes that agent's name authoritative; a caller-supplied `X-Arbiter-Agent-Id` that disagrees is recorded as `claimed_agent_id` but never trusted. Spoofing a bound agent is impossible (T6).
- **Operator.** Email/password login (rate-limited, signed cookie) or a static `ARBITER_ADMIN_TOKEN` for CLI/CI. Every route resolves the tenant from the key; cross-tenant access is refused (T15).

## 6. Policy lifecycle (closes T16 — the adoption unlock)

Default-deny is only adoptable if operators aren't afraid of it. Enforcement is a
dial, not a switch:

- **Pointer-model deployments.** `policy_bundles` are immutable artifacts; one `policy_deployments` row per tenant points at the live bundle, the previous bundle (instant rollback), and an optional shadow bundle. A deploy is one transaction that bumps a monotonic `etag` and appends to an append-only history — atomic switch, zero observable gap, full "what was live at time T".
- **Monitor → deny queue → draft → simulate → shadow → enforce.** Observe in monitor mode; the deny queue surfaces would-be denies with a one-click "draft ALLOW rule"; draft-from-traffic generates a starter policy from observed actions; the simulator replays stored decisions against a draft and shows the verdict diff; a shadow bundle evaluates on live traffic without affecting verdicts; then flip to enforce.
- **Linter.** Upload-time checks (unreachable rules, missing default, over-broad ALLOW, unbounded regex) block activation on errors.
- **Explanations.** Any decision can be replayed with a full rule-by-rule, condition-by-condition trace (`X-Arbiter-Explain`, or the console's "Why" drawer).

## 7. Emergency stop (freeze) (closes T21)

Steady-state intent lives in policy; incident response needs speed. Freeze is
layer 0: freeze an `agent`, `api_key`, or whole `tenant` with one API call (reason
required, audited). A frozen scope denies everything — no rule, transform, or
pending approval overrides it. The behavioral and limits layers can be configured
to escalate; the operator (or an automation) freezes when escalations pile up.

## 8. Evidential audit (closes T8, T9, T10)

- **Durability.** The decision row is written in the same transaction that advances the per-tenant chain head, *before* the verdict returns. If the action happened, the record exists.
- **Tamper evidence.** Each row carries `(chain_seq, prev_hash, row_hash, signature)`: `row_hash = sha256(prev_hash + canonical core fields)`, `signature = HMAC(audit_secret, row_hash)`. `arbiter verify-chain` recomputes the chain and pinpoints the first broken row. An insider can edit a row but can't do so undetectably without the audit secret.
- **Redaction at write.** Content-layer findings are masked *before* persistence, so the audit log never becomes the secret store (T8).

## 9. Approvals & human-in-the-loop (closes T7)

- A REQUIRE_APPROVAL verdict creates a TTL'd request. The console (or a Slack/webhook with signed one-click callbacks) resolves it.
- Approval issues a **one-time execution grant** bound to `sha256(tenant, agent, action, canonical_params)`, single-use, short TTL, consumed atomically. The same approval can't authorize two executions, and an approval for `amount: 500` can't authorize `amount: 5000` (T7).
- Params are rendered as escaped, structured, provenance-labelled data — never as markdown/HTML (T8).

## 10. Performance & availability

- Rule evaluation is in-memory and sub-millisecond; the live simulation shows avg ~0.2–0.6 ms for the full layer chain. Compiled policies are cached per (tenant, etag); a deploy changes the etag so stale entries are simply never read again.
- The PDP is stateless per request; run replicas behind a load balancer against a shared SQLite file/volume. Fail-closed: PDP unreachable ⇒ the proxy denies (or, explicitly and loudly, fails open).

## 11. Deployment: containment is the honest answer to "breakout"

Arbiter governs the tool-call channel. An agent with raw shell or network access
has channels it never sees (T18). The production pattern is to run the agent
runtime in a network-restricted sandbox whose **only** egress is the proxy —
then `host_in` egress allow-lists and the full layer chain are the chokepoint.
Arbiter is the lock on a closed door; it cannot retrofit a door onto an open room.

## 12. What Arbiter deliberately does not do

- **Jailbreak/prompt-injection detection on model I/O** — a complementary product; Arbiter contains the blast radius of a successful injection rather than detecting it.
- **Credential custody / OAuth brokering** — it never holds upstream credentials beyond an optional pass-through header.
- **Run agents.** Arbiter governs agents; it is not an agent framework.

## 13. Future directions (not built here)

Honestly scoped so the as-built picture stays clear: signed-snapshot data-plane
caching for sub-millisecond local decisions; mTLS / workload identity between proxy
and PDP; OIDC + RBAC for operators; native SIEM export (S3/Splunk/Datadog);
multi-agent delegation grants (attenuation-only); and a Postgres backend for very
large multi-region deployments. The engine is already protocol- and
storage-agnostic, so each is additive.
