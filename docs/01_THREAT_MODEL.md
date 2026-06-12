# 01 — Threat Model

> What Arbiter protects, from whom, across which boundaries. The adversary this
> product exists to contain is **the agent itself** when it has been hijacked,
> prompt-injected, goal-confused, or is simply buggy — mapped to the OWASP Top 10
> for Agentic Applications (2026). Each threat row says whether Arbiter mitigates
> it today (✅), partially (🟡), or treats it as out of scope (—).

---

## 1. System and trust boundaries

```
                        TB1                TB2                 TB3
   ┌─────────────┐      │   ┌───────────┐  │  ┌─────────┐      │   ┌──────────────┐
   │ Agent       │──────┼─► │ MCP Proxy │──┼─►│   PDP   │      │   │ Upstream MCP │
   │ (untrusted) │ MCP/ │   │  :9000    │◄─┼──│  :8000  │      │   │ (semi-trusted)│
   └─────────────┘ SDK/ │   └─────┬─────┘  │  └────┬────┘      │   └──────▲───────┘
                   HTTP │         │ ALLOW/TRANSFORM │               │
                        │         └─────────────────┼───────────────┘
                        │                           │
                        │                     ┌─────┴──────┐  TB4  ┌──────────┐
                        │                     │  SQLite    │   │   │ Operator │
                        │                     │ (one file) │   │   │ console  │
                        │                     └────────────┘   └───┴──────────┘
```

| Boundary | Between | Crossing |
|---|---|---|
| **TB1** | Untrusted agent ↔ proxy/PDP | Bearer API key over HTTP(S); advisory `X-Arbiter-Agent-Id` (overridden by a bound key) |
| **TB2** | Proxy ↔ PDP | HTTP + same bearer key; optional per-decision nonce for replay protection |
| **TB3** | Proxy ↔ upstream MCP server | Optional static auth header per upstream; tool-manifest pinning |
| **TB4** | Operator ↔ admin console | Email/password login or static admin token; signed session cookie; per-IP login rate limit |
| **TB5** (implicit) | Agent runtime ↔ the world | **Outside Arbiter** — whatever the host allows (network, fs, shell) |

TB5 is the boundary people mean when they say "the agent broke out." Arbiter
governs the tool-call channel (TB1); the deployment pattern in
[02_ARCHITECTURE](02_ARCHITECTURE.md) runs the agent in an egress-locked sandbox
whose only path out is the proxy, collapsing TB5 into TB1.

## 2. Assets

1. **Upstream side effects** — money moved, data deleted, emails sent. The thing policies exist to control.
2. **The audit trail** — the `decisions` chain. Its integrity is the product's evidential value.
3. **Active policy** — whoever writes policy controls the agent's blast radius.
4. **API keys** (`ak_…`) and the three secrets (`ARBITER_KEY_SECRET`, `ARBITER_AUDIT_SECRET`, `ARBITER_SESSION_SECRET`).
5. **Approval queue integrity** — a fooled reviewer is an authorized attack.
6. **PDP availability** — fail-closed means PDP downtime denies every governed agent.
7. **Params in flight and at rest** — may contain PII/secrets.

## 3. Adversaries

| Adversary | Capabilities | Canonical move |
|---|---|---|
| **AD1 Hijacked agent** | Valid API key; crafts arbitrary tool calls; influenced by prompt injection (ASI01) | High-value call dressed up as routine; param type-confusion; flooding |
| **AD2 Malicious/compromised upstream** | Controls tool results and `tools/list` metadata | Tool poisoning: instructions in tool descriptions/results steer the agent's *next* call |
| **AD3 Malicious insider / leaked key** | Holds an `ak_` key or operator session | Cross-tenant probing; quiet policy weakening; audit tampering |
| **AD4 Careless operator** | Legitimate admin access | Over-broad ALLOW rules; fail-open in prod; approving without reading |

AD1 is the primary adversary — a capable agent acting against the operator's
intent. Arbiter's whole job is to bound what that agent can do.

## 4. Threat register

Status: ✅ mitigated · 🟡 partial · — out of scope. The "where" column names the
implementing module/feature.

| # | Threat | OWASP ASI | Status | Mitigation |
|---|---|---|---|---|
| T1 | Injected agent attempts a destructive tool call | ASI01/02 | ✅ | First-match policy DENY / REQUIRE_APPROVAL; default-deny; enforcement is out-of-process so the model can't talk past it (`engine/engine.py`) |
| T2 | Call disguised by **type confusion** (`amount: "750"`) | ASI02 | ✅ | Crash-proof conditions: any error in a condition resolves to `false`, never throws; the limits/behavior layers still catch the effect (`engine/conditions.py`) |
| T3 | **Runaway loop** — thousands of individually-allowed calls | ASI02/10 | ✅ | Sliding-window rate & spend limits per (tenant, agent, action) (`engine/limits.py`) |
| T4 | **Data exfiltration** through an allowed tool (params smuggle secrets out) | ASI02 | ✅ | Secret/PII detection on `params.*` with DENY or redact-TRANSFORM, applied even on allow-listed egress (`engine/content.py`) |
| T5 | **Tool poisoning** — malicious `tools/list` descriptions reach the model | ASI02 | ✅ | Proxy fingerprints each upstream manifest; a changed manifest requires operator re-approval before calls flow (`servers/proxy.py`, `store/audit.py`) |
| T6 | **Agent identity spoofing** via `X-Arbiter-Agent-Id` | ASI03 | ✅ | A key bound to an agent overrides any claimed id server-side; the header is advisory (`store/tenants.py`, `service.py`) |
| T7 | **Approval replay / drift** — approval reused or used with altered params | ASI03 | ✅ | One-time execution grants bound to `sha256(tenant, agent, action, canonical_params)`, consumed atomically (`store/approvals.py`) |
| T8 | **Reviewer manipulation** — injected text in params social-engineers the approver | ASI09 | ✅ | Console renders params as escaped, structured data with an "agent-supplied" provenance label; never as HTML/markdown (`ui/app.js`) |
| T9 | **Audit loss** — crash between action and audit write | — | ✅ | The decision row is written in the same transaction that advances the chain head, before the verdict returns (`store/audit.py`) |
| T10 | **Audit tampering** by a DB-level insider | — | ✅ | Per-tenant hash chain + HMAC signature per row; `verify-chain` pinpoints the first broken row (`store/audit.py`, `arbiter verify-chain`) |
| T11 | **ReDoS** via a hostile policy regex | — | ✅ | Catastrophic patterns rejected at policy-load time; match input length-capped (`engine/conditions.py`) |
| T12 | **PDP outage as DoS** (fail-closed amplifies) | — | 🟡 | Stateless PDP behind a load balancer; SQLite/shared-volume keeps replicas consistent. Signed-snapshot data-plane caching is the next step (02 §6) |
| T13 | Credential stuffing on the admin console | — | ✅ | Per-IP login rate limit; HMAC-signed httponly/samesite cookies |
| T14 | Stolen API key | ASI03 | 🟡 | HMAC-at-rest, revocation, one-time reveal — but keys are long-lived bearer tokens; short-lived/mTLS credentials are future work |
| T15 | Cross-tenant access | ASI03 | ✅ | Tenant resolved from the key on every route; 403 on cross-tenant approval polling |
| T16 | Malicious policy upload (oversized / hostile / over-broad YAML) | — | ✅ | 256 KB cap + schema validation + a linter (unreachable rules, missing default, over-broad ALLOW) that blocks activation on errors (`engine/linter.py`) |
| T17 | **Replay of captured `/v1/decide`** requests | — | ✅ | Optional per-decision nonce with a freshness window (`ARBITER_REPLAY_PROTECTION`, `store/audit.py`) |
| T18 | **Ungoverned side channels** — agent acts outside the tool channel (shell, raw HTTP) | ASI10 | 🟡 | Out of scope for the proxy by design; `host_in` egress allow-lists + the egress-locked sandbox deployment pattern close it at the runtime layer (02 §3) |
| T19 | Fail-open quietly left on in prod | — | ✅ | Every fail-open call is counted and heartbeated to the PDP; a red banner shows in the console; a loud startup warning logs (`servers/proxy.py`, `ui/app.js`) |
| T20 | Response-side data leak — upstream returns data the agent shouldn't see | ASI02 | ✅ | Response inspection: redact PII / deny oversized or policy-violating results before the model sees them (`engine/engine.py` `inspect_response`) |
| T21 | **No rapid containment** — a compromised agent keeps acting while operators edit YAML | ASI10 | ✅ | Layer-0 emergency freeze (tenant/agent/key); reason-required and audited; overrides every rule and pending approval (`engine/freeze.py`) |
| T22 | **Novel/spiking destructive behavior** below per-call thresholds | ASI02/10 | ✅ | Behavioral layer: first-ever or spiking watched actions auto-escalate to a human, deterministically (`engine/behavior.py`) |

## 5. Assumptions and out-of-scope

- **Assumed:** TLS termination in front of all public endpoints; the SQLite file is not exposed; host OS integrity; the operator's browser is not compromised.
- **Out of scope:** model-layer attacks (jailbreak *prevention* is a complementary product — Arbiter contains the blast radius of a successful one); supply-chain attacks on Arbiter's own (minimal) dependencies; physical access.
- **Honest limit:** Arbiter reduces the blast radius of a misbehaving agent to "what its policies allow through the tool-call channel." It does not make a fundamentally unsafe runtime safe — pair it with sandboxing and egress control (02 §3).

## 6. Standing review rule

Every change to the decision path should answer: *which trust boundary does this
touch, which threat row(s) does it affect, and does it add a new asset or
adversary capability?*
