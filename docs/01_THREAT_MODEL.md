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
| T18 | **Ungoverned side channels** — agent acts outside MCP (shell, raw HTTP) | ASI10 | ❌ | Out of scope for the proxy by design → egress-governance deployment pattern + `http_request` URL allow-lists + runtime attestation (`runtime.attested` policy field so policies can require contained runtimes), P3/P5 |
| T19 | Fail-open quietly left on in prod | — | 🟡 | Documented env var → loud UI banner + audit stamping, P2 |
| T20 | Response-side data leak — upstream returns data the agent shouldn't see | ASI02 | ❌ | Request-only gating → bidirectional inspection, P5 |
| T21 | **No rapid containment** — compromised agent keeps acting while operators edit YAML | ASI10 | ❌ | → emergency freeze, layer-0, ≤5 s propagation (02 §10), P2.6. Counter-abuse: freeze itself is role-gated, reason-required, audited |
| T22 | **Delegation abuse** — sub-agent exceeds parent authority or launders identity through spawn chains | ASI03/10 | ❌ | → attenuation-only delegation grants, intersection semantics, chain in audit (02 §11), P5.7 |
| T23 | **Approval fatigue** — reviewers rubber-stamp under volume; the human layer silently fails | ASI09 | ❌ | → risk-scored queues, batch grants, fatigue telemetry with rubber-stamp signal (02 §9), P2.7/P3.10 |

## 5. Assumptions and out-of-scope

- **Assumed:** TLS termination in front of all public endpoints; Postgres/Redis not exposed; host OS integrity; the operator's browser is not compromised.
- **Out of scope (for now):** model-layer attacks (jailbreak prevention is a complementary product, not this one); supply-chain attacks on Arbiter's own dependencies (handled by normal SCA in CI); physical access.
- **Honest limit:** Arbiter reduces the blast radius of a misbehaving agent to "what its policies allow through governed channels." It does not make a fundamentally unsafe runtime safe — pair it with sandboxing and egress control (02 §3).

## 6. Standing review rule

Every new feature PR must answer in its description: *which trust boundary does this touch, which threat row(s) does it affect, and does it add a new asset or adversary capability?* If a feature adds a new boundary, this document gets updated in the same PR.
