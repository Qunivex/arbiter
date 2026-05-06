# Runtime Decision Layer for Autonomous Agents — Design, Plan & MVP

## 1. Design Philosophy

The existing system is a **Policy Information Point (PIP)** — it watches, logs, and alerts after the fact. The target system is a **Policy Decision Point (PDP)** that sits *in the agent's execution path*, returns a verdict in <50ms, and drives behavior rather than describing it.

The architecture below is intentionally layered so each layer can be added without rewriting earlier ones. Your existing logging/enforcement code becomes Layer 0 — it stays useful as the "audit & telemetry" surface that every other layer feeds into.

---

## 2. System Architecture (Layered)

```
                     +---------------------------------------+
                     |         Admin UI / Dev Tools           |
                     |  (policy editor, decision feed, sim)   |
                     +---------------------------------------+
                                       |
+---------+    request    +---------------------------------+
|  Agent  | ------------> |     Policy Enforcement Point     |
| (PEP)   | <- verdict -- |   (SDK / sidecar / LLM proxy)    |
+---------+               +---------------------------------+
                                       |
                                       | (decision request)
                                       v
                     +---------------------------------------+
                     |       Policy Decision Point (PDP)      |  <-- THE CORE
                     |  evaluates: policy + context + risk    |
                     +---------------------------------------+
                       |          |           |           |
                       v          v           v           v
                +---------+ +---------+ +---------+ +-----------+
                | Policy  | | Risk    | | Context | | Approval  |
                | Bundles | | Engine  | | Broker  | | Workflow  |
                +---------+ +---------+ +---------+ +-----------+
                       |
                       v
                 +-----------------------------------------+
                 |  Audit & Telemetry (your existing layer) |
                 |  + signed decision receipts (later)      |
                 +-----------------------------------------+
```

### Layer responsibilities

**Layer 0 — Audit & Telemetry (you already have this)**
Keeps doing what it does. Now it stores not just violations but every *decision* (allow, deny, transform, escalate) with reasoning. This becomes the source of truth for compliance and the input data for risk scoring.

**Layer 1 — Decision API & PEP (build first)**
A single REST/gRPC endpoint: `POST /decide` that takes `{agent_id, action, params, context}` and returns `{verdict, reason, policy_version, request_id}`. PEPs are the lightweight clients — an SDK that wraps tool calls, or a transparent proxy in front of the LLM provider, or middleware for LangChain/CrewAI/etc. The agent must call the PDP *before* side effects.

**Layer 2 — Policy Bundles & DSL**
Policies live as YAML/Rego/CEL files in the customer's git repo, get bundled, signed, and pushed to the PDP. Hot-reload without restart. Versioned so every decision references which policy version produced it.

**Layer 3 — Verdict Types (the real power)**
Beyond ALLOW/DENY:
- `TRANSFORM` — return a modified version of the action (cap a refund, redact PII, rewrite a SQL statement)
- `REQUIRE_APPROVAL` — pause execution, route to human queue
- `SHADOW` — let it through but flag (for testing new policies)
- `DEFER` — re-evaluate after some condition (rate limit recovery, etc.)

**Layer 4 — Context Broker**
At decision time, pull external context: user tier from CRM, agent identity from IAM, time-of-day, current quota usage, recent agent behavior. Cache aggressively. This is what makes decisions *contextual* instead of static.

**Layer 5 — Risk Scoring Engine**
Combines action sensitivity, agent reputation, anomaly detection vs. baseline, and business context into a single risk score. Policies can reference the score: `if risk > 0.7 then REQUIRE_APPROVAL`. Start rule-based, evolve to ML.

**Layer 6 — Approval Workflow**
Async queue with Slack/Teams/PagerDuty/email integrations. SLA timers, auto-deny on timeout, multi-party approvals, audit trail of who approved what.

**Layer 7 — Identity & Credential Broker**
Agents get cryptographic identities (SPIFFE-style). The broker issues short-lived, scoped credentials at decision time instead of agents holding long-lived API keys. Drastically shrinks blast radius of a compromised agent.

**Layer 8 — Simulation & Shadow Mode**
Replay historical agent traces against new policy bundles. "If I turned this rule on last week, what would have changed?" Removes the fear of policy changes. Also enables policy CI/CD.

**Layer 9 — Cryptographic Audit Trail**
Every decision becomes a signed receipt (agent_id, action, params hash, verdict, policy_version, timestamp, signature). Append-only, Merkle-tree-backed. This is the SOC2/HIPAA/EU AI Act story.

---

---


### Must-have (the irreducible core)
1. **Decision API** — `POST /decide` with sub-100ms p95 latency at low load
2. **Python SDK** — drop-in middleware for LangChain (the most common framework in early-stage AI startups)
3. **Three verdicts** — `ALLOW`, `DENY`, `REQUIRE_APPROVAL` (skip TRANSFORM for MVP — it's high-leverage but adds complexity)
4. **YAML policy bundles** with hot-reload
5. **Slack approval flow** with timeout and auto-deny
6. **Shadow mode** — critical, because it lets the startup deploy without breaking their agent on day one
7. **Decision feed UI** — minimal: live table of decisions with verdict, policy, latency, reason
8. **Sample agent** — a working LangChain agent demonstrating each verdict path
9. **One-command setup** — Docker Compose, ships with sample policies
10. **A 1-page integration guide** — copy-paste from "we have a LangChain agent" to "decisions are flowing"

### Explicitly out of MVP scope (add later)
- TRANSFORM verdict (Week 4+ post-MVP)
- Risk scoring engine (rule-based scoring inside policies is enough for MVP)
- Cryptographic signed receipts (plain audit log is fine for early customers)
- Identity & credential broker (huge feature, defer until enterprise deals)
- Multi-framework SDKs (just Python + LangChain for MVP)
- Policy simulator beyond shadow mode (CLI replay is the MVP version)
- Multi-tenant billing, SSO, RBAC on the admin UI (manual setup is fine)

### What the startup gets to test
- Wire their existing agent to the PDP in <30 minutes
- Write a policy like "any tool call that touches `customer_data` table requires approval if outside business hours" and watch it work
- Run in shadow mode for a week, then flip to enforcing
- Get a Slack ping when a high-risk action needs approval, click approve, agent proceeds
- Open the UI and see the last 1000 decisions with reasons

This is the smallest thing that demonstrates the *category* — runtime decisions, not after-the-fact monitoring — to a startup that already has agents in production.

---

## 5. Pivot from current system (concrete migration)

Your existing logger/enforcer becomes Layer 0. Concretely:

- Today: agent does action → enforcement code checks rules → logs violation → optionally blocks
- Tomorrow: agent calls `pdp.decide(action)` → PDP evaluates → returns verdict → SDK enforces → decision logged via your existing logger

The existing rule code can be ported into the policy DSL almost mechanically. Existing logging stays exactly as-is, just receives richer events. No data is lost, no rewrite needed — your work to date becomes the foundation, not legacy.

---

## 6. Architectural choices to lock in early

A few decisions are expensive to reverse — make them explicitly upfront:

- **Sync vs async decision calls:** start sync (request/response), but design the SDK so async/streaming verdicts are possible (you'll need it for long-running approvals)
- **Fail-open vs fail-closed:** make it per-action, configured in policy. Production agents can't tolerate global fail-closed.
- **Where policies live:** customer's git repo, not your DB. This is the moat — once their policies are in their repo with PR reviews, switching cost is enormous.
- **Latency budget:** publish a hard SLO (e.g., 50ms p95) and benchmark every PR against it. Decision-path latency is a feature.
- **Identity model:** even if you don't build a credential broker for MVP, give every agent an `agent_id` from day one. Retrofitting identity later is painful.
