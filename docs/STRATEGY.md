# Arbiter — Design, Competitive Position, and Roadmap

> A working document covering: (1) what Arbiter is and how it works today,
> (2) how it compares to existing AI-runtime-governance tools, and
> (3) where to invest next to make autonomous agents materially safer.

---

## 1. Current design

### 1.1 Architecture

```
┌──────────┐   MCP JSON-RPC    ┌───────────┐   POST /v1/decide   ┌────────────────┐
│  Agent   │ ────────────────► │ MCP Proxy │ ──────────────────► │   PDP server   │
│ (Claude, │                   │  :9000    │ ◄── verdict ─────── │  policy + DB   │
│ GPT, …)  │ ◄──────────────── │           │                     └─────┬──────────┘
└──────────┘   tool result     └─────┬─────┘                           │
                                     │ ALLOW / TRANSFORM               │ writes
                                     ▼                                 ▼
                              Upstream MCP server               Postgres + Redis
                              (Stripe, GitHub, …)                     │
                                                                      ▲
                              ┌──────────────────────┐                │
                              │   Admin server +     │ ───────────────┘
                              │   React UI  :8001    │
                              │ tenants / policies / │
                              │ approvals / audit    │
                              └──────────────────────┘
                                       ▲
                                       │ login (cookie)
                                       │
                                  Operator
```

Five processes, five tables, one repo. No optional modules, no plan tiers, no
kill switches — those layers were removed in the rebuild because policy rules
already express the same intent more clearly.

### 1.2 Components

| Component | Path | Port | Purpose |
|---|---|---|---|
| **PDP** | `apps/pdp-server` | 8000 | `POST /v1/decide`, `GET /v1/approvals/{id}` |
| **Admin server** | `apps/admin-server` | 8001 | REST API for tenant/policy/approval/audit management; serves the UI |
| **Admin UI** | `apps/admin-server/ui` | — | React + Vite + Tailwind, built into static `dist/` |
| **MCP Proxy** | `apps/mcp-proxy` | 9000 | Drop-in MCP gateway that gates `tools/call` through the PDP |

### 1.3 Data model (5 tables)

| Table | Purpose |
|---|---|
| `tenants` | Customer/team/environment scope |
| `api_keys` | One-way HMAC-SHA256 lookup, indexed; one-time reveal at creation |
| `policy_bundles` | Versioned YAML policies; one active per tenant |
| `approval_requests` | Created on `REQUIRE_APPROVAL`; TTL'd; resolved by an operator |
| `decisions` | Immutable audit log of every verdict |

### 1.4 Feature surface

| Layer | Capability |
|---|---|
| **PDP** | YAML policy evaluation, ALLOW / DENY / TRANSFORM / REQUIRE_APPROVAL, sub-20 ms decisions |
| **Auth** | API keys verified via constant-time HMAC-SHA256 lookup (no per-request bcrypt scan), one-time reveal, revocation |
| **Multi-tenancy** | Each tenant has its own keys, policy, approvals queue, and audit log |
| **Policy DSL** | 13 operators (`eq`, `ne`, `lt/gt/lte/gte`, `in`, `not_in`, `between`, `contains`, `matches`, `exists`, `not_exists`); dot-paths into `params.*` and `metadata.*`; time-of-day fields |
| **Approvals** | Auto-created on `REQUIRE_APPROVAL`, TTL-enforced, resolvable from UI; agent can poll the PDP or the proxy can block |
| **Audit log** | Every decision written async (batched, never blocks hot path); filterable by tenant/agent/verdict/time |
| **MCP proxy** | Single-file, drop-in, no agent code changes; gates `tools/call`, passes everything else through |
| **Admin UI** | Login, dashboard, tenants, API keys, YAML editor with samples, approvals queue with inline approve/deny, audit viewer |
| **Security** | Login rate-limit per IP, signed session cookies, security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), CORS allow-list, fail-closed default, 256 KB policy size cap |
| **Operations** | One `docker compose up`, one consolidated alembic migration, env-only configuration |

### 1.5 End-to-end customer journey

**Operator (one-time per tenant)**

1. `docker compose up` → admin UI at `http://localhost:8001`
2. Log in with the email/password from `.env`
3. Create a tenant ("Acme Corp")
4. Upload a policy YAML (a sample is pre-filled in the editor) and click **Activate**
5. Create an API key — the raw `ak_…` value is shown once; copy it now

**Engineer (one-time per agent)**

6. Set the agent's MCP endpoint to `http://arbiter-proxy:9000/mcp` and add header `Authorization: Bearer ak_…`
7. Set `ARBITER_UPSTREAM_URL` on the proxy to point at the real MCP server (Stripe, GitHub, internal tool, …)

**Runtime (every tool call, automatic)**

8. Agent calls a tool → proxy → PDP → verdict → proxy forwards (or blocks) → upstream → result back to agent
9. On `REQUIRE_APPROVAL`, the proxy returns an approval ID; the operator approves in the UI; the agent retries (or the proxy blocks-and-polls until resolved)

That's the entire product surface today. From a customer's first login to their agent being governed: under five minutes.

---

## 2. Competitive landscape

There are three concentric circles around what Arbiter does. None of them
solves the same shape, but each one bites a piece.

### 2.1 Generic policy engines (mature, not AI-aware)

| Tool | Strength | Why it isn't enough for AI agents |
|---|---|---|
| **Open Policy Agent (OPA)** | Industry-standard PDP, Rego, huge ecosystem | Steep Rego learning curve; no MCP integration; no human-in-the-loop approval workflow; no agent-shaped audit |
| **Cerbos** | Cleaner DSL than Rego, fast | Built for service-to-service authz, not agent action gating |
| **Oso / Permit.io / Aserto** | Friendly DX for app authorization | Per-user RBAC mindset; no MCP, no agent identity, no approval flow |

**Where Arbiter wins:** YAML beats Rego for non-engineers. We bake in the MCP
transport, approval workflow, and agent-shaped audit log so operators don't
have to assemble three tools.

### 2.2 AI guardrails (LLM-output-focused)

| Tool | Focus | Gap vs. action governance |
|---|---|---|
| **Lakera, Pangea AI Guard, Prompt Security** | Prompt-injection / PII / jailbreak filters on LLM I/O | They watch *text*, not *actions*. Even if a jailbreak slips through, they cannot stop the resulting `delete_user(id=42)` tool call. |
| **NeMo Guardrails (NVIDIA)** | Conversational rails inside the agent process | In-process, framework-coupled, no audit. Bypassed by any caller outside the framework. |
| **Guardrails AI** | Output schema validation | Validates the *shape* of LLM output, not the consequences of tool execution. |
| **Robust Intelligence, HiddenLayer, Protect AI** | Model-security / red-teaming / supply chain | Pre-deployment scanning, not runtime authorization. |

**Where Arbiter wins:** they protect the *model*; Arbiter protects the *blast
radius*. Both are useful — Arbiter sits at the action plane they don't reach.

### 2.3 MCP / agent runtime infrastructure (closest competitors, all <2 yrs old)

| Tool | What they do | Differences |
|---|---|---|
| **Invariant Labs** | Agent security / declarative guardrails | Closest in spirit. Heavier policy language, more research-lab feel; less focus on "operator opens a UI and uploads YAML." |
| **Lasso Security** | LLM/agent observability + guardrails | Detection/observability heavy; weaker on enforcement-as-PDP and approvals. |
| **Composio / Arcade.dev** | Tool/integration platforms with built-in auth | OAuth-broker model: they own the credentials and the tool catalogue. Different bet — Arbiter is framework-agnostic and does not custody secrets. |
| **Smithery / Klavis** | MCP registries + hosted proxies | Focus is discovery/hosting, not policy. Potential partner, not head-to-head. |
| **Pomerium / Cloudflare Access for AI** | Zero-trust proxies pivoting toward AI | Identity-aware proxies; weak at semantic policies (no `if amount > 5000 then require approval`). |
| **MCP Gateway (open-source)** | Routing / fan-in / fan-out for MCP servers | Plumbing, not policy. |
| **Anthropic / OpenAI built-ins** | Per-key tool allow-lists, OAuth scopes | Coarse — boolean per tool. No transforms, no approvals, no per-call conditions, single-vendor only. |

**Where Arbiter uniquely sits:** policy DSL + approval workflow +
agent-shaped audit + MCP-native, all in one open-source-shaped repo. Today the
closest direct competitor is **Invariant**; everything else is one circle away.

### 2.4 Honest weaknesses today

- **No prompt-injection defense.** A poisoned tool result that tells the agent to call `process_refund` is still gated by policy, but the injection itself is not detected.
- **Identity stops at the API key.** "Agent X did Y" — but who is agent X? No SSO/OIDC for operators; no signed agent identity.
- **Flat policies.** No imports, no shared rule libraries, no per-environment overrides.
- **Single-upstream proxy.** Multi-upstream namespacing was stripped for simplicity; large customers will want it back.
- **No native SIEM export.** Decisions live in Postgres; security teams want them in Splunk / Datadog / S3.

---

## 3. Roadmap — where to build next

Grouped by impact on the "secure my autonomous agent" buyer.

### Tier 1 — biggest wins

1. **Per-tenant rate & spend limits.** Policy DSL extension:
   `limit: { calls_per_min: 60, dollars_per_day: 500 }`. Catches runaway loops
   and prompt-injection-driven exfiltration even when individual calls would
   otherwise pass.

2. **PII / secret detection in tool args.** Inline regex + entropy check on
   `params.*`. Verdict becomes `DENY` (or `TRANSFORM` to redact) when a credit
   card, SSN, or AWS key would be sent to a third-party tool. Single biggest
   "wow" demo.

3. **Egress / domain allow-lists for HTTP tools.** When the upstream tool is
   `http_request`, gate the destination URL against a tenant allow-list. Stops
   tool-poisoning data exfiltration cold.

4. **Approval routing (Slack / Teams / Pager / email).** Today approvals only
   live in the UI. Real ops teams approve from Slack. A webhook adapter with
   signed callbacks is a 2-day add and a giant adoption multiplier.

5. **Signed verdicts (cryptographic attestation).** Every decision signed with a
   tenant key. Compliance teams (SOC 2, HIPAA, EU AI Act Article 12 logging)
   need a tamper-evident trail. Big enterprise unlock.

### Tier 2 — strong differentiators

6. **Shadow / canary policies.** Run a new policy in shadow alongside the active
   one; surface "would have changed verdict on N% of calls." Lets customers
   iterate without risk. The OPA-style feature that converts security skeptics.

7. **Anomaly detection on action streams.** "Agent X has never called `delete_*`
   before, has called it 47 times in 5 minutes." Doesn't need ML — a per-(tenant,
   agent, action) z-score over a 7-day window is enough. Auto-triggers DENY or
   REQUIRE_APPROVAL.

8. **Step-up approval thresholds.** Same tool, different reviewer based on
   stakes: refunds <$1k self-approve, $1k–$10k peer-approve, $10k+
   manager-approve. Maps to real org structures.

9. **Policy linter + simulator.** Upload a policy + a CSV of historical actions →
   show what would have been allowed/denied/transformed. Removes "I'm scared to
   activate" paralysis.

10. **Identity federation.** OIDC/SAML for operators (Google Workspace, Okta) +
    signed agent identity (JWT or attested via instance metadata) so audit
    shows "agent X owned by team Y." Required for any company over ~50 people.

### Tier 3 — strategic moats

11. **Bidirectional gating (response inspection).** Today the request is gated.
    Also inspect the *response* — redact PII before the model sees it, deny if
    the upstream returned data the policy says shouldn't reach this agent.
    Closes the loop on data flow.

12. **SIEM / data-warehouse export.** Native sinks for Datadog, Splunk,
    S3-Parquet. Make Arbiter the system-of-record that security teams already
    trust.

13. **Multi-upstream proxy with namespacing.** One proxy fronts N MCP servers,
    namespaces tools as `vendor.tool`, applies policy per-namespace. Required
    for any customer with >1 integration.

14. **mTLS / SPIFFE between proxy and PDP.** Mutual TLS with workload identity.
    Easy to add, big enterprise checkbox.

15. **Replay-attack prevention.** Nonce + timestamp on every `/v1/decide`
    request, idempotency keys for transformed actions. Stops captured requests
    from being re-executed.

### Tier 4 — adjacency / partner plays

16. **Plug-in prompt-injection scanner** — optional pre-decision callout to
    Lakera/Protect AI; stay neutral on the model layer.
17. **Marketplace of policy templates** for SaaS tools (Stripe, Salesforce,
    GitHub) — lower time-to-first-policy from "30 min of YAML" to "click install."
18. **Hosted SaaS edition** with managed Postgres + Redis for teams that don't
    want to run infra.

---

## 4. Recommendation — if you can build only three things next

1. **Rate/spend limits + PII detection in params** *(Tier 1, items 1 + 2)* —
   turns "policy enforcer" into "agent runtime firewall." Single best demo.

2. **Slack / webhook approval routing** *(Tier 1, item 4)* — every prospect
   asks "can I approve from Slack?" within five minutes of the demo.

3. **Shadow policies + simulator** *(Tier 2, items 6 + 9)* — removes the
   activation fear that kills authorization-product deals.

Those three keep the simplicity bias intact, pull Arbiter decisively past
Invariant, and put it ahead of the OPA-derivative crowd inside the AI-action
governance niche. Everything else can wait until customers ask for it.
