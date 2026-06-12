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
| First incident drill | "How do we stop a compromised agent in seconds?" | [02 §10](02_TARGET_ARCHITECTURE.md) (freeze) |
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
