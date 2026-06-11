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
