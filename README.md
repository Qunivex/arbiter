# Arbiter

Policy enforcement layer for AI agents. Every tool call an agent makes flows through Arbiter, which checks it against a tenant-scoped YAML policy and returns one of: **ALLOW**, **DENY**, **TRANSFORM**, or **REQUIRE_APPROVAL** — typically in under 20 ms.

```
┌────────┐   MCP    ┌──────────┐   /v1/decide   ┌──────────┐
│ Agent  │ ───────► │  Proxy   │ ─────────────► │   PDP    │
└────────┘          └──────────┘                └────┬─────┘
                          │ ◄── verdict ─────────────┘
                          ▼
                    Upstream MCP server
                    (only on ALLOW / TRANSFORM)
```

---

## What's in this repo

| Component | Path | Port | Purpose |
|---|---|---|---|
| **PDP** | `apps/pdp-server` | 8000 | Decision API: `POST /v1/decide`, `GET /v1/approvals/{id}` |
| **Admin** | `apps/admin-server` | 8001 | Operator REST API + React UI for managing tenants/policies/approvals |
| **MCP Proxy** | `apps/mcp-proxy` | 9000 | Drop-in MCP gateway that gates `tools/call` through the PDP |
| **Admin UI** | `apps/admin-server/ui` | — | React + Vite + Tailwind, served from the admin server |

Five database tables. No modules, no plans, no entitlements, no kill switches — just policies.

---

## Quickstart (Docker)

```bash
git clone <repo> arbiter && cd arbiter
cp .env.example .env
# Edit .env: change ARBITER_ADMIN_PASSWORD, ARBITER_KEY_SECRET, ARBITER_SESSION_SECRET

docker compose -f deploy/docker-compose.yml up --build
```

That's it. The stack is ready when you see `admin_server_started`:

- Admin UI:  **http://localhost:8001**     (login with the email/password from `.env`)
- PDP API:   http://localhost:8000/healthz
- API docs:  http://localhost:8001/admin/v1/docs

The first migration runs automatically.

---

## The 4-step operator flow

1. **Log in** at http://localhost:8001 with your admin email/password.
2. **Create a tenant** — one per customer/team/environment.
3. **Upload a policy YAML** (a sample is pre-filled in the editor). Click **Activate**.
4. **Create an API key** — copy the `ak_…` value once; it is hashed and never shown again.

Drop that key into your agent's MCP client config and you're done.

---

## Policy YAML

```yaml
version: "v1"
rules:
  - name: allow_safe_reads
    when:
      - field: action
        op: in
        value: [list_users, get_user, search_orders]
    verdict: ALLOW

  - name: cap_large_refunds
    when:
      - field: action
        op: eq
        value: process_refund
      - field: params.amount
        op: gt
        value: 500
    verdict: TRANSFORM
    transform:
      amount: 500

  - name: approve_huge_refunds
    when:
      - field: params.amount
        op: gt
        value: 5000
    verdict: REQUIRE_APPROVAL
    reason: large refund

  - name: default
    verdict: DENY
```

**Operators:** `eq`, `ne`, `lt`, `gt`, `lte`, `gte`, `in`, `not_in`, `between`, `contains`, `matches`, `exists`, `not_exists`.

**Fields:** `action`, `agent_id`, `tenant_id`, `params.<dot.path>`, `metadata.<dot.path>`, `time.hour`, `time.weekday`.

Rules are evaluated top-to-bottom; first match wins. No matching rule ⇒ DENY (fail-closed).

---

## Calling the PDP directly

```bash
curl -s http://localhost:8000/v1/decide \
  -H "Authorization: Bearer ak_yourkey" \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"demo","action":"process_refund","params":{"amount":750}}'
```

```json
{
  "type": "TRANSFORM",
  "reason": "refund cap",
  "transformed_params": {"amount": 500},
  "request_id": "…",
  "policy_version": "v1",
  "latency_ms": 4.7
}
```

---

## Using the MCP Proxy

The proxy lets you put Arbiter in front of an existing MCP server **without changing the agent's code**.

```bash
docker compose -f deploy/docker-compose.yml --profile proxy up -d \
  -e ARBITER_UPSTREAM_URL=http://your-mcp-server:9001/mcp
```

Point the agent at `http://localhost:9000/mcp` with header `Authorization: Bearer ak_…`. Every `tools/call` is gated. Everything else (`initialize`, `tools/list`, `ping`) passes through.

See [`apps/mcp-proxy/README.md`](apps/mcp-proxy/README.md) for all proxy settings.

---

## Local development (no Docker)

```bash
# 1. Postgres + Redis
docker run -d --name arbiter-pg -p 5432:5432 \
  -e POSTGRES_USER=arbiter -e POSTGRES_PASSWORD=arbiter -e POSTGRES_DB=arbiter \
  postgres:15-alpine
docker run -d --name arbiter-rd -p 6379:6379 redis:7-alpine

# 2. Python deps + migrations
uv sync
uv run alembic upgrade head

# 3. Run servers
uv run uvicorn arbiter_pdp.main:app   --port 8000           # terminal 1
uv run uvicorn arbiter_admin.main:app --port 8001 --reload  # terminal 2

# 4. Run UI in dev mode (proxies /admin → 8001)
cd apps/admin-server/ui
npm install
npm run dev      # http://localhost:5173
```

To build the UI for production:

```bash
cd apps/admin-server/ui
npm install
npm run build
# admin server picks up ./dist automatically
```

---

## Security model

- **API keys** — generated as `ak_<urlsafe-32>`, persisted only as an HMAC-SHA256 digest. Verification is constant-time and indexed; no bcrypt scan on the hot path. Rotating `ARBITER_KEY_SECRET` invalidates every key.
- **Admin sessions** — signed cookies (HMAC-SHA256), Redis-backed when available, in-memory fallback. Httponly + samesite-lax. Failed-login rate-limit per IP.
- **Security headers** — `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy` on every response.
- **CORS** — explicit allow-list via `ARBITER_CORS_ORIGINS`.
- **Input limits** — policy YAML capped at 256 KB; query limits enforced.
- **Fail-closed by default** — no active policy ⇒ DENY; PDP unreachable ⇒ proxy denies (override with `ARBITER_FAIL_MODE=open` if you accept the risk).
- **Tenant isolation** — every PDP route resolves the caller's tenant from the API key; cross-tenant access on approval polling is rejected with 403.

---

## Repo layout

```
arbiter/
├── apps/
│   ├── pdp-server/       # decision API
│   ├── admin-server/     # admin REST + UI host
│   │   └── ui/           # React + Vite + Tailwind
│   └── mcp-proxy/        # MCP gateway
├── packages/
│   ├── shared/           # context, verdict, exceptions
│   ├── tenancy/          # Tenant + ApiKey models, TenancyService
│   ├── policy/           # YAML schema, DSL, evaluator, PolicyService
│   ├── core/             # PDP, pipeline, ApprovalService
│   └── audit_basic/      # batched async Decision writer
├── alembic/              # one consolidated migration
├── deploy/               # Dockerfile + docker-compose
└── tools/seed_demo.py
```

---

## License

MIT.
