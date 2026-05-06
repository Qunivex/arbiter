# Arbiter — Runtime Decision Layer for AI Agents
## Complete Engineering Specification (v1.0)

> **For Claude Code:** This is the single source of truth. Implement strictly per this spec. When in doubt, follow the contracts and acceptance criteria literally. Do not deviate from the tech stack, file layout, or schema without explicit user approval. Build week by week — each week's acceptance criteria must pass before starting the next.

---

## Table of Contents

1. [Product Overview](#1-product-overview)
2. [Locked Tech Stack](#2-locked-tech-stack)
3. [Repository Structure](#3-repository-structure)
4. [Core Concepts & Contracts](#4-core-concepts--contracts)
5. [Database Schema](#5-database-schema)
6. [API Contracts](#6-api-contracts)
7. [Frontend Architecture](#7-frontend-architecture)
8. [Weekly Implementation Plan](#8-weekly-implementation-plan)
9. [Testing Standards](#9-testing-standards)
10. [Local Development Setup](#10-local-development-setup)
11. [Coding Conventions](#11-coding-conventions)

---

## 1. Product Overview

**Arbiter** is a runtime decision layer that AI agents call before performing actions. Agents send `(tenant_id, agent_id, action, params, context)`; Arbiter returns a verdict (`ALLOW`, `DENY`, `TRANSFORM`, `REQUIRE_APPROVAL`, `SHADOW`) in <50ms based on tenant-scoped policies, dynamic risk, and external context.

The architecture is a **modular monolith**: clean package boundaries, one or two deployable apps, easily splittable into microservices when scale demands. Every feature is independently flaggable per tenant via the entitlement system, enabling tier-based commercial packaging (Free / Starter / Growth / Enterprise) without separate codebases.

**Out of scope for v1.0:** ML-based risk scoring (rule-based only), Teams/PagerDuty/email approvals (Slack only), credential broker (Enterprise stub only), self-serve billing (manual provisioning).

---

## 2. Locked Tech Stack

### Backend (Python)
| Concern | Choice | Version |
|---|---|---|
| Language | Python | 3.11+ |
| Web framework | FastAPI | latest |
| ORM | SQLAlchemy | 2.0+ async |
| Migrations | Alembic | latest |
| Schemas/validation | Pydantic | v2 |
| Database | PostgreSQL | 15+ |
| Cache + pub/sub | Redis | 7+ |
| Package manager + workspaces | uv | latest |
| Linter + formatter | Ruff | latest |
| Type checker | mypy (strict) | latest |
| Tests | pytest + pytest-asyncio | latest |
| HTTP client (SDK) | httpx | latest |

### Frontend (React)
| Concern | Choice |
|---|---|
| Language | TypeScript 5+ |
| Framework | React 18+ |
| Build tool | Vite |
| Routing | React Router v6 |
| Server state | TanStack Query (React Query) |
| UI primitives | shadcn/ui (Tailwind-based) |
| Styling | Tailwind CSS |
| Forms | react-hook-form + zod |
| Charts | Recharts |
| Package manager | pnpm |

### Infrastructure
| Concern | Choice |
|---|---|
| Containers | Docker + Docker Compose (local) |
| CI | GitHub Actions |
| Auth (tenant) | API keys (HMAC-SHA256 signed requests) |
| Auth (admin UI) | Session cookies (server-side, HttpOnly) — SSO post-MVP |

**Do not introduce alternative frameworks (Flask, Django, Next.js, Vue, etc.) without user approval.**

---

## 3. Repository Structure

### Main monorepo: `arbiter/`

```
arbiter/
├── pyproject.toml                      # uv workspace root
├── README.md
├── .env.example
├── .gitignore
├── .ruff.toml
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── frontend.yml
├── deploy/
│   ├── docker-compose.yml              # full local stack: postgres, redis, pdp-server, admin-server, admin-ui
│   ├── docker-compose.test.yml
│   ├── postgres-init.sql
│   └── Dockerfile.python
│   └── Dockerfile.frontend
├── packages/                           # Python packages, importable across apps
│   ├── shared/                         # types, contracts, no I/O
│   │   ├── pyproject.toml
│   │   └── arbiter_shared/
│   │       ├── __init__.py
│   │       ├── verdicts.py
│   │       ├── context.py
│   │       ├── module_protocol.py
│   │       └── exceptions.py
│   ├── core/                           # PDP, decision pipeline, module registry, circuit breakers
│   │   ├── pyproject.toml
│   │   └── arbiter_core/
│   │       ├── __init__.py
│   │       ├── pdp.py                  # main decide() function
│   │       ├── module_registry.py
│   │       ├── circuit_breaker.py
│   │       └── pipeline.py
│   ├── tenancy/                        # tenants, entitlements, kill switches
│   │   ├── pyproject.toml
│   │   └── arbiter_tenancy/
│   │       ├── __init__.py
│   │       ├── models.py               # SQLAlchemy models
│   │       ├── service.py              # business logic
│   │       ├── cache.py                # L1 + L2 caching
│   │       └── pubsub.py               # invalidation events
│   ├── policy/                         # YAML loader, DSL evaluator
│   │   ├── pyproject.toml
│   │   └── arbiter_policy/
│   │       ├── __init__.py
│   │       ├── loader.py
│   │       ├── evaluator.py
│   │       ├── schema.py               # Pydantic schema for policy YAML
│   │       └── dsl.py                  # condition expression parser
│   ├── audit_basic/                    # default audit, included in every tier
│   │   ├── pyproject.toml
│   │   └── arbiter_audit_basic/
│   │       ├── __init__.py
│   │       ├── models.py
│   │       └── writer.py               # async, buffered, never blocks
│   ├── module_approval/                # Slack approval workflow
│   ├── module_context/                 # context broker
│   ├── module_risk/                    # rule-based risk scoring
│   ├── module_compliance/              # signed receipts, Merkle audit
│   ├── simulator/                      # shadow mode + replay
│   └── cli/                            # ops + dev CLI (typer-based)
├── apps/
│   ├── pdp-server/                     # FastAPI: POST /decide, health, metrics
│   │   ├── pyproject.toml
│   │   ├── Dockerfile
│   │   └── arbiter_pdp/
│   │       ├── __init__.py
│   │       ├── main.py                 # FastAPI app
│   │       ├── routes/
│   │       │   ├── decide.py
│   │       │   ├── health.py
│   │       │   └── metrics.py
│   │       ├── auth.py                 # API key validation
│   │       └── bootstrap.py            # module registration
│   ├── admin-server/                   # FastAPI: tenant/entitlement/kill-switch APIs + UI auth
│   │   ├── pyproject.toml
│   │   └── arbiter_admin/
│   │       ├── main.py
│   │       ├── routes/
│   │       │   ├── tenants.py
│   │       │   ├── entitlements.py
│   │       │   ├── kill_switches.py
│   │       │   ├── policies.py
│   │       │   ├── decisions.py        # decision feed query
│   │       │   ├── approvals.py
│   │       │   └── auth.py
│   │       └── session.py
│   ├── worker/                         # background jobs (audit flush, simulator runs, etc.)
│   │   └── arbiter_worker/
│   │       ├── main.py
│   │       └── tasks/
│   └── admin-ui/                       # React frontend
│       ├── package.json
│       ├── vite.config.ts
│       ├── tsconfig.json
│       ├── tailwind.config.ts
│       └── src/
│           ├── main.tsx
│           ├── App.tsx
│           ├── routes/
│           │   ├── Dashboard.tsx
│           │   ├── Decisions.tsx       # live decision feed
│           │   ├── Tenants.tsx
│           │   ├── TenantDetail.tsx    # entitlements + kill switches
│           │   ├── Policies.tsx
│           │   ├── Approvals.tsx
│           │   └── ModuleHealth.tsx
│           ├── components/
│           │   ├── ui/                 # shadcn primitives
│           │   ├── DecisionRow.tsx
│           │   ├── EntitlementToggle.tsx
│           │   └── ...
│           ├── lib/
│           │   ├── api.ts              # typed API client (generated from OpenAPI)
│           │   ├── auth.ts
│           │   └── queryClient.ts
│           └── hooks/
├── tests/
│   ├── integration/
│   ├── e2e/
│   └── fixtures/
├── docs/
│   ├── architecture.md
│   └── runbook.md
└── alembic/
    ├── env.py
    └── versions/
```

### Separate repo: `arbiter-sdk-python/`

```
arbiter-sdk-python/
├── pyproject.toml
├── README.md
├── arbiter/
│   ├── __init__.py
│   ├── client.py                       # ArbiterClient
│   ├── verdicts.py                     # Verdict, VerdictType (mirror of shared)
│   ├── exceptions.py
│   ├── config.py
│   └── middleware/
│       ├── __init__.py
│       └── langchain.py                # LangChain tool wrapper
├── tests/
└── examples/
    ├── basic.py
    └── customer_support_agent.py
```

---

## 4. Core Concepts & Contracts

### 4.1 Verdict Types (`packages/shared/arbiter_shared/verdicts.py`)

```python
from enum import Enum
from pydantic import BaseModel
from typing import Any, Optional
from datetime import datetime
import uuid

class VerdictType(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    TRANSFORM = "TRANSFORM"             # action params get rewritten
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"  # pending state, agent must wait
    SHADOW = "SHADOW"                   # action proceeds, but flagged for review
    DEFER = "DEFER"                     # re-evaluate later (rate-limit recovery)

class Verdict(BaseModel):
    type: VerdictType
    reason: str
    request_id: uuid.UUID
    policy_version: str
    transformed_params: Optional[dict[str, Any]] = None  # set when type == TRANSFORM
    approval_request_id: Optional[uuid.UUID] = None       # set when type == REQUIRE_APPROVAL
    shadow_would_be: Optional[VerdictType] = None         # what the verdict WOULD have been
    latency_ms: float
    modules_invoked: list[str]
    modules_degraded: dict[str, str]                      # module_id -> reason
    issued_at: datetime
```

### 4.2 Decision Context (`packages/shared/arbiter_shared/context.py`)

```python
from pydantic import BaseModel
from typing import Any
from datetime import datetime
import uuid

class DecisionContext(BaseModel):
    tenant_id: uuid.UUID
    agent_id: str
    action: str                          # e.g., "send_email", "delete_record"
    params: dict[str, Any]               # action arguments
    request_metadata: dict[str, Any]     # source IP, agent version, trace_id
    timestamp: datetime
```

### 4.3 Module Protocol (`packages/shared/arbiter_shared/module_protocol.py`)

```python
from typing import Protocol, runtime_checkable
from enum import Enum
from pydantic import BaseModel
from .context import DecisionContext

class HealthStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    DISABLED = "disabled"

class ModuleResult(BaseModel):
    success: bool
    value: dict
    degraded: bool = False
    degraded_reason: str | None = None
    latency_ms: float = 0.0
    error: str | None = None

@runtime_checkable
class ArbiterModule(Protocol):
    id: str                              # 'approval_workflow', 'risk_scoring', etc.
    category: str                        # 'core' | 'optional'
    dependencies: list[str]              # other module ids

    def default_config(self) -> dict: ...
    def validate_config(self, config: dict) -> tuple[bool, str | None]: ...
    async def is_healthy(self) -> HealthStatus: ...
    async def evaluate(self, ctx: DecisionContext, config: dict) -> ModuleResult: ...
    async def degraded_evaluate(
        self, ctx: DecisionContext, config: dict, reason: str
    ) -> ModuleResult: ...
```

### 4.4 Circuit Breaker (`packages/core/arbiter_core/circuit_breaker.py`)

```python
from enum import Enum
from dataclasses import dataclass, field
import time
import asyncio
from collections import deque

class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"

@dataclass
class CircuitBreakerConfig:
    failure_threshold: int = 5
    failure_rate_threshold: float = 0.5
    rolling_window_size: int = 100
    timeout_ms: int = 50
    recovery_time_ms: int = 30_000
    success_threshold: int = 3

class CircuitBreaker:
    """
    State machine with rolling-window failure tracking.
    All transitions logged via metrics.
    """
    def __init__(self, name: str, config: CircuitBreakerConfig):
        self.name = name
        self.config = config
        self.state = CircuitState.CLOSED
        self._results: deque[bool] = deque(maxlen=config.rolling_window_size)
        self._consecutive_successes = 0
        self._opened_at: float | None = None

    async def call(self, fn, timeout_ms: int | None = None):
        """Wraps async fn with timeout + state tracking."""
        # implementation: state machine + asyncio.wait_for
        ...
```

### 4.5 Decision Pipeline (`packages/core/arbiter_core/pipeline.py`)

This is the heart of the system. Pseudocode/skeleton:

```python
async def decide(request: DecisionRequest) -> Verdict:
    start = time.perf_counter()
    request_id = uuid.uuid4()

    # 1. Tenant resolution
    tenant = await tenancy_service.get_tenant(request.tenant_id)
    if not tenant or tenant.status != "active":
        return _deny(request_id, reason="tenant_inactive", policy_version="n/a")

    # 2. Build context
    ctx = DecisionContext(
        tenant_id=tenant.id,
        agent_id=request.agent_id,
        action=request.action,
        params=request.params,
        request_metadata=request.metadata or {},
        timestamp=datetime.utcnow(),
    )

    # 3. Load policy
    policy = await policy_service.get_active_bundle(tenant.id)

    # 4. Resolve required modules
    required_module_ids = policy.required_modules()

    module_results: dict[str, ModuleResult] = {}
    modules_invoked: list[str] = []
    modules_degraded: dict[str, str] = {}

    for module_id in required_module_ids:
        module = module_registry.get(module_id)

        # Resolution chain — order matters
        if await tenancy_service.is_kill_switched(tenant.id, module_id):
            module_results[module_id] = await module.degraded_evaluate(ctx, {}, "kill_switch")
            modules_degraded[module_id] = "kill_switch"
            continue

        entitlement = await tenancy_service.get_entitlement(tenant.id, module_id)
        if not entitlement or not entitlement.enabled or entitlement.is_expired():
            module_results[module_id] = await module.degraded_evaluate(ctx, {}, "not_entitled")
            modules_degraded[module_id] = "not_entitled"
            continue

        breaker = circuit_breakers[module_id]
        if breaker.state == CircuitState.OPEN:
            module_results[module_id] = await module.degraded_evaluate(ctx, entitlement.config, "circuit_open")
            modules_degraded[module_id] = "circuit_open"
            continue

        try:
            result = await breaker.call(
                lambda: module.evaluate(ctx, entitlement.config),
                timeout_ms=entitlement.config.get("timeout_ms", 50),
            )
            module_results[module_id] = result
            modules_invoked.append(module_id)
            if result.degraded:
                modules_degraded[module_id] = result.degraded_reason or "module_self_reported"
        except (TimeoutError, ModuleError) as e:
            module_results[module_id] = await module.degraded_evaluate(
                ctx, entitlement.config, f"error:{type(e).__name__}"
            )
            modules_degraded[module_id] = f"error:{type(e).__name__}"

    # 5. Evaluate policy with module results
    verdict_type, reason, transformed_params, approval_id, shadow_would_be = (
        await policy_service.evaluate(policy, ctx, module_results)
    )

    latency_ms = (time.perf_counter() - start) * 1000

    verdict = Verdict(
        type=verdict_type,
        reason=reason,
        request_id=request_id,
        policy_version=policy.version,
        transformed_params=transformed_params,
        approval_request_id=approval_id,
        shadow_would_be=shadow_would_be,
        latency_ms=latency_ms,
        modules_invoked=modules_invoked,
        modules_degraded=modules_degraded,
        issued_at=datetime.utcnow(),
    )

    # 6. Audit (async, never blocks)
    audit_writer.write_async(tenant=tenant, request=request, verdict=verdict, module_results=module_results)

    return verdict
```

---

## 5. Database Schema

Single Postgres database. Each package owns its tables; do not access another package's tables directly — go through that package's service layer.

### 5.1 Tenancy schema (owned by `arbiter_tenancy`)

```sql
CREATE TABLE tenants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    billing_plan    TEXT NOT NULL DEFAULT 'free',
    status          TEXT NOT NULL DEFAULT 'active',
    metadata        JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by      TEXT
);

CREATE TABLE api_keys (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_hash        TEXT NOT NULL UNIQUE,        -- bcrypt hash of the raw key
    key_prefix      TEXT NOT NULL,                -- first 8 chars, for identification
    name            TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ
);
CREATE INDEX idx_api_keys_prefix ON api_keys(key_prefix) WHERE revoked_at IS NULL;

CREATE TABLE modules (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    category        TEXT NOT NULL,                -- 'core' | 'optional'
    description     TEXT,
    default_config  JSONB NOT NULL DEFAULT '{}',
    depends_on      TEXT[] NOT NULL DEFAULT '{}',
    min_plan_tier   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE plan_templates (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT,
    module_set      JSONB NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE tenant_entitlements (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    module_id       TEXT NOT NULL REFERENCES modules(id),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    config          JSONB NOT NULL DEFAULT '{}',
    enabled_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    enabled_by      TEXT,
    expires_at      TIMESTAMPTZ,
    UNIQUE (tenant_id, module_id)
);
CREATE INDEX idx_entitlements_tenant ON tenant_entitlements(tenant_id);

CREATE TABLE entitlement_audit_log (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    module_id       TEXT NOT NULL,
    action          TEXT NOT NULL,
    old_value       JSONB,
    new_value       JSONB,
    actor           TEXT NOT NULL,
    reason          TEXT,
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_ent_audit_tenant_time ON entitlement_audit_log(tenant_id, occurred_at DESC);

CREATE TABLE kill_switches (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID REFERENCES tenants(id),  -- NULL = global
    module_id       TEXT NOT NULL REFERENCES modules(id),
    reason          TEXT NOT NULL,
    triggered_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    triggered_by    TEXT NOT NULL,
    resolved_at     TIMESTAMPTZ,
    resolved_by     TEXT
);
CREATE INDEX idx_kill_active ON kill_switches(module_id, tenant_id) WHERE resolved_at IS NULL;
```

### 5.2 Policy schema (owned by `arbiter_policy`)

```sql
CREATE TABLE policy_bundles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    version         TEXT NOT NULL,
    yaml_source     TEXT NOT NULL,
    parsed_json     JSONB NOT NULL,                -- parsed + validated representation
    is_active       BOOLEAN NOT NULL DEFAULT FALSE,
    uploaded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    uploaded_by     TEXT,
    UNIQUE (tenant_id, version)
);
CREATE INDEX idx_policy_active ON policy_bundles(tenant_id) WHERE is_active = TRUE;
```

### 5.3 Audit schema (owned by `arbiter_audit_basic`)

```sql
CREATE TABLE decisions (
    id              UUID PRIMARY KEY,              -- equals verdict.request_id
    tenant_id       UUID NOT NULL,
    agent_id        TEXT NOT NULL,
    action          TEXT NOT NULL,
    params          JSONB NOT NULL,
    verdict         TEXT NOT NULL,
    reason          TEXT,
    policy_version  TEXT NOT NULL,
    modules_invoked TEXT[] NOT NULL DEFAULT '{}',
    modules_degraded JSONB NOT NULL DEFAULT '{}',
    latency_ms      REAL NOT NULL,
    issued_at       TIMESTAMPTZ NOT NULL,
    request_metadata JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_decisions_tenant_time ON decisions(tenant_id, issued_at DESC);
CREATE INDEX idx_decisions_agent ON decisions(tenant_id, agent_id, issued_at DESC);
CREATE INDEX idx_decisions_verdict ON decisions(tenant_id, verdict, issued_at DESC);
```

### 5.4 Approval schema (owned by `module_approval`)

```sql
CREATE TABLE approval_requests (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    decision_id     UUID NOT NULL,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_id        TEXT NOT NULL,
    action          TEXT NOT NULL,
    params          JSONB NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending', -- pending|approved|denied|expired
    routed_to       TEXT NOT NULL,                    -- 'slack:#channel' etc.
    slack_message_ts TEXT,
    expires_at      TIMESTAMPTZ NOT NULL,
    fallback_verdict TEXT NOT NULL,                   -- on expiry
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at     TIMESTAMPTZ,
    resolved_by     TEXT,
    resolution_note TEXT
);
CREATE INDEX idx_approvals_pending ON approval_requests(tenant_id, status) WHERE status = 'pending';
CREATE INDEX idx_approvals_expiring ON approval_requests(expires_at) WHERE status = 'pending';
```

### 5.5 Compliance schema (owned by `module_compliance`, Enterprise tier)

```sql
CREATE TABLE signed_decision_receipts (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL,
    decision_id     UUID NOT NULL UNIQUE,
    payload_hash    TEXT NOT NULL,                    -- SHA-256 of canonical decision
    signature       TEXT NOT NULL,                    -- HMAC-SHA-256 v1; asymmetric v2
    prev_hash       TEXT,                              -- chain head from previous receipt
    chain_position  BIGINT NOT NULL,
    signed_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_receipts_tenant_position ON signed_decision_receipts(tenant_id, chain_position);
```

---

## 6. API Contracts

### 6.1 Decision API (`apps/pdp-server`)

#### `POST /v1/decide`

**Auth:** `Authorization: Bearer <api_key>`

**Request:**
```json
{
  "agent_id": "support-bot-prod",
  "action": "send_email",
  "params": {
    "to": "user@example.com",
    "subject": "Your refund",
    "body": "..."
  },
  "metadata": {
    "trace_id": "abc-123",
    "agent_version": "0.4.2"
  }
}
```

**Response (200):**
```json
{
  "type": "ALLOW",
  "reason": "matched policy rule 'allow_outbound_email_business_hours'",
  "request_id": "550e8400-e29b-41d4-a716-446655440000",
  "policy_version": "v23",
  "transformed_params": null,
  "approval_request_id": null,
  "shadow_would_be": null,
  "latency_ms": 12.4,
  "modules_invoked": ["context_broker"],
  "modules_degraded": {},
  "issued_at": "2026-05-04T12:34:56Z"
}
```

**Response when REQUIRE_APPROVAL:**
```json
{
  "type": "REQUIRE_APPROVAL",
  "reason": "high-value refund > $1000",
  "request_id": "...",
  "approval_request_id": "660e8400-...",
  "policy_version": "v23",
  ...
}
```

The agent then polls `GET /v1/approvals/{approval_request_id}` until status is resolved.

#### `GET /v1/approvals/{id}`

```json
{
  "id": "660e8400-...",
  "status": "approved",          // or "pending" | "denied" | "expired"
  "resolved_at": "2026-05-04T12:36:00Z",
  "resolved_by": "alice@startup.com"
}
```

#### `GET /healthz` and `GET /readyz`

Standard k8s-style health endpoints. `/healthz` always 200 if process is up. `/readyz` checks DB + Redis + module health.

### 6.2 Admin API (`apps/admin-server`)

All admin endpoints under `/admin/v1/`. Auth via session cookie (set by login flow).

```
POST   /admin/v1/auth/login                       (email + password → session)
POST   /admin/v1/auth/logout

GET    /admin/v1/tenants
POST   /admin/v1/tenants
GET    /admin/v1/tenants/{id}
PATCH  /admin/v1/tenants/{id}

GET    /admin/v1/tenants/{id}/api-keys
POST   /admin/v1/tenants/{id}/api-keys
DELETE /admin/v1/tenants/{id}/api-keys/{key_id}

GET    /admin/v1/modules
GET    /admin/v1/plan-templates

GET    /admin/v1/tenants/{id}/entitlements
PUT    /admin/v1/tenants/{id}/entitlements/{module_id}
POST   /admin/v1/tenants/{id}/apply-plan          (body: {plan_id, mode: 'replace'|'overlay'})

POST   /admin/v1/tenants/{id}/kill-switches/{module_id}
DELETE /admin/v1/tenants/{id}/kill-switches/{module_id}

GET    /admin/v1/tenants/{id}/policies
POST   /admin/v1/tenants/{id}/policies            (upload YAML)
POST   /admin/v1/tenants/{id}/policies/{id}/activate

GET    /admin/v1/decisions                        (filter by tenant, agent, verdict, time)
GET    /admin/v1/decisions/{id}

GET    /admin/v1/approvals                        (queue view; filter by status, tenant)
GET    /admin/v1/module-health                    (per-module circuit + health summary)

POST   /admin/v1/simulate                          (body: {tenant_id, candidate_bundle, time_range})
```

All admin endpoints return Pydantic-validated JSON. OpenAPI schema must be auto-generated at `/admin/v1/openapi.json` for frontend type generation.

### 6.3 SDK Contract (`arbiter-sdk-python`)

```python
from arbiter import ArbiterClient, Verdict

client = ArbiterClient(
    base_url="https://arbiter.your-startup.com",
    api_key="ak_live_...",
    agent_id="support-bot-prod",
    fail_mode="closed",  # or "open"
)

# Direct decision call
verdict = await client.decide(
    action="send_email",
    params={"to": "...", "subject": "...", "body": "..."},
)
if verdict.type == "ALLOW":
    send_email(...)
elif verdict.type == "TRANSFORM":
    send_email(**verdict.transformed_params)
elif verdict.type == "REQUIRE_APPROVAL":
    final = await client.wait_for_approval(verdict.approval_request_id, timeout=300)
    if final.type == "ALLOW":
        send_email(...)
else:
    raise ActionDenied(verdict.reason)
```

LangChain middleware (Week 4):
```python
from arbiter.middleware.langchain import ArbiterToolWrapper

wrapped_tool = ArbiterToolWrapper(client).wrap(my_tool)
# wrapped_tool now auto-calls /decide before each invocation
```

---

## 7. Frontend Architecture

### 7.1 Pages

| Route | Component | Purpose |
|---|---|---|
| `/` | Dashboard | high-level metrics across tenants |
| `/decisions` | Decisions | live decision feed with filters |
| `/decisions/:id` | DecisionDetail | full decision payload, modules invoked, reason |
| `/tenants` | Tenants | list of tenants |
| `/tenants/:id` | TenantDetail | entitlements, kill switches, API keys |
| `/tenants/:id/policies` | Policies | upload, version history, activate |
| `/approvals` | Approvals | pending approval queue, approve/deny |
| `/module-health` | ModuleHealth | circuit states, error rates, per-tenant degraded counts |
| `/simulate` | Simulator | upload candidate bundle, see diff against historical decisions |
| `/login` | Login | session login |

### 7.2 Data fetching pattern

- Every server fetch goes through TanStack Query
- Generated TypeScript types from `/admin/v1/openapi.json` via `openapi-typescript`
- Custom `useApi()` hook wraps `fetch` with cookie auth + error handling
- Polling: live decision feed polls `/admin/v1/decisions?since=...` every 2s; approvals poll every 5s

### 7.3 Component structure

```
src/components/ui/                  # shadcn primitives (button, input, dialog, etc.)
src/components/decisions/
   DecisionRow.tsx
   VerdictBadge.tsx
   ModuleChip.tsx
src/components/tenants/
   EntitlementToggle.tsx
   KillSwitchButton.tsx
   ApiKeyTable.tsx
src/components/policies/
   PolicyUpload.tsx
   PolicyVersionList.tsx
src/components/approvals/
   ApprovalCard.tsx
   ApprovalActions.tsx
```

### 7.4 Styling

Tailwind only. No CSS files except a tiny `globals.css` for shadcn theme tokens. No styled-components, no emotion.

---

## 8. Weekly Implementation Plan

Each week ships a working slice. Acceptance criteria are binary — they pass or they don't.

> **For Claude Code:** Implement one week at a time. Within a week, work bottom-up: schemas → service layer → API → tests. Don't start the next week until the current week's acceptance criteria pass.

### Week 1 — Monorepo foundation + Decision API

**Goal:** PDP returns decisions for two separate tenants, hot path works end-to-end.

**Tasks:**
1. Initialize monorepo with `uv` workspaces; configure Ruff, mypy strict, pytest
2. Configure Docker Compose: postgres, redis, pdp-server, admin-server placeholder
3. Create `packages/shared` with `verdicts.py`, `context.py`, `module_protocol.py`, `exceptions.py`
4. Create `packages/tenancy` with SQLAlchemy models for `tenants`, `api_keys`; service layer for tenant lookup + API key validation
5. Create `packages/audit_basic` with `decisions` table + async writer (uses asyncio.Queue, flushes in batches)
6. Create `packages/core` with `pdp.py` skeleton: takes a `DecisionRequest`, calls audit, returns hardcoded ALLOW
7. Create `apps/pdp-server` FastAPI app: `POST /v1/decide`, `GET /healthz`, `GET /readyz`; API key auth middleware
8. Alembic migration for tenancy + audit schemas
9. Seed script: creates two test tenants with API keys

**Acceptance:**
- `docker compose up` brings up the full stack
- `curl -H "Authorization: Bearer <key>" -X POST localhost:8000/v1/decide -d '{...}'` returns a verdict in < 100ms
- Two different API keys hit `/decide` and produce decisions tagged with their respective tenant_ids
- Decisions are persisted in the `decisions` table
- pytest passes; mypy strict passes; ruff check passes

### Week 2 — Policy bundles + tenant scoping

**Goal:** YAML policies drive verdicts; per-tenant scoping; hot-reload.

**Tasks:**
1. Create `packages/policy` with Pydantic schema for policy YAML (rules, conditions, actions)
2. YAML loader + validator
3. Store bundles in `policy_bundles` table; one active per tenant
4. Simple condition evaluator: support `==`, `!=`, `<`, `>`, `in`, `and`, `or`, `not` over `action`, `params.*`, `time.hour`
5. Wire policy evaluation into PDP — replace hardcoded ALLOW
6. Hot-reload via Redis pub/sub: when a policy is activated, all PDP nodes invalidate their cache
7. Admin endpoint stub: `POST /admin/v1/tenants/{id}/policies` (upload YAML)

**Sample policy YAML:**
```yaml
version: v1
rules:
  - name: deny_dangerous_actions
    when:
      action: in [delete_all_users, drop_database]
    verdict: DENY
    reason: irreversible destructive action

  - name: allow_email_business_hours
    when:
      action: == send_email
      time.hour: between [9, 18]
    verdict: ALLOW

  - name: default
    verdict: DENY
    reason: no matching rule
```

**Acceptance:**
- Two tenants can have different active policies; each gets its own verdicts
- Uploading a new policy and activating it changes verdicts within 2 seconds (hot-reload)
- Invalid YAML is rejected at upload with a clear error

### Week 3 — Entitlements & module flag system (CRITICAL CHECKPOINT)

**Goal:** Modules can be enabled/disabled per tenant; resolution chain works; circuit breaker library exists.

**Tasks:**
1. Add `modules`, `tenant_entitlements`, `entitlement_audit_log`, `plan_templates`, `kill_switches` tables
2. Module registry pattern in `packages/core`: at app boot, modules register themselves via `module_registry.register(module_instance)`
3. Implement `CircuitBreaker` class (state machine, rolling window, asyncio-aware)
4. Implement entitlement cache: L1 in-process LRU (5s TTL) + L2 Redis (60s TTL), invalidation via pub/sub
5. Resolution chain in PDP pipeline: kill_switch → entitlement → circuit breaker → real call → degraded path
6. Admin endpoints: list modules, list/update entitlements, apply plan template, trigger/resolve kill switch
7. Seed three plan templates: Starter, Growth, Enterprise
8. Build a stub module (`module-stub`) for testing that simulates healthy/timeout/error behavior

**Acceptance:**
- Toggle entitlement for one tenant via API → verify their decisions skip that module within 5s
- Trigger kill switch → verify the module is bypassed in <100ms
- Stub module configured to time out → after 5 consecutive failures, circuit opens; after 30s, probes; after 3 successes, closes
- All three states (CLOSED/OPEN/HALF_OPEN) testable via integration tests
- `degraded_invocations` metric emits with correct `reason` labels
- **Hard gate:** do not begin Week 4 until all of the above pass.

### Week 4 — Python SDK + LangChain integration

**Goal:** Customers can install the SDK and wrap their LangChain agent in 5 minutes.

**Tasks:**
1. Create separate repo `arbiter-sdk-python`
2. `ArbiterClient` with async/sync APIs, configurable `fail_mode`, auto-retries on transient errors
3. `Verdict` mirror class
4. `LangChainToolWrapper` — wraps a tool's `_run`/`_arun` with a `client.decide()` call; handles ALLOW/DENY/TRANSFORM/REQUIRE_APPROVAL
5. `wait_for_approval()` helper (polls `/v1/approvals/{id}`)
6. Sample agent in `examples/customer_support_agent.py`
7. Unit tests + integration tests against a running PDP

**Acceptance:**
- `pip install -e .` from the SDK repo works
- `examples/customer_support_agent.py` runs against a local PDP and gets blocked by a policy
- Fail-open vs fail-closed both tested
- TRANSFORM verdict correctly rewrites tool params before execution

### Week 5 — Richer verdicts (TRANSFORM, REQUIRE_APPROVAL)

**Goal:** Policies can rewrite actions or escalate them.

**Tasks:**
1. Extend policy DSL with `transform:` and `require_approval:` clauses
2. Policy evaluator returns `transformed_params` or `approval_request_id` as appropriate
3. Wire `approval_request_id` to a placeholder approval module (returns ALWAYS APPROVED for now — real Slack flow next week)
4. SDK handles all verdict types end-to-end

**Acceptance:**
- Policy that caps refund at $1000 → SDK calls action with capped value
- Policy that requires approval for refunds > $5000 → SDK gets pending verdict, polls, eventually proceeds
- All verdict paths covered by tests

### Week 6 — Approval module (Slack) + tested degradation

**Goal:** Real Slack integration; approvals work end-to-end; degradation is tested.

**Tasks:**
1. Create `packages/module_approval` implementing `ArbiterModule` protocol
2. `approval_requests` table; status state machine
3. Slack bot: posts approval message with Approve/Deny buttons; handles button callbacks
4. Background worker: polls for expired approvals, applies fallback verdict
5. SDK `wait_for_approval()` with timeout
6. Implement `degraded_evaluate()`: returns configured fallback verdict when module disabled/down
7. Chaos test: kill module via kill switch, verify policy fall-through works
8. Admin UI is still placeholder — only API endpoints needed

**Acceptance:**
- Trigger REQUIRE_APPROVAL → Slack message appears in configured channel
- Click Approve → SDK's `wait_for_approval()` returns ALLOW
- 5-minute timeout → status becomes 'expired', fallback verdict applied
- Kill switch on approval module → REQUIRE_APPROVAL verdicts fall through to fallback within 100ms

### Week 7 — Context broker + risk scoring modules

**Goal:** Decisions become contextual; risk-based escalation works.

**Tasks:**
1. Create `packages/module_context` with provider interface; built-in providers: `time`, `agent_metadata`, `quota_state`
2. Aggressive caching with per-provider TTL
3. Create `packages/module_risk` rule-based scorer; combines `action_sensitivity`, `recent_anomaly`, `quota_pressure` into 0.0-1.0 score
4. Extend policy DSL: rules can reference `context.*` and `risk.score`
5. Both modules implement degraded paths and pass chaos tests

**Acceptance:**
- Same action gets ALLOW during business hours and REQUIRE_APPROVAL outside
- Risk score correctly escalates a high-volume refund pattern
- Disable each module → policies still produce sensible verdicts

### Week 8 — Shadow mode + simulator

**Goal:** Customers can test new policies safely.

**Tasks:**
1. Extend policy schema: rules can be marked `shadow: true`
2. PDP applies shadow rules but emits original verdict; `shadow_would_be` populated
3. Create `packages/simulator`: replay engine reads decisions table, runs them against a candidate bundle, produces a diff report
4. CLI command: `arbiter simulate --tenant <id> --bundle <path> --since <date>`
5. Worker job for long-running simulations
6. Admin endpoint: `POST /admin/v1/simulate`

**Acceptance:**
- Shadow rules log decisions but don't enforce
- Simulator processes 10k historical decisions against a candidate bundle in < 30s
- Diff report shows "X decisions would have changed" with sample rows

### Week 9 — Admin UI v1 (React frontend)

**Goal:** Non-engineer can navigate and manage the system.

**Tasks:**
1. Bootstrap React app in `apps/admin-ui` with Vite, TypeScript, Tailwind, shadcn/ui, TanStack Query, React Router
2. Generate TypeScript API types from `/admin/v1/openapi.json`
3. Login page + session auth
4. Dashboard with high-level metrics
5. Decisions feed with filters (tenant, agent, verdict, time range)
6. Tenant list + detail pages with entitlement toggles, kill switch buttons, API key management
7. Policy upload + version history
8. Approval queue UI (pending list + approve/deny actions for ops)
9. Module health page

**Acceptance:**
- Log in, see dashboard
- Click into a tenant, flip an entitlement off, watch the decision feed reflect the change in <5s
- Trigger a kill switch from UI; verify decisions are affected
- Upload a policy YAML; activate it; verify it's live

### Week 10 — Compliance audit module (Enterprise tier)

**Goal:** Cryptographic non-repudiation for regulated customers.

**Tasks:**
1. Create `packages/module_compliance`
2. `signed_decision_receipts` table with chain integrity
3. HMAC-SHA-256 signing; per-tenant signing key in env or KMS-backed
4. Background job: signs decisions in batches, maintains chain order
5. Integrity verification CLI: `arbiter compliance verify --tenant <id> --since <date>`
6. CSV/JSON export endpoint for compliance reports
7. Module-level entitlement: only Enterprise tier gets it

**Acceptance:**
- Every decision for an entitled tenant gets a signed receipt within 1 minute
- Tampering with a receipt is detectable via the verify CLI
- Export endpoint produces audit report covering arbitrary date ranges

### Week 11 — Tier packaging, demo, docs

**Goal:** Ready to hand to a startup for real-world testing.

**Tasks:**
1. Seed three plan templates with the right module sets
2. Pricing page mockup in admin UI (`/pricing-preview`)
3. Live "tenant tier upgrade" demo: button on TenantDetail that switches plan; UI shows new modules lighting up
4. Docker Compose `quickstart.sh` script: brings up full stack + seeds demo data + runs sample agent
5. Sample agent (`examples/customer_support_agent.py` in SDK repo) demonstrating every verdict type
6. `docs/architecture.md` — architecture overview
7. `docs/runbook.md` — per-module degradation playbook + incident response
8. `docs/quickstart.md` — 5-minute integration guide
9. Threat model doc

**Acceptance:**
- A new developer can clone, run `./quickstart.sh`, and have a working PDP with sample agent making decisions in < 10 minutes
- Tier upgrade demo works in real time
- All docs reviewed and clear

---

## 9. Testing Standards

- **Unit tests** in each package, colocated under `packages/<name>/tests/`
- **Integration tests** in `tests/integration/` — spin up postgres + redis via docker compose; test full decision pipeline
- **End-to-end tests** in `tests/e2e/` — start full stack, run sample agent, verify decisions
- **Chaos tests** — for every non-core module, an integration test that disables/kills it and verifies graceful degradation
- **Coverage target:** 80% on packages, 60% on apps
- **Required CI gates:** `ruff check`, `mypy --strict`, `pytest` (all), frontend `tsc --noEmit`, `eslint`, `vitest`
- **Performance:** PDP `/decide` p95 latency under 50ms with one healthy optional module enabled (CI benchmark)

---

## 10. Local Development Setup

```bash
# 1. Clone
git clone <repo> arbiter && cd arbiter

# 2. Install Python dependencies (uv handles everything)
uv sync

# 3. Install frontend dependencies
cd apps/admin-ui && pnpm install && cd ../..

# 4. Start infrastructure
docker compose -f deploy/docker-compose.yml up -d postgres redis

# 5. Run migrations
uv run alembic upgrade head

# 6. Seed demo data
uv run python tools/seed_demo.py

# 7. Run servers (in separate terminals)
uv run uvicorn apps.pdp-server.arbiter_pdp.main:app --port 8000 --reload
uv run uvicorn apps.admin-server.arbiter_admin.main:app --port 8001 --reload
cd apps/admin-ui && pnpm dev   # port 5173

# 8. Hit the PDP
curl -H "Authorization: Bearer ak_test_demo123" \
     -X POST http://localhost:8000/v1/decide \
     -H "Content-Type: application/json" \
     -d '{"agent_id":"demo","action":"send_email","params":{"to":"x@y.com"}}'
```

---

## 11. Coding Conventions

### Python
- All public functions have type hints; mypy `--strict` must pass
- Async-first: any function doing I/O is `async def`
- Pydantic v2 models for all API request/response and config schemas
- No global mutable state; pass dependencies via constructor injection
- Errors: define one exception class per package in its `exceptions.py`; never raise generic `Exception`
- Logging: structured (JSON) via `structlog`; include `tenant_id`, `request_id`, `module_id` in every log
- No `print()`. Ever.
- File length limit: 400 lines. Split if longer.

### TypeScript / React
- Strict mode on (`"strict": true` in tsconfig)
- All components are functional with explicit props types
- No `any` without an inline `// eslint-disable-next-line` comment justifying it
- Server state: TanStack Query only. Local UI state: `useState`. No Redux/Zustand for v1.
- Tailwind classes only; no inline styles
- File length limit: 250 lines

### Git
- Conventional commits: `feat:`, `fix:`, `chore:`, `docs:`, `test:`, `refactor:`
- One PR per task within a week; each PR must include tests
- Squash-merge to main; main is always deployable

### Naming
- Packages: `arbiter_<name>` (snake_case, e.g., `arbiter_tenancy`)
- Module IDs (in DB): `<noun>` (e.g., `approval_workflow`, `risk_scoring`)
- Tables: snake_case plural (e.g., `tenant_entitlements`)
- API paths: kebab-case (e.g., `/admin/v1/kill-switches/`)
- React components: PascalCase
- TS files for components: PascalCase (`TenantDetail.tsx`)

---

## End of Spec

This document is intended to be self-contained. If Claude Code finds itself needing information not in this spec, it should pause and ask the user, rather than guess. Stack, schemas, contracts, and acceptance criteria are all locked — improvements come through PR review, not implementation drift.
