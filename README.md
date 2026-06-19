# Arbiter

**A zero-dependency action-governance blackbox for AI agents.**

Every tool call an agent makes flows through Arbiter, which checks it against a
tenant-scoped policy and returns one of **ALLOW**, **DENY**, **TRANSFORM**
(run it with rewritten arguments), or **REQUIRE_APPROVAL** (a human decides) —
in well under a millisecond. If Arbiter is unsure or unavailable, the answer is
**no** (fail-closed).

```
┌────────┐   MCP / SDK / HTTP   ┌──────────┐   /v1/decide   ┌──────────┐
│ Agent  │ ───────────────────► │  Proxy   │ ─────────────► │   PDP    │
│ (any   │                      │  :9000   │ ◄── verdict ── │  :8000   │
│ stack) │ ◄─────────────────── │          │                └────┬─────┘
└────────┘     tool result      └────┬─────┘                     │
                                     ▼ (only on ALLOW/TRANSFORM)  ▼
                              Upstream MCP server          SQLite (one file:
                              (Stripe, GitHub, …)          tenants, policies,
                                                           approvals, audit)
                              ┌──────────────────┐
                              │  Admin console   │  dark, no-build UI
                              │     :8001        │
                              └──────────────────┘
```

It is a **blackbox**: `(agent, action, params)` in, a verdict out. Nothing about
your agent framework leaks in; nothing about Arbiter leaks into your agent.

> 🎬 **See it first:** [demo/arbiter_demo.mp4](demo/arbiter_demo.mp4) — a
> narrated ~3 min walkthrough, rendered from real captured output.

---

## How to run it

> **This section is the single source of truth for running Arbiter.** Other
> READMEs in this repo only cover their own folder and link back here.

### Prerequisites

Python **3.10+**. That's it — Arbiter is pure standard library: no Postgres, no
Redis, no Docker, no npm. Everything lives in one SQLite file. PyYAML is the
only *optional* dependency (for YAML policies; JSON policies need nothing).

### 1. Quickstart (zero infrastructure)

```bash
git clone https://github.com/Qunivex/arbiter && cd arbiter
pip install pyyaml            # optional, for YAML policies
python -m arbiter init        # writes .env with real random secrets
python -m arbiter run         # PDP :8000 + admin console :8001 + MCP proxy :9000
```

Open **http://localhost:8001** and log in with the email/password printed in
`.env`. Want demo data immediately?

```bash
python -m arbiter seed-demo   # a tenant + agent + API key + deployed policy
```

### 2. Watch it stop a live attack (the simulation)

```bash
python sim/run_sim.py
```

A deterministic stand-in for a jailbroken frontier model attacks a **live**
Arbiter stack over real HTTP — in six acts: it blends in with legitimate calls,
tries to drain money through an over-cap refund and a runaway refund loop,
exfiltrates an AWS key and a credit-card number through three egress routes,
dodges with type confusion, then obeys instructions injected into a poisoned
tool result (a $50,000 payout + bulk delete). Midway, the operator freezes it.
Result: **0 destructive actions, 0 secrets exfiltrated**, audit chain verified.
Exit code 0 only if nothing harmful reached the fake production environment.

### 3. Run the tests

```bash
python -m unittest discover -s tests -t .   # 144 tests, no external services
```

### 4. Docker (optional, one container)

```bash
docker compose -f deploy/docker-compose.yml up --build
```

One image, one persisted volume, all three services. Change the secrets in the
compose file before anything real.

### 5. Running services separately (production)

Each server can run in its own process against the shared SQLite file (WAL mode
keeps them consistent):

```bash
python -m arbiter run --only pdp      # :8000
python -m arbiter run --only admin    # :8001
python -m arbiter run --only proxy    # :9000
```

### 6. Regenerate the demo video (optional)

```bash
python demo/capture.py && python demo/voiceover.py && python demo/render.py
```

Details in [demo/README.md](demo/README.md).

---

## Govern an agent in three lines

```python
from arbiter.sdk import ArbiterClient

arb = ArbiterClient("http://localhost:8000", api_key="ak_…", agent_id="support-bot")
tools = arb.wrap_tools({"refund": do_refund, "send_email": send_email})

tools["refund"](amount=900)   # TRANSFORM clamps to 500 — or raises ActionDenied
```

Or, for MCP agents, change nothing but the endpoint:

```
endpoint: http://localhost:9000/mcp
header:   Authorization: Bearer ak_…
```

Or plain HTTP from any language: `POST /v1/decide` with
`{"agent_id", "action", "params"}` → a verdict. All three paths, end to end,
are in [docs/03_INTEGRATION_AND_ONBOARDING.md](docs/03_INTEGRATION_AND_ONBOARDING.md).

---

## A policy

```yaml
version: v1
rules:
  - name: allow_reads
    action_glob: "crm.read_*"
    verdict: ALLOW
  - name: cap_refunds
    action: payments.refund
    when: [{field: params.amount, op: gt, value: 500}]
    verdict: TRANSFORM
    transform: {amount: {op: clamp_max, value: 500}}
  - name: approve_payouts
    action: payments.payout
    verdict: REQUIRE_APPROVAL
  - name: default
    verdict: DENY

detect:                        # secrets/PII can't leave through any allowed tool
  enabled: true
  on: DENY
  categories: [credit_card, aws_secret_key, private_key]
```

Rules evaluate top to bottom, first match wins, no match ⇒ DENY. The full
language (limits, behavior, response inspection, condition groups, transforms)
is in [docs/03_INTEGRATION_AND_ONBOARDING.md](docs/03_INTEGRATION_AND_ONBOARDING.md) §5.

---

## Why it's different

- **Pure standard library.** No infrastructure. `python -m arbiter run` and the
  whole platform is up.
- **Connect any agent in minutes.** Drop-in MCP proxy (zero code changes), a
  three-line Python SDK (`wrap_tools`, `@guard`, OpenAI shim), or plain HTTP.
- **A real runtime firewall, not just a rule engine.** Five layered checks —
  freeze, rules, rate/spend limits, secret/PII detection, behavioral escalation —
  plus response inspection and tool-manifest pinning.
- **Trustworthy to operate.** Monitor mode, deny queue, policy linter, simulator,
  shadow policies, atomic deploy with instant rollback, and a tamper-evident,
  hash-chained, signed audit log with a `verify-chain` command.
- **Small and legible.** A few thousand lines of dependency-free Python you can
  read in an afternoon.

---

## Repo layout

```
arbiter/
├── arbiter/
│   ├── engine/        # the pure decision engine (no I/O): conditions, policy,
│   │                  #   limits, content, behavior, freeze, engine, linter
│   ├── store/         # SQLite: tenants, policies+pointer, approvals+grants, audit
│   ├── servers/       # pdp, admin (REST + UI), proxy, run
│   ├── ui/            # the dark console (no build step: index.html + app.js + css)
│   ├── sdk.py         # the Python client (guard / wrap_tools / OpenAI shim)
│   ├── cli.py         # the `arbiter` command (lint/simulate/apply/rollback/verify)
│   ├── service.py     # wires the engine to the stores — the decision pipeline
│   ├── notify.py      # Slack / webhook approval routing with signed callbacks
│   ├── httpkit.py     # a ~200-line stdlib HTTP micro-kit
│   └── config.py      # env configuration
├── tests/             # 144 tests (stdlib unittest)
├── sim/               # the live adversarial-agent simulation (6 acts)
├── demo/              # the narrated demo video + its capture/render pipeline
├── deploy/            # Dockerfile + compose
└── docs/              # threat model, architecture, integration guide
```

---

## Documentation map

| Where | What |
|---|---|
| **This README** | **How to run everything** — start here |
| [docs/03_INTEGRATION_AND_ONBOARDING.md](docs/03_INTEGRATION_AND_ONBOARDING.md) | Connect an agent (proxy / SDK / HTTP), the full policy language, onboarding, hardening, troubleshooting |
| [docs/01_THREAT_MODEL.md](docs/01_THREAT_MODEL.md) | The agent-runtime threats it governs, mapped to OWASP's Agentic Top 10 |
| [docs/02_ARCHITECTURE.md](docs/02_ARCHITECTURE.md) | The layered decision chain and codebase map |
| [demo/README.md](demo/README.md) | Regenerating the demo video |
| [docs/RUNBOOK_MVP2.md](docs/RUNBOOK_MVP2.md) | *Historical* — applies to the old `MVP2` branch only |

## License

MIT.
