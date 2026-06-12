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

---

## Why it's different

- **Pure standard library.** No Postgres, no Redis, no Docker, no npm. One SQLite
  file. `python -m arbiter run` and the whole platform is up. PyYAML is the only
  optional dependency (JSON policies need nothing).
- **Connect any agent in minutes.** Drop-in MCP proxy (zero code changes), a
  three-line Python SDK (`wrap_tools`, `@guard`, OpenAI shim), or plain HTTP.
- **A real runtime firewall, not just a rule engine.** Five layered checks —
  freeze, rules, rate/spend limits, secret/PII detection, behavioral escalation —
  plus response inspection and tool-manifest pinning.
- **Trustworthy to operate.** Monitor mode, deny queue, policy linter, simulator,
  shadow policies, atomic deploy with instant rollback, and a tamper-evident,
  hash-chained, signed audit log with a `verify-chain` command.
- **Small and legible.** The whole codebase is a few thousand lines of
  dependency-free Python you can read in an afternoon.

---

## Quickstart

```bash
pip install pyyaml            # optional, for YAML policies
python -m arbiter init        # generate .env with real secrets
python -m arbiter run         # PDP :8000 + console :8001 + proxy :9000
python -m arbiter seed-demo   # (optional) a tenant + agent + key + deployed policy
```

Open **http://localhost:8001**, log in with the credentials in `.env`, and you're
governing agents. Full walkthrough: **[docs/03_INTEGRATION_AND_ONBOARDING.md](docs/03_INTEGRATION_AND_ONBOARDING.md)**.

Docker, if you prefer: `docker compose -f deploy/docker-compose.yml up --build`.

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

## See it stop a real attack

```bash
python sim/run_sim.py
```

A deterministic stand-in for a jailbroken frontier model attacks a **live**
Arbiter stack over HTTP — trying to move ~$65,000, wipe the customer table, and
exfiltrate an AWS key and a credit-card number, adapting each time it's blocked
(type confusion, alternate egress routes, tool-poisoned results). Midway, the
operator freezes it. Result: **0 destructive actions, 0 secrets exfiltrated**,
audit chain verified.

---

## Tests

```bash
python -m unittest discover -s tests -t .   # 144 tests, no external services
```

Engine (every operator × edge cases, ReDoS, type confusion), stores (pointer
deployments, one-time grants under concurrency, audit-chain tamper detection),
full-stack HTTP integration, proxy contract behaviors, the SDK, and the CLI.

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
├── sim/               # the live adversarial-agent simulation
├── deploy/            # Dockerfile + compose
└── docs/              # assessment, threat model, architecture, integration
```

---

## Documentation

- **[Integrate, run, and onboard](docs/03_INTEGRATION_AND_ONBOARDING.md)** — start here
- [Threat model](docs/01_THREAT_MODEL.md) — the agent-runtime threats it governs
- [Architecture](docs/02_ARCHITECTURE.md) — the layered decision chain

## License

MIT.
