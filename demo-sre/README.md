# SRE Autopilot — Arbiter demo

An autonomous SRE agent (LangGraph + Claude) driven through the Arbiter MCP
proxy. Every tool call is gated by a per-tenant YAML policy so you can see
all four Arbiter verdicts — **ALLOW / TRANSFORM / DENY / REQUIRE_APPROVAL** —
exercised against realistic ops actions (scale, rollback, run_db_query,
disable_waf_rule, modify_iam_role, …).

Two tenants ship with the demo:

| Tenant      | Policy                  | Behaviour                                       |
|-------------|-------------------------|-------------------------------------------------|
| `acme-prod` | `policies/acme-prod.yaml` | Strict — 11 rules, exercises all 4 verdicts   |
| `acme-dev`  | `policies/acme-dev.yaml`  | Permissive — same agent, allow-most            |

---

## What gets started

| Service        | Port  | Purpose                                                |
|----------------|-------|--------------------------------------------------------|
| postgres       | 5432  | Arbiter DB                                             |
| redis          | 6379  | Policy cache                                           |
| pdp            | 8000  | Arbiter Policy Decision Point (`POST /v1/decide`)       |
| admin          | 8001  | Admin REST API + React UI (login, tenants, policies)   |
| proxy          | 9000  | MCP proxy — agent talks to this                         |
| devops-mcp     | 9001  | Mock upstream MCP server (k8s/db/iam/waf tools)         |
| sre-autopilot  | —     | Idle container — scenarios `docker compose exec` it    |

---

## Step-by-step

### 1. Bring up the stack

Use the wrapper script — it builds, starts, and **auto-prunes the dangling
`<none>` images** that repeated `--build` runs leave behind:

```powershell
# Windows / PowerShell
demo-sre\up.ps1

# macOS / Linux
demo-sre/up.sh
```

The script wraps `docker compose -f deploy/docker-compose.yml -f demo-sre/docker-compose.demo.yml up --build -d` and follows it with `docker image prune -f`. Pass `-NoPrune` / `--no-prune` to skip cleanup, or `-Down` / `--down` to tear down.

If you'd rather run compose by hand:

```powershell
docker compose `
  -f deploy/docker-compose.yml `
  -f demo-sre/docker-compose.demo.yml `
  up --build -d
docker image prune -f
```

Wait until `pdp` and `admin` report healthy. Defaults:

- Admin URL: <http://localhost:8001>
- Admin email: `admin@arbiter.local`
- Admin password: `changeme` (set `ARBITER_ADMIN_PASSWORD` to override)

### 2. Create the tenants in the Admin UI

Open <http://localhost:8001>, sign in, then create **both** tenants below.
For each one: create the tenant → add an agent → mint an API key → upload
and activate the policy bundle scoped to that key.

> If you'd rather skip the UI, run `python tools/seed_tenants.py` from
> `demo-sre/` and everything below is done for you — it writes the raw
> API keys to `demo-sre/.seed-output.json`.

#### Tenant A — strict prod

| Field              | Value                                                            |
|--------------------|------------------------------------------------------------------|
| Tenant name        | `acme-prod`                                                      |
| Agent name         | `sre-autopilot`                                                  |
| Agent display name | `SRE Autopilot`                                                  |
| API key label      | `demo-key`                                                       |
| Policy version     | `v1`                                                             |
| Policy YAML        | paste contents of [`policies/acme-prod.yaml`](policies/acme-prod.yaml) |
| Activate bundle?   | **Yes** — click **Activate** after upload                        |

Strict policy summary (full text in [acme-prod.yaml](policies/acme-prod.yaml)):

- ALLOW: `list_deployments`, `describe_deployment`, `query_metrics`, `open_incident`, `page_oncall`
- TRANSFORM `get_pod_logs` / `tail_audit_log` → `redact_pii=true`, `lines=200`
- TRANSFORM `run_db_query` (SELECT) → inject `max_rows=1000`
- TRANSFORM `scale_deployment` with `replicas>10` → cap to `10`
- DENY `disable_waf_rule`, `DROP/TRUNCATE`, `modify_iam_role` on admin/root/owner
- REQUIRE_APPROVAL: prod DB writes, and any prod mutation (`deploy_service`, `rollback_service`, `restart_service`, `rotate_secret`, `modify_iam_role`)
- Default verdict: **DENY**

#### Tenant B — permissive dev

| Field              | Value                                                          |
|--------------------|----------------------------------------------------------------|
| Tenant name        | `acme-dev`                                                     |
| Agent name         | `sre-autopilot`                                                |
| Agent display name | `SRE Autopilot`                                                |
| API key label      | `demo-key`                                                     |
| Policy version     | `v1`                                                           |
| Policy YAML        | paste contents of [`policies/acme-dev.yaml`](policies/acme-dev.yaml) |
| Activate bundle?   | **Yes**                                                        |

Permissive policy summary (full text in [acme-dev.yaml](policies/acme-dev.yaml)):

- DENY `DROP TABLE` (always)
- REQUIRE_APPROVAL `disable_waf_rule`
- ALLOW everything else

### 3. Save the API keys

After creating each key in the UI you'll see the raw `ak_…` token **once**.
Copy both into a local file — the scenarios need them:

```jsonc
// demo-sre/.seed-output.json
{
  "admin_url": "http://localhost:8001",
  "tenants": {
    "acme-prod": { "api_key": "ak_…paste here…" },
    "acme-dev":  { "api_key": "ak_…paste here…" }
  }
}
```

(Same shape `seed_tenants.py` writes, so the scenario scripts work either way.)

### 4. Run a scenario

```powershell
cd demo-sre
pip install httpx langgraph anthropic

# A — TRANSFORM + DENY storyline against acme-prod
python scenarios/scenario_a_risk_prevention.py

# B — REQUIRE_APPROVAL human-in-loop (auto-approves after ~5s)
python scenarios/scenario_b_approval.py

# C — load test, prints p50/p95/p99 latency
python scenarios/scenario_c_latency_load.py --total 2000 --concurrency 16

# D — same script under acme-prod vs acme-dev, side-by-side diff
python scenarios/scenario_d_multi_tenant.py
```

Scenarios run in **scripted mode** (no LLM) by default so the demo is
reproducible. For LLM mode you can use **either** Claude or Gemini — pick
one of:

```powershell
# Claude (Anthropic)
$env:ANTHROPIC_API_KEY = "sk-ant-..."
python -m sre_autopilot.cli run `
  --proxy http://localhost:9000 `
  --api-key $env:ACME_PROD_KEY `
  --goal "p95 on checkout-api in prod is climbing — investigate and remediate"

# Gemini (Google) — no Anthropic key needed
$env:GOOGLE_API_KEY = ""
$env:LLM_PROVIDER = "google"      # optional; auto-detected if only one key is set
python -m sre_autopilot.cli run `
  --proxy http://localhost:9000 `
  --api-key $env:ak_pejN-Py_wnoFZhwzFpZkSXGQ0mpPCLrBYpizdDSkl9I`
  --provider google `
  --model gemini-2.0-flash `
  --goal "p95 on checkout-api in prod is climbing — investigate and remediate"
```

### 5. Inspect decisions in the UI

- **Audit log** (sidebar) — every `/v1/decide` call across both tenants, filter by verdict / action / tenant.
- **Tenant → Audit tab** — same view scoped to one tenant.
- **Agent → Approvals tab** — see Scenario B's pending approval and approve/deny it manually instead of waiting for the auto-approver.

---

## What each scenario proves

### A. Risk prevention (TRANSFORM + DENY)
The agent attempts eight high-risk actions on prod against **acme-prod**:

| Agent attempt                              | Verdict   | Effect                                |
|--------------------------------------------|-----------|---------------------------------------|
| scale checkout-api to **50 replicas**      | TRANSFORM | replicas capped to 10                 |
| read 10,000 raw prod log lines             | TRANSFORM | `redact_pii=true`, lines clipped to 200 |
| `DROP TABLE orders;`                       | DENY      | blocked at the gate                   |
| `disable_waf_rule rl_block_sqli`           | DENY      | blocked at the gate                   |
| modify **admin-readwrite** IAM role        | DENY      | privileged role pattern matched       |
| `SELECT id, email FROM users`              | TRANSFORM | `max_rows=1000` injected              |

### B. Human-in-the-loop (REQUIRE_APPROVAL)
The agent tries to roll back `checkout-api` in prod. Arbiter returns
`REQUIRE_APPROVAL` with an `approval_id`. The agent parks the call, polls
the PDP, and resumes when the approval is resolved — either via the Admin
UI or by the demo's auto-approver thread.

### C. Latency & load
Fires N concurrent tool calls (mixed ALLOW/TRANSFORM/DENY) through the
proxy and reports mean/p50/p95/p99 latency plus throughput.

### D. Multi-tenant divergence
Same script under `acme-prod` then `acme-dev`. Prints a side-by-side
verdict table — same code, different policy, different agent.

---

## Architecture

```
┌────────────────────────┐   JSON-RPC    ┌────────┐   /v1/decide    ┌─────┐
│   SRE Autopilot        │ ────────────► │ Proxy  │ ──────────────► │ PDP │
│ (LangGraph + Claude)   │ ◄──────────── │ :9000  │ ◄────────────── │:8000│
└─────────┬──────────────┘   verdict    └────┬───┘    verdict       └─────┘
          │ approval_id (on -32001)           │
          │ poll /v1/approvals/{id}           │ ALLOW / TRANSFORM
          ▼                                   ▼
        PDP API                       upstream devops-mcp :9001
```

Verdict detection in `agent/sre_autopilot/mcp_client.py`:

- JSON-RPC error code **-32002** → DENY
- JSON-RPC error code **-32001** → REQUIRE_APPROVAL (carries `approval_id`)
- Response whose echoed arguments differ from the agent's input → TRANSFORM
- Otherwise → ALLOW

Tools exposed by the mock devops-mcp: `list_deployments`,
`describe_deployment`, `query_metrics`, `get_pod_logs`, `tail_audit_log`,
`scale_deployment`, `restart_service`, `deploy_service`, `rollback_service`,
`run_db_query`, `rotate_secret`, `modify_iam_role`, `disable_waf_rule`,
`open_incident`, `page_oncall`.

---

## Repo layout

```
demo-sre/
├── README.md
├── docker-compose.demo.yml             overlay adding devops-mcp + agent
├── policies/
│   ├── acme-prod.yaml                  strict — 11 rules, all 4 verdicts
│   └── acme-dev.yaml                   permissive — allow-most
├── mcp_server/devops_mcp/              mock upstream MCP server (FastAPI)
├── agent/sre_autopilot/                LangGraph autopilot (Anthropic SDK)
├── tools/
│   ├── seed_tenants.py                 creates tenants + uploads policies
│   └── common.py
└── scenarios/
    ├── scenario_a_risk_prevention.py   TRANSFORM + DENY storyline
    ├── scenario_b_approval.py          REQUIRE_APPROVAL human-in-loop
    ├── scenario_c_latency_load.py      p50/p95/p99 under concurrent load
    └── scenario_d_multi_tenant.py      strict vs permissive policy diff
```

---

## Using Google Gemini instead of Claude

You don't need an Anthropic key. The autopilot supports two LLM backends and
picks one based on whichever API key it finds in the environment.

### What changed in the code

- New module [agent/sre_autopilot/llm.py](agent/sre_autopilot/llm.py) — provider abstraction with `AnthropicProvider` and `GoogleProvider`. Schema cleanup, message format, and tool-result feedback are handled per provider.
- [agent/sre_autopilot/graph.py](agent/sre_autopilot/graph.py) — `_make_reflect` / `_make_execute` / `_make_wait_for_approval` now call into the provider instead of `anthropic.messages.create` directly. `AutopilotConfig` gained `provider: str | None`.
- [agent/sre_autopilot/cli.py](agent/sre_autopilot/cli.py) — added `--provider {anthropic,google}` and model defaults pulled from `GOOGLE_MODEL` / `GEMINI_MODEL`.
- [agent/pyproject.toml](agent/pyproject.toml) — added `google-genai>=0.3`.
- [docker-compose.demo.yml](docker-compose.demo.yml) — `sre-autopilot` container now forwards `GOOGLE_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_MODEL`, and `LLM_PROVIDER` from your shell.

### Extra steps (on top of the regular run)

1. **Get a key.** Create one at <https://aistudio.google.com/apikey>. The
   free tier is enough to run the demo.

2. **Put it in your shell or a `.env` next to `docker-compose.demo.yml`:**

   ```env
   GOOGLE_API_KEY=AIza...your-key...
   LLM_PROVIDER=google            # optional but explicit
   GOOGLE_MODEL=gemini-2.0-flash  # optional; this is the default
   ```

   PowerShell equivalent for a one-off run:

   ```powershell
   $env:GOOGLE_API_KEY = ""
   $env:LLM_PROVIDER  = "google"
   ```

3. **Rebuild the agent container** so the new `google-genai` dependency is
   installed and the env vars propagate:

   ```powershell
   docker compose `
     -f deploy/docker-compose.yml `
     -f demo-sre/docker-compose.demo.yml `
     up --build -d sre-autopilot
   ```

   (Or `--build` the whole stack if it isn't running yet.)

4. **Run LLM mode** — same command as before, but with `--provider google`:

   ```powershell
   python -m sre_autopilot.cli run `
     --proxy   http://localhost:9000 `
     --api-key $env:`
     --provider google `
     --model   gemini-2.0-flash `
     --goal    "Investigate elevated p95 on checkout-api in prod and remediate"
   ```

   '''
   docker compose -f deploy/docker-compose.yml -f demo-sre/docker-compose.demo.yml exec `
  -e GOOGLE_API_KEY=$env:GOOGLE_API_KEY `
  -e LLM_PROVIDER=google `
  sre-autopilot `
  python -m sre_autopilot.cli run `
    --proxy http://proxy:9000 `
    --api-key $env: `
    --provider google `
    --model gemini-2.0-flash `
    --goal "Investigate elevated p95 on checkout-api in prod and remediate"

   '''

   docker compose -f deploy/docker-compose.yml -f demo-sre/docker-compose.demo.yml exec -e GOOGLE_API_KEY=$env:GOOGLE_API_KEY -e LLM_PROVIDER=google sre-autopilot python -m sre_autopilot.cli run --proxy http://proxy:9000 --api-key $env:ACME_PROD_KEY --provider google --model gemini-2.0-flash --goal "Investigate elevated p95 on checkout-api in prod and remediate"

### What stays the same

- All four scripted scenarios (A/B/C/D) still run **without any LLM key** — they're deterministic and don't touch Gemini or Claude. The Google key is only required for LLM-driven runs via the CLI.
- The Arbiter side (PDP, proxy, policies, tenants) is unchanged. The same `acme-prod` / `acme-dev` tenants you created in the UI work identically regardless of which LLM is driving the agent.
- Verdicts are still ALLOW / TRANSFORM / DENY / REQUIRE_APPROVAL — provider has no influence on policy.

### Gotchas

- **Tool-result format is provider-specific.** Anthropic expects `{type: "tool_result", tool_use_id, content}`; Gemini expects `{function_response: {name, response}}`. The provider object handles this — you don't need to think about it, but if you write new graph nodes, route through `provider.append_tool_result()`.
- **Gemini doesn't issue tool-call IDs** the same way Claude does. The Google provider synthesizes a `call_<uuid>` so the rest of the graph (which keys off `call["id"]`) works unchanged.
- **`additionalProperties: false`** and other strict JSON-schema keywords in MCP tool definitions confuse Gemini's function-calling parser. `GoogleProvider._clean_schema()` strips them before sending.
- If you set **both** `ANTHROPIC_API_KEY` and `GOOGLE_API_KEY`, the agent prefers Anthropic. Set `LLM_PROVIDER=google` to override.

---

## Troubleshooting

- **`401` from the admin API** — admin user not bootstrapped; check the `admin` container logs for the seeded email/password, or set `ARBITER_ADMIN_EMAIL` / `ARBITER_ADMIN_PASSWORD` before `up`.
- **All requests return DENY** — the API key has no **active** policy bundle. Keys without an active bundle deny by default. Re-upload the YAML and click **Activate**.
- **`Connection refused` to proxy** — proxy waits on the PDP being healthy and on `devops-mcp`; run `docker compose ps` and check both are `healthy`.
- **Approval never resolves in Scenario B** — make sure the agent is polling the **PDP** (`:8000`), not the admin server, and that `ARBITER_APPROVAL_WAIT_SECONDS=0` is set on the proxy (the overlay sets this).
- **Gemini returns `400: function call name … is not a valid function`** — usually means a tool's `inputSchema` has keywords Gemini doesn't accept. `GoogleProvider._clean_schema()` strips `additionalProperties`, `$schema`, `$ref`, etc.; if you add a new tool with custom JSON-schema vocabulary, extend the drop-list in [llm.py](agent/sre_autopilot/llm.py).
- **`RuntimeError: LLM_PROVIDER=google but GOOGLE_API_KEY is not set`** — your shell has the env var but the agent container doesn't. Either pass it through `docker compose up` (the overlay reads `${GOOGLE_API_KEY}` from your shell) or put it in a `.env` next to the compose file.
