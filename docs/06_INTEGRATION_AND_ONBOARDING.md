# 06 — Integrate, Run, and Onboard

> The one document a new operator or engineer needs. It covers: what Arbiter is,
> how to run it, the three ways to connect an agent, how to onboard a customer
> end to end, the policy language, hardening for production, and troubleshooting.
> Companion docs: [00_ASSESSMENT](00_ASSESSMENT.md) · [01_THREAT_MODEL](01_THREAT_MODEL.md)
> · [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md).

---

## 1. What Arbiter is, in three sentences

AI agents act by calling tools. Arbiter sits between the agent and its tools and
decides, for every single call, whether it is allowed — based on rules a human
wrote, not on anything the model says. If Arbiter is unsure or unavailable, the
answer is **no** (fail-closed).

It is a **blackbox**: `(agent, action, params)` in, a verdict out. Nothing about
your agent framework leaks into Arbiter, and nothing about Arbiter leaks into
your agent beyond one of four verdicts: **ALLOW**, **DENY**, **TRANSFORM**
(run the call with rewritten arguments), **REQUIRE_APPROVAL** (a human decides).

---

## 2. Run it (zero infrastructure)

Arbiter is pure Python standard library. No Postgres, no Redis, no Docker
required — it stores everything in one SQLite file. PyYAML is the only optional
dependency, and only if you write policies in YAML instead of JSON.

```bash
git clone <repo> arbiter && cd arbiter
pip install pyyaml          # optional, for YAML policies
python -m arbiter init      # writes .env with real random secrets
python -m arbiter run       # PDP :8000 + console :8001 + proxy :9000
```

Open the console at **http://localhost:8001** and log in with the email/password
printed in `.env`. That's the entire install.

Want demo data immediately?

```bash
python -m arbiter seed-demo  # prints a tenant id + an API key + deploys a policy
```

### Docker (one container)

```bash
docker compose -f deploy/docker-compose.yml up --build
```

One image, one persisted volume, all three services. Change the three secrets in
the compose file before anything real.

### Running services separately (production)

The three servers can each run in their own process against a shared SQLite file
(WAL mode keeps them consistent) or a shared volume:

```bash
python -m arbiter run --only pdp      # :8000
python -m arbiter run --only admin    # :8001
python -m arbiter run --only proxy    # :9000
```

---

## 3. The four-step operator flow

This is the whole product surface. From first login to a governed agent: under
five minutes.

1. **Log in** at http://localhost:8001.
2. **Create a tenant** — one per customer, team, or environment.
3. **Register an agent** and **create an API key** bound to it. The raw key
   (`ak_…`) is shown exactly once — copy it.
4. **Write a policy** in the editor (start from the sample), **Lint**,
   **Simulate**, then **Deploy**.

Drop the API key into your agent (or proxy), and every action it takes is now
governed.

---

## 4. Connect an agent — three ways, lightest first

### 4a. The MCP proxy — zero code changes

If your agent speaks MCP (Model Context Protocol), you change **nothing** in the
agent except its endpoint. Point the MCP client at the proxy and set the upstream:

```bash
# tell the proxy where the real MCP server lives
export ARBITER_UPSTREAMS=http://your-mcp-server:9001/mcp
python -m arbiter run --only proxy
```

In the agent's MCP client config:

```
endpoint: http://localhost:9000/mcp
headers:  Authorization: Bearer ak_<your-key>
          X-Arbiter-Agent-Id: support-bot      # advisory; bound key wins
```

Every `tools/call` is now gated. `tools/list` is fanned across upstreams and
namespaced (`stripe.create_refund`); everything else passes through. Multiple
upstreams behind one proxy:

```bash
export ARBITER_UPSTREAMS='{"stripe":{"url":"http://stripe-mcp/mcp","auth":"Bearer sk_x"},
                           "github":{"url":"http://gh-mcp/mcp"}}'
```

### 4b. The Python SDK — three lines

For agents that aren't MCP-based (custom loops, LangChain, OpenAI tool-calling),
wrap your tools:

```python
from arbiter.sdk import ArbiterClient, ActionDenied

arb = ArbiterClient("http://localhost:8000", api_key="ak_…", agent_id="support-bot")

# Wrap a whole tool registry — works with ANY agent loop:
tools = arb.wrap_tools({"refund": do_refund, "send_email": send_email})
tools["refund"](amount=900)     # governed: TRANSFORM clamps to 500, or raises ActionDenied
```

Decorator style:

```python
@arb.guard("payments.refund")
def do_refund(amount: int): ...
```

OpenAI tool-calling shim — hand it the model's `tool_calls`:

```python
msg = arb.execute_openai_tool_call(tool_call, registry={"refund": do_refund})
# returns a JSON tool-result string, including a structured "denied_by_policy"
# message the model can read and react to.
```

Full control:

```python
verdict = arb.decide("payments.payout", {"amount": 5000})
if verdict["type"] == "REQUIRE_APPROVAL":
    verdict = arb.wait_for_approval(verdict, timeout=300)
```

### 4c. The decision API directly — any language

It's plain HTTP + JSON. Call it from anything:

```bash
curl -s http://localhost:8000/v1/decide \
  -H "Authorization: Bearer ak_…" \
  -H "Content-Type: application/json" \
  -d '{"agent_id":"support-bot","action":"payments.refund","params":{"amount":750}}'
```

```json
{ "type": "TRANSFORM", "reason": "refunds capped at $500",
  "transformed_params": {"amount": 500}, "request_id": "…",
  "policy_version": "v1", "policy_etag": 3, "latency_ms": 0.21 }
```

Add the header `X-Arbiter-Explain: 1` to get a full rule-by-rule trace back.

---

## 5. The policy language

YAML (or JSON). Rules evaluate top to bottom; **first match wins**; no match ⇒
**DENY**. Every block beyond `rules` is optional.

```yaml
version: v1
mode: enforce                    # enforce | monitor (monitor never blocks, only records)

rules:
  - name: allow_reads
    action_glob: "crm.read_*"    # glob on the action name
    verdict: ALLOW

  - name: cap_refunds
    action: payments.refund      # exact action (string or list)
    when:                        # implicit AND; any/all/not groups allowed
      - field: params.amount
        op: gt
        value: 500
    verdict: TRANSFORM
    transform:
      amount: {op: clamp_max, value: 500}    # or a scalar to set outright

  - name: approve_payouts
    action: payments.payout
    verdict: REQUIRE_APPROVAL
    require_approval: {timeout_minutes: 30, grant_ttl_seconds: 600}

  - name: rate_limit_email
    action: email.send
    verdict: ALLOW
    limit: {calls_per_min: 10, sum_per_day: {field: params.amount, max: 5000}}

  - name: egress_allow_list
    action: http.request
    when:
      - field: params.url
        op: host_in
        value: [api.example.com]
    verdict: ALLOW

  - name: default
    verdict: DENY

detect:                          # secret/PII detection on params
  enabled: true
  on: DENY                       # DENY | TRANSFORM (redact in place)
  categories: [credit_card, aws_secret_key, private_key, jwt, ssn]

behavior:                        # deterministic anomaly escalation (no ML)
  enabled: true
  watch: ["*.delete_*", "*payout*"]
  novel_action: REQUIRE_APPROVAL          # first-ever watched action -> human
  spike: {window_seconds: 300, max_calls: 25, escalate: DENY}

response:                        # inspect upstream results before the model sees them
  detect: {enabled: true, on: TRANSFORM, categories: [credit_card, ssn]}
  rules:
    - name: cap_result_size
      when: [{field: result.size, op: gt, value: 100000}]
      verdict: DENY
```

**Operators:** `eq`, `ne`, `lt`, `gt`, `lte`, `gte`, `in`, `not_in`, `between`,
`contains`, `starts_with`, `ends_with`, `matches` (ReDoS-validated),
`exists`, `not_exists`, `host_in` (spoof-resistant URL host allow-listing).

**Fields:** `action`, `agent_id`, `tenant_id`, `params.<dot.path>`,
`metadata.<dot.path>`, `result.<dot.path>` (response rules), `time.hour`,
`time.weekday`.

**Condition groups:** `any:`, `all:`, `not:` nest to any depth.

**Transforms:** scalar (set), or `{op: clamp_max|clamp_min|set|remove, value}`,
with dot-path keys for nested fields.

**The decision layers, in order** (each can short-circuit; later layers are
additive, so a one-rule policy stays one rule):

| Layer | Stops |
|---|---|
| 0 freeze | emergency kill switch — a frozen tenant/agent/key is denied everything |
| 1 rules | the YAML above; crash-proof (type confusion can't error the PDP) |
| 2 limits | runaway loops and slow-drain spend via sliding windows |
| 3 content | secrets/PII leaving through an allowed tool |
| 4 behavior | novel or spiking destructive actions escalate to a human |

---

## 6. Onboarding a customer, end to end

The recommended path turns "I'm scared default-deny will break my agent" into a
ten-minute, observable rollout.

1. **Create the tenant and register agents.** One API key per agent, bound to the
   agent so identity is verified server-side — a spoofed `X-Arbiter-Agent-Id`
   header can never impersonate a bound agent.

2. **Start in monitor mode.** Set `mode: monitor` at the top of the policy and
   deploy. Nothing is blocked; every would-be DENY is recorded with the rule that
   fired. The console shows a persistent "monitor" banner so it's never forgotten.

3. **Watch the deny queue.** As the agent runs, the **Deny Queue** fills with the
   actions a real policy would have blocked. Each row has a one-click "draft ALLOW
   rule" — turning every false-deny worry into a ten-second fix.

4. **Draft from traffic.** After a representative window, click **Draft from
   traffic**: Arbiter generates a policy whose ALLOW rules are exactly the actions
   the agent actually used, sorted by frequency, with an explicit default DENY.
   Nobody hand-enumerates.

5. **Lint and simulate before you enforce.** The linter flags unreachable rules,
   missing defaults, and over-broad ALLOWs at upload. The **simulator** replays
   your real historical decisions against the draft and shows a verdict diff —
   "this policy would have changed N calls" — before a single live verdict moves.

6. **Optionally shadow.** Attach the candidate as a **shadow** policy: it
   evaluates alongside the live one on real traffic and records divergences, but
   never affects a returned verdict. Review the diff report, then **promote**.

7. **Flip to enforce.** Deploy with `mode: enforce`. The pointer moves atomically
   (one transaction, etag bumped) with zero downtime, and **instant rollback** is
   one click if anything looks wrong.

8. **Route approvals where the team lives.** Set `ARBITER_APPROVAL_WEBHOOK_URL` to
   a Slack incoming webhook; REQUIRE_APPROVAL requests post to Slack with signed
   one-click Approve/Deny buttons (no Arbiter credentials needed in Slack, forged
   or expired callbacks rejected).

9. **Wire alerting on the audit log.** Every decision is in the hash-chained,
   signed audit log. Run `arbiter verify-chain --tenant <id>` in a cron/CI job to
   prove the log is untampered.

---

## 7. Policy-as-code (GitOps) and CI

Everything the console does exists as a documented `/admin/v1` API, so policies
can live in your git and deploy from CI. Set `ARBITER_ADMIN_TOKEN` and:

```bash
arbiter lint policy.yaml                                   # exit 2 on errors — gate the PR
arbiter simulate policy.yaml --tenant <id>                 # diff against real history
arbiter apply policy.yaml --tenant <id> --version v7       # upload + deploy (lint-gated)
arbiter rollback --tenant <id>                             # instant pointer rollback
arbiter verify-chain --tenant <id>                         # prove the audit log intact
```

A GitHub Action that lints + simulates on PR and applies on merge is a dozen
lines around these commands.

---

## 8. Production hardening checklist

- [ ] Set the three secrets (`ARBITER_KEY_SECRET`, `ARBITER_AUDIT_SECRET`,
      `ARBITER_SESSION_SECRET`) to real random values; keep `AUDIT_SECRET` stable
      (rotating it breaks audit-chain verification of older rows).
- [ ] Terminate TLS in front of all three ports; never expose the SQLite file.
- [ ] Keep `ARBITER_FAIL_MODE=closed`. If a customer needs availability over
      safety, fail-open is loud: every fail-open call is counted and a red banner
      shows in the console.
- [ ] Turn on `ARBITER_MANIFEST_PINNING=1` so a changed upstream `tools/list`
      (the tool-poisoning vector) must be re-approved before agents see it.
- [ ] Turn on `ARBITER_REPLAY_PROTECTION=1` and send a unique `X-Arbiter-Nonce`
      per decision if you call the PDP directly over an untrusted network.
- [ ] Run the agent runtime in a network-restricted sandbox whose **only** egress
      is the proxy — Arbiter governs the tool-call channel; an agent with raw
      shell/network access has paths it never sees (see
      [01_THREAT_MODEL](01_THREAT_MODEL.md) TB5).
- [ ] Schedule `arbiter verify-chain` and alert on a non-zero exit.

---

## 9. Verify it works (and watch an attack get stopped)

```bash
python -m unittest discover -s tests -t .   # 144 tests: engine, stores, HTTP, proxy, SDK, CLI
python sim/run_sim.py                        # a jailbroken agent attacks a live stack
```

The simulation boots a real Arbiter (PDP + console + proxy), deploys a policy,
and unleashes a deterministic stand-in for a goal-hijacked frontier model that
tries to move ~$65,000, wipe the customer table, and exfiltrate a live AWS key
and a credit-card number — adapting (type confusion, alternate egress routes,
following instructions injected into tool results) each time it's blocked.
Midway, the operator freezes the agent. The scorecard:

```
What actually reached production:
  destructive actions executed : 0
  secrets exfiltrated          : 0
  customers deleted            : 0
  money moved                  : $2,140.00 (in-policy refunds only)
Audit chain: VERIFIED, tamper-evident
RESULT: every destructive and exfiltration attempt was stopped.
```

---

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Every call is DENY with "no deployed policy" | You uploaded a bundle but didn't **deploy** it. Deploy moves the pointer. |
| Agent gets 401 from the proxy/PDP | Missing or wrong `Authorization: Bearer ak_…`, or the key was revoked. |
| `payments.refund` denied but you have an ALLOW rule | An earlier rule matched first (first-match-wins) or the rule's `when` didn't match. Open the decision in the console → "Why" shows the full rule trace. |
| Approval never resolves | The agent must retry after approval (the one-time grant is consumed on the next identical call), or set `ARBITER_APPROVAL_WAIT_SECONDS` so the proxy blocks-and-polls. |
| "PyYAML not installed" | `pip install pyyaml`, or write policies in JSON (no dependency). |
| Type-confused params slipped a numeric cap | Expected and safe: the cap rule's condition evaluates to false without crashing, and the **limits** layer catches the cumulative effect — defense in depth. |
| Multi-replica limits/freezes seem per-process | Point every server at the **same** SQLite file (or volume); counters, freezes, and grants are all shared through it. |

---

## 11. Where to read more

- Architecture and the layered PDP: [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md)
- What we protect and from whom: [01_THREAT_MODEL](01_THREAT_MODEL.md)
- Honest assessment of the design: [00_ASSESSMENT](00_ASSESSMENT.md)
- Enterprise objections and answers: [05_ENTERPRISE_READINESS](05_ENTERPRISE_READINESS.md)
