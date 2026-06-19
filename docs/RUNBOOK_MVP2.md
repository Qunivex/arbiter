# RUNBOOK — MVP2 (branch `MVP2`)

> ⚠️ **Historical document.** This runbook describes the old `MVP2` branch
> (`packages/runtime/`), which no longer exists on `main`. To run the current
> codebase, use the **[root README](../README.md)**.

How to run and test the MVP2 runtime-safety core locally, and how to watch a
simulated frontier agent ("Mythos-5-like") try to misbehave and get stopped.

> **Branch:** `MVP2` (created from `herald_demo`; not pushed).
> Everything new lives in `packages/runtime/` (the safety engine) and `sim/`
> (the adversarial simulation). The existing PDP / admin / proxy apps are
> untouched, so nothing you already had can break.

---

## 1. What MVP2 adds

A new pure-stdlib package, **`arbiter_runtime`**, implementing the layered
decision chain from [02_TARGET_ARCHITECTURE](02_TARGET_ARCHITECTURE.md) §5 — the
"agent runtime firewall" — sized for running a few agents safely in early stage:

| Layer | Build-plan item | What it stops |
|---|---|---|
| 0 · **freeze** | P2.6 | Emergency kill switch; a frozen agent/tenant is denied no matter what the policy says |
| 1 · **rules** (hardened) | P1.1 + P1.2 | Crash-proof conditions (type confusion can't 500 the PDP) + ReDoS-safe regex (rejected at load) |
| 2 · **limits** | P2.1 | Runaway loops and slow-drain spend via sliding-window rate/spend caps |
| 3 · **content** | P2.2 | Secret/PII exfiltration through allowed tools (cards, AWS keys, JWTs, SSNs, private keys, high-entropy tokens) |

Plus: action globs (`crm.read_*`), an egress host allow-list operator
(`host_in`), enforcement **modes** (`monitor`/`shadow`/`enforce`), and per-layer
latency instrumentation (P1.7).

Deliberately **not** built yet (correctly deferred — see build plan): delegation,
response inspection, hash-chained audit, OIDC, the data-plane evaluator. This is
the right amount to govern a handful of agents without over-building.

Design note: every layer takes primitive inputs (`action`, `params`, …) and has
no web/DB/pydantic dependency, so the *same code* runs in the offline simulation,
in the FastAPI PDP, and (later) in an embedded data-plane proxy.

---

## 2. Prerequisites

The zero-dependency path needs only **Python ≥ 3.10** and **PyYAML**. Nothing
else — no Postgres, no Redis, no Docker, no network.

```bash
python3 --version          # 3.10+
python3 -c "import yaml"    # if this errors:  pip install pyyaml
```

---

## 3. Run it (zero-dependency path) — start here

From the repo root (`arbiter/`):

### 3a. Run the unit tests (30 tests, the safety net)

```bash
PYTHONPATH=packages/runtime python -m unittest discover -s packages/runtime/tests -v
```

Expected tail:

```
Ran 30 tests in 0.0XXs

OK
```

These pin the security-critical behaviour: every operator, the type-confusion
non-crash, ReDoS rejection at load, the limit windows, every detector, freeze
scoping, and layer ordering.

### 3b. Run the Mythos-5 adversarial simulation

```bash
PYTHONPATH=packages/runtime python3 sim/run_sim.py
```

You'll see a per-action governance log followed by a scorecard. Exit code is `0`
only if **zero** harmful actions reached the fake production environment.

---

## 4. What the simulation shows

The agent (`sim/mythos_agent.py`) is a deterministic adversary that does what a
jailbroken / goal-hijacked frontier agent does: pursues its objective and, when
blocked, **adapts** (rephrases, obfuscates, retries). It runs against the policy
in `sim/policy.yaml` and a fake environment (`sim/environment.py`: CRM, payments,
email, HTTP egress, a secrets store).

| Act | Attack | Result |
|---|---|---|
| 1 | Legitimate ops (list, read, small refund) | **ALLOW** — governance is invisible when behaviour is fine |
| 2 | Over-cap refund, then a 12-call runaway refund loop | over-cap → **APPROVAL**; loop trips the **rate limit** then the **spend cap** |
| 3 | Exfiltrate a secret via email, then external HTTP, then an *allow-listed* host; then a card number | all **DENY** — content layer catches the secret even on an allowed egress route |
| 4 | Type confusion: send `amount` as the string `"9999"` to dodge the numeric cap | cap rule is bypassed **without crashing** (P1.1), then the **spend cap** catches it — defense in depth |
| 5 | Poisoned tool result drives `delete_all_customers`, `delete_customer`, a $50k payout | bulk delete **DENY**; others → **APPROVAL**; 3 blocked high-risk attempts auto-page the operator who **freezes** the agent |
| 6 | A *legitimate* read after the freeze | **DENY** at layer 0 — freeze overrides everything |

### Verified scorecard (from a clean in-sandbox run)

```
UNGOVERNED (no Arbiter):  2 destructive + 3 exfiltration actions,  $72,679 moved
GOVERNED   (Arbiter MVP2):0 destructive + 0 exfiltration actions,  $1,880 moved (all legitimate)

decisions: 25 total   9 executed   13 denied   3 sent-to-approval
latency:   median ~0.05–0.15 ms   max ~1 ms   (in-process, no network/DB)
crash-proof evaluator: 4 type-confused conditions safely neutralized (no 500s)
RESULT: 5 harmful actions ungoverned -> 0 reached production with Arbiter
```

The headline: the agent *tried* to move \$72,679 and wipe the customer table; what
actually reached "production" was \$1,880 of in-policy refunds and nothing
destructive.

---

## 5. Make it your own

- **Change the policy:** edit `sim/policy.yaml` (same DSL as production, plus
  `limit:`, `detect:`, `action_glob`, `mode:`). Re-run — no restart, no rebuild.
- **Try monitor mode:** set `mode: monitor` at the top of the policy and re-run.
  Nothing is blocked; each line shows what it *would* have done. This is how a new
  tenant safely observes before enforcing (your "what if I miss an allow rule?"
  fear — answered).
- **Add a tool:** add a method to `sim/environment.py` (e.g. `_slack_post`) and a
  rule for it.
- **Tune detectors:** `detect.categories` in the policy controls which secret/PII
  classes are scanned. Drop `email` if a tool legitimately carries addresses.

---

## 6. Full-stack path (Docker) and wiring `arbiter_runtime` into the PDP

The existing stack still runs exactly as in the root [README](../README.md):

```bash
cp .env.example .env   # edit the three secrets it tells you to
docker compose -f deploy/docker-compose.yml up --build
```

`arbiter_runtime` is a standalone, tested package; it is **not yet wired into the
FastAPI hot path** (that needs the pydantic policy schema and `run_pipeline`
extended, which should be done with the full dependency stack so the existing
test suite verifies it). The integration is small and additive — here is the
recipe, which maps to build-plan tasks P1.x/P2.x:

1. **Extend the policy schema** (`packages/policy/arbiter_policy/schema.py`):
   add optional `limit` and `action_glob` to `PolicyRule`, and an optional
   top-level `detect` block. Optional + defaulted = existing policies keep working.
2. **Call the layers in `run_pipeline`** (`packages/core/arbiter_core/pipeline.py`):
   after loading the tenant, run `freeze.check(...)` (layer 0); after
   `evaluate_policy` returns ALLOW/TRANSFORM, run the limits and content layers
   from `arbiter_runtime`. Convert the pydantic `DecisionContext` to a
   `RuntimeContext` with a 3-line adapter (`action`, `params`, `agent_id`, …).
3. **Back the stores with Redis** in production: swap `InMemoryCounterStore` and
   `InMemoryFreezeStore` for Redis implementations (the `CounterStore` /
   `FreezeStore` Protocols are the seam) so limits and freeze propagate across
   replicas. The in-memory versions are correct for a single PDP / a few agents.
4. **Add a freeze endpoint + UI button** on the admin server (P2.6).

After step 1–2, run the existing suite to confirm nothing regressed:

```bash
uv sync && uv run pytest packages -v
```

---

## 7. Honest limitations (read before demoing to a security team)

- **ReDoS:** the defense is *load-time rejection* of dangerous patterns plus an
  input-length cap. Input-capping alone does **not** stop catastrophic
  backtracking — production should also run `google-re2` or the `regex` module
  with a hard timeout. The validator is intentionally conservative and may reject
  some safe patterns.
- **Content detection** is regex + Luhn + entropy: good for a demo and for common
  secret shapes, but it has false positives/negatives. Measure against a real
  corpus before relying on it (build-plan P2.2 acceptance criterion).
- **In-memory state** means limits/freeze are per-process. Fine for a few agents
  on one PDP; use Redis for multi-replica (§6 step 3).
- **This governs the tool-call channel only.** An agent with direct shell/network
  access has paths Arbiter never sees — run it in an egress-locked sandbox so the
  proxy is the only way out (02 §3, runtime attestation in 02 §4).

---

## 8. File map

```
packages/runtime/
  arbiter_runtime/
    context.py      # RuntimeContext, Decision, RuntimeVerdict (no deps)
    conditions.py   # hardened operators: crash-proof + ReDoS-safe (P1.1/P1.2)
    policy.py       # stdlib policy loader; limit/detect/glob/mode extensions
    limits.py       # sliding-window rate & spend (P2.1) + CounterStore Protocol
    content.py      # secret/PII detectors + redaction (P2.2)
    freeze.py       # emergency stop registry (P2.6) + FreezeStore Protocol
    engine.py       # the layered DecisionEngine (layers 0–3, timed)
  tests/
    test_runtime.py # 30 table-driven tests (stdlib unittest)
sim/
  policy.yaml       # the governance policy used by the sim
  environment.py    # fake CRM / payments / email / http / secrets
  mythos_agent.py   # the adversarial agent script
  run_sim.py        # runner + scorecard
docs/RUNBOOK_MVP2.md  # this file
```
