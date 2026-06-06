# Arbiter Policy Language v2 — Guards, Signals & Packs

> A design for the next policy format. Goal: deliver contextual, risk-aware,
> outcome-centric governance **without** turning the policy file into a
> programming language. The file stays writeable by a security engineer or a
> rules-literate non-coder; the power moves into the engine.
>
> This document also compares the design, point for point, with the critique
> ChatGPT gave (reproduced in §7), and explains exactly where the two diverge
> and why.

---

## 0. TL;DR

The current v1 file is `field + operator + regex`, evaluated first-match-wins.
That is the right *shape* (declarative, ordered, fail-closed) but too *thin*: it
can only talk about the literal parameters of a single call. It cannot say "this
change is risky," "there is no rollback," or "offer a safer path instead."

There are two ways to fix that:

1. **Make the language more powerful** — add expressions, variables, state,
   temporal logic. This is the implicit direction of the ChatGPT critique. It
   ends at something Rego-shaped: maximally expressive, and abandoned by exactly
   the audience we are building for ("everyone loves policy-as-code, no one wants
   to write Rego").

2. **Keep the language thin; make the engine rich.** Ship the contextual,
   stateful, temporal, risk, and outcome logic as **named primitives** —
   *signals*, *guards*, and *packs* — that the author references by name instead
   of programming by hand.

This document chooses (2). The thesis in one sentence:

> **Separate the authoring surface from the evaluation semantics.** The author
> selects capability; they never implement it.

This gives us the same expressive power ChatGPT is asking for, keeps the file
simple enough for a non-coder, *and* preserves static analyzability — which is
the actual long-term moat, and the thing approach (1) throws away.

---

## 1. What v1 is today (grounded in the code)

A policy is an ordered list of rules. For each agent action the engine
(`arbiter_policy/evaluator.py`) walks rules top-to-bottom and stops at the first
whose `when` conditions all match. No match ⇒ `DENY` (fail-closed).

```yaml
- name: cap_scale_replicas
  when:
    - field: action        # one of: action, agent_id, tenant_id,
      op: eq               #         params.*, metadata.*, time.hour, time.weekday
      value: scale_deployment
    - field: params.replicas
      op: gt               # 13 operators: eq ne lt gt lte gte in not_in
      value: 10            #               between contains matches exists not_exists
  verdict: TRANSFORM       # ALLOW | DENY | TRANSFORM | REQUIRE_APPROVAL
  transform: { replicas: 10 }
  reason: replica count capped at 10
```

**What v1 can express:** literal facts about *this* call — the action name and
its parameters, plus wall-clock hour/weekday.

**What it structurally cannot express** (the real gap behind ChatGPT's critique):

- *State across calls* — "this agent has called `delete_*` 47 times in 5 min."
- *Environmental context* — current CPU, incident severity, change-window status.
- *Derived risk* — blast radius, rollback availability, data classification.
- *Outcome conditions* — "deny if the change is unrecoverable," independent of
  which action produced it.
- *A way out* — when denied, the policy says nothing about what *would* be allowed.

v1's shape is correct. Its **vocabulary** is the problem. v2 is a vocabulary
upgrade, not a paradigm change — and it is a strict superset, so every v1 file
keeps working (§9).

---

## 2. Design principle: thin surface, rich engine

The single most important decision in a policy language is **where the
complexity is allowed to live.** Two reference points bracket the space:

| | Where complexity lives | Authored by | Analyzable? | Audience reality |
|---|---|---|---|---|
| **OPA / Rego** | In the language (Datalog-derived, Turing-adjacent) | Specialists | Hard | "No one wants to write Rego" |
| **AWS Cedar** | In a small, deliberately **non-Turing-complete** grammar + rich entity model | Engineers | **Yes — by design** (reduces to SMT, can prove one policy ⊑ another) | Adopted as the analyzable middle |

Cedar's team made non-Turing-completeness a *feature*: a bounded language is one
you can reason about — lint it, simulate it, prove that refactoring a policy set
didn't change who gets access. Rego bought expressiveness and paid with a steep
curve and weak static guarantees.

The "out-of-the-box, written by people who know rules but not code" audience in
the brief is precisely the audience that adopts **Kyverno** (policies are plain
YAML, "no new language required"), **Cloud Custodian** (simple YAML DSL for
cloud guardrails), and **Sigma** (YAML detection rules shared as a community
library) — and the audience that bounces off Rego.

So v2's surface stays declarative YAML with a closed set of constructs. The
richness ChatGPT wants is delivered as **engine-provided primitives**:

```
            AUTHORING SURFACE (what a human writes — small, closed, analyzable)
            ┌───────────────────────────────────────────────────────────┐
            │  rules: match → when[signals|guards] → then → because/instead│
            │  risk_model: table of signal → score → threshold → verdict   │
            │  extends: packs to install;  settings: knobs to tune         │
            └───────────────────────────────────────────────────────────┘
                                   │ references by name
                                   ▼
            CAPABILITY LAYER (what Arbiter ships — code, tested, versioned)
            ┌───────────────────────────────────────────────────────────┐
            │ SIGNALS   blast_radius, rollback_available, confidence,      │
            │           data_classification, incident_severity,            │
            │           change_window, rate.calls_per_min, service_tier    │
            │ GUARDS    destructive_sql, privileged_iam, pii_in_params,    │
            │           prod_environment, secret_egress, …                 │
            │ PACKS     sre-baseline, data-protection, finops, k8s-safety  │
            └───────────────────────────────────────────────────────────┘
```

This maps cleanly onto the XACML reference architecture the industry already
knows: the **signal providers are PIPs** (Policy Information Points that fetch
attributes), the engine is the **PDP**, the proxy is the **PEP**, and packs are
authored at the **PAP**. We are not inventing an architecture; we are giving it
an ergonomic surface.

---

## 3. The v2 model

Five additions. Each one keeps the file declarative.

### 3.1 Named signals (fixes "action-centric, not outcome-centric")

A **signal** is a named, engine-computed fact about the *world and the
consequence*, not just the call. Signals are computed by signal-provider code
(the PIP layer) and exposed to policies as read-only fields. Crucially, signals
with a natural ordering are bucketed into **named levels** so the author
compares against a *word*, never a hand-tuned number:

| Signal | Type | Levels / shape | Computed from |
|---|---|---|---|
| `blast_radius` | level | none · low · medium · high · critical | replicas Δ, % of fleet, dependents, tier |
| `rollback_available` | bool | true / false | snapshot exists, deploy is reversible |
| `confidence` | level | low · medium · high | agent self-report + model/route trust |
| `data_classification` | level | public · internal · pii · pci · secret | param scan + resource tags |
| `incident_severity` | level | none · sev3 · sev2 · sev1 | incident system / metadata |
| `change_window` | enum | open · frozen | calendar / freeze schedule |
| `service_tier` | enum | sandbox · standard · critical-financial | service catalog |
| `rate.calls_per_min` | number | n | sliding window (stateful) |
| `seen_before` | bool | true / false | has (agent,action) occurred in 7d window |

Now an *outcome-centric* rule reads like a sentence and contains no arithmetic:

```yaml
- name: gate_unrecoverable_change
  when:
    - signal: blast_radius
      is: [high, critical]
    - signal: rollback_available
      is: false
  then: require_approval
  because: high blast-radius change with no rollback path
```

This is exactly ChatGPT's "deny if blast radius exceeds threshold / rollback
unavailable / affects PCI" — but the threshold lives in the signal provider
(written and tested once, by us), not smeared across every customer's YAML.

### 3.2 Guards (fixes "too primitive" for the common cases)

A **guard** is a named, reusable, parameterized condition bundle shipped
out-of-the-box. Instead of every customer re-deriving the regex for destructive
SQL, they reference it:

```yaml
# v1: every customer copies and maintains this regex, and gets it subtly wrong
- when:
    - { field: params.sql, op: matches, value: "(?i)\\b(drop|truncate)\\b" }

# v2: reference the shipped guard; we own its correctness and keep it updated
- when: [ guard: destructive_sql ]
```

Guards compose with signals and raw conditions in the same `when` list. A custom
guard is just a named `when` block in the policy's `guards:` section, so the
escape hatch is identical in shape to the built-ins — nothing new to learn.

### 3.3 Risk model (fixes "no risk scoring" — as a table, not code)

For graded decisions, authors fill a **decision table** (the DMN decision-table
idea, which exists specifically so business users can read rules as a
spreadsheet) rather than writing scoring logic:

```yaml
risk_model:
  table:
    - when: { environment: prod }          adds: 30
    - when: { blast_radius: high }         adds: 30
    - when: { blast_radius: critical }     adds: 50
    - when: { rollback_available: false }  adds: 20
    - when: { data_classification: pci }   adds: 40
  thresholds:
    - { score: ">=70", then: deny }
    - { score: ">=40", then: require_approval }
    - { score: "<40",  then: allow }
```

Anyone who can read a spreadsheet can read, audit, and edit this. No loops, no
variables, no expressions.

### 3.4 Honest verdicts + obligations/advice (fixes "transforms are opaque")

v1 already has four verdicts, but the *trace* collapses a transformed call to
`[ALLOW]`. v2 makes the result honest end-to-end by borrowing XACML's
distinction between **obligations** (the PEP **must** apply them) and **advice**
(the PEP **may** use it):

- The decision label is the **true** verdict — `TRANSFORM` is never relabeled
  `ALLOW`.
- Every modification is emitted as an explicit **obligation** with `field`,
  `from`, `to`, so the audit shows the diff, not just the fact that something
  changed.
- A safer alternative (see §3.5) rides along as **advice**.

```jsonc
{
  "decision": "TRANSFORM",                 // not "ALLOW"
  "matched_rule": "cap_scale_replicas",
  "obligations": [
    { "field": "params.replicas", "from": 100, "to": 10, "reason": "blast-radius cap" }
  ],
  "advice": []
}
```

The proxy log line becomes `[TRANSFORM] scale_deployment replicas:100→10`, which
is the observability ChatGPT (correctly) said was missing.

We also adopt **enforcement levels** from HashiCorp Sentinel — `advisory`
(log only), `soft` (deny but an operator can override), `hard` (deny, no
override) — so the *same rule set* can be rolled out in observe-only mode first,
then tightened. This is what de-risks activation for real teams.

### 3.5 Negotiation as policy-authored advice (fixes "no negotiation behavior")

ChatGPT frames negotiation as something the *agent* should do — improvise a
safer command after a denial. We disagree about **where the safer path is
decided**. An agent inventing its own "safer" SQL is itself an ungoverned
action. Instead, the *policy* carries the compliant alternative, and the engine
returns it as advice:

```yaml
- name: block_destructive_sql
  when: [ guard: destructive_sql ]
  then: deny
  because: DROP/TRUNCATE are never permitted
  instead: "DELETE FROM <table> WHERE created_at < now() - interval '90 days' LIMIT 10000"
```

On denial the verdict includes `advice: [{ alternative: "DELETE …" }]`. The agent
*may* retry with it; that retry is itself re-evaluated by policy. Result:
negotiation behavior, but the safe path is **governance-authored, deterministic,
and auditable** rather than model-improvised. (This is the XACML *advice*
pattern applied to agents.)

### 3.6 Packs (the "out-of-the-box" the brief asks for)

A **pack** is an installable bundle of signals + guards + default rules + a
risk model, versioned and shipped by Arbiter (the Kyverno policy-library /
Sigma-ruleset model). A customer's *entire* file can be:

```yaml
version: "v2"
extends:
  - pack: sre-baseline@1
  - pack: data-protection@1
settings:
  prod_values: [prod, production]
  max_replicas: 10
```

Time-to-first-policy drops from "write 100 lines of YAML" to "install two packs
and set three knobs." Customers add their own `rules:` only where they diverge
from the baseline. This is the single biggest lever on adoption.

---

## 4. Worked example — ChatGPT's own scenario, in v2

ChatGPT's motivating example was:

```
allow scale_deployment if:
  - current CPU > 85%
  - incident severity >= SEV2
  - service tier != critical-financial
  - change window active
```

In v2 that is a single readable rule — every clause is a named signal, no
arithmetic in the file:

```yaml
- name: allow_emergency_scale
  match: { action: scale_deployment }
  when:
    - { signal: cpu_utilization,  is: high }          # high == >85%, defined by the signal
    - { signal: incident_severity, at_least: sev2 }
    - { signal: service_tier,      is_not: critical-financial }
    - { signal: change_window,     is: open }
  then: allow
  because: emergency scale during an active SEV2 incident
```

Contextual ✓, temporal ✓ (`change_window`, `incident_severity` are live), stateful
✓ (signals can read sliding windows), risk/outcome ✓, dependency-aware ✓
(`blast_radius` folds in dependents) — all of ChatGPT's "you need…" list — and a
non-coder can still read every line.

---

## 5. Why this is the moat (positioning)

Two defensibility arguments, one technical and one commercial.

**Technical: analyzability survives.** Because the surface stays closed and
declarative, Arbiter can do what Cedar can and Rego cannot — *reason about
policies as data*: lint for shadowed/unreachable rules, simulate a new pack
against historical traffic before activation, and prove relationships like "pack
B is strictly stricter than pack A." A more expressive language (approach 1)
forfeits this the moment it admits arbitrary computation. Every capability we add
as a *signal* is a capability the analyzer still understands.

**Commercial: packs are a distribution and lock-in flywheel.** A curated library
of governance packs (SRE, data-protection, FinOps, K8s-safety, SaaS-tool packs
for Stripe/Salesforce/GitHub) is the same wedge that made Kyverno's and Sigma's
libraries sticky. Customers adopt a pack, tune knobs, and their tuning + audit
history accrues to Arbiter. The language being *boring* is what makes the
*library* valuable — you cannot build a shareable ruleset on a language only
specialists can read.

Against the emerging **"policy-as-prompt"** approach (let an LLM interpret a
natural-language policy at runtime): that is flexible but non-deterministic and
unauditable — the opposite trade-off. v2 can *use* a model to help *author* or
*explain* a policy, while keeping enforcement deterministic and analyzable. Best
of both, on the side that compliance teams can sign off on.

---

## 6. Comparison with ChatGPT's approach — point by point

ChatGPT's critique (full text in §7) makes four points, A–D. We agree with all
four **diagnoses**. We differ on the **cure** for A, on the *layer* for B, and on
*where the decision lives* for C. We agree most strongly on D.

| | ChatGPT's diagnosis | ChatGPT's implied cure | v2's cure | Core difference |
|---|---|---|---|---|
| **A. Too primitive** | Needs stateful, contextual, temporal, dependency, risk | Make the **language** express these (expressions, state) | Ship them as **named signals + guards**; language stays declarative | **Where complexity lives:** ChatGPT → in the author's hands (risks becoming Rego); v2 → in the engine, referenced by name. Same power at decision time, but a non-coder can still author it, and it stays analyzable. |
| **B. Opaque transforms** | Distinguish ALLOW vs ALLOW-WITH-MODIFICATION at execution-result level | Add more verdict enum values | Verdict already distinct internally; v2 fixes the **observability layer**: honest label + **obligations** diff (`from→to`) + Sentinel-style enforcement levels | **Layer:** the gap is in the *trace/PEP result*, not the enum. v2 surfaces *what* changed (the diff), not merely *that* it changed. |
| **C. No negotiation** | The **agent** should self-correct and search compliant alternatives | (agent-side behavior) | The **policy** carries `instead:`; engine returns it as XACML-style **advice**; the retry is re-governed | **Where the safe path is decided:** ChatGPT → model improvises (itself ungoverned); v2 → governance authors it, deterministic + auditable. |
| **D. Action-centric, not outcome-centric** | Deny on blast radius / confidence / rollback / PCI | (outcome conditions in policy) | Exactly this, via **named signals** + a **risk table**; outcome-centric becomes the default authoring mode | **Strong agreement.** Difference is only mechanical: thresholds live in signal providers, so outcome rules read as words, not math, and stay analyzable. |

### The one-line synthesis

> **ChatGPT optimizes for expressiveness — push power into the language.
> v2 optimizes for authorability + analyzability — push power into the engine and
> keep the language a thin, safe selection surface — while delivering the same
> four capabilities.**

That choice is dictated by the stated audience: security/software engineers and
rules-literate non-coders. That is the exact population that adopts
Kyverno/Sigma/Cloud Custodian and abandons Rego. Optimizing the language for
expressiveness would optimize for the wrong user.

### Where ChatGPT is simply right

- v1 *is* too thin (A). The diagnosis is correct; only the cure differs.
- Transform observability *was* weak (B).
- Outcome-centric governance *is* the future moat (D) — we are building the
  product around it, just with the thresholds factored into the engine.

### Where we'd push back

- "Make the policy language more powerful" is the most natural reading of (A),
  and it is the one trap to avoid. The history of OPA/Rego is the cautionary
  tale; Cedar's deliberate non-Turing-completeness is the counter-evidence that
  *less language, more model* is the stronger long-term design.
- Negotiation should not be delegated to the agent's improvisation (C). A
  governed system should not answer "DROP is denied" by trusting the agent to
  invent something safer; it should hand back the *approved* alternative.

---

## 7. ChatGPT's critique (verbatim, for reference)

> **A. The policy language is still too primitive.** Right now it's `field +
> operator + regex`. That works for demos, will break at scale, because real
> infra policies are contextual (e.g. `allow scale_deployment if current CPU >
> 85% and incident severity >= SEV2 and service tier != critical-financial and
> change window active`). You need stateful policies, contextual reasoning,
> temporal constraints, dependency awareness, risk scoring. Right now the engine
> is mostly deterministic parameter filtering — good foundation, not enough moat.
>
> **B. The transformations are opaque.** The trace says `"verdict": "ALLOW"` but
> the action was transformed — semantically confusing, because ALLOW and ALLOW
> WITH MODIFICATION are operationally different. Need clearer distinction
> (ALLOW / TRANSFORM / REQUIRE_APPROVAL / DENY) at execution-result level. The
> transcript says `[ALLOW] scale_deployment(...)` but internally it changed
> 100 → 10. That weakens observability.
>
> **C. The agent lacks negotiation behavior.** Today the agent asks → gets denied
> → stops. Advanced governed agents should adapt: `DROP TABLE denied. Attempting
> safer alternative: DELETE rows older than 90d LIMIT 10000`. The most valuable
> governed agents self-correct, de-risk plans, and search policy-compliant
> alternatives.
>
> **D. Policies are action-centric, not outcome-centric.** Today: `deny
> disable_waf_rule`. Mature governance becomes: `deny if blast radius exceeds
> threshold / confidence low / rollback unavailable / change affects PCI
> systems`. Outcome-aware governance is the future moat.

---

## 8. Migration & rollout

v2 is a **strict superset** of v1, so adoption is incremental and low-risk:

1. **Parser accepts both.** A `version: "v1"` file runs unchanged. A `version:
   "v2"` file may still use raw `field/op/value` conditions, so there is nothing
   to relearn — guards/signals/packs are purely additive.
2. **Signals degrade safely.** If a signal provider is unavailable, that signal
   resolves to its most conservative level (e.g. `blast_radius: unknown` is
   treated as `high`), keeping the engine fail-closed.
3. **Ship in advisory mode first.** New packs default to `enforcement: advisory`
   so a team sees "would have denied N calls" before flipping to `hard`.
4. **Simulate before activate.** Run a candidate file against the existing
   `decisions` audit log and show the verdict delta — the analyzability payoff
   from keeping the surface closed.

A reference prototype evaluator (`prototype/policy_v2.py`) and example packs
ship alongside this doc so the design can be run, not just read.

---

## 9. References

Policy-language design and analyzability:
- Cedar — *A New Language for Expressive, Fast, Safe, and Analyzable
  Authorization* (Amazon Science / arXiv 2403.04651);
  <https://www.amazon.science/publications/cedar-a-new-language-for-expressive-fast-safe-and-analyzable-authorization>,
  <https://arxiv.org/abs/2403.04651>
- *How we designed Cedar to be intuitive, fast, and safe* (AWS Security Blog);
  <https://aws.amazon.com/blogs/security/how-we-designed-cedar-to-be-intuitive-to-use-fast-and-safe/>
- *Everyone Loves Policy as Code, No One Wants to Write Rego* (Permit.io);
  <https://www.permit.io/blog/no-one-wants-to-write-rego>

Declarative, library-driven YAML policy tools (the target ergonomics):
- Kyverno — policies as YAML, "no new language required";
  <https://kyverno.io/docs/> , <https://github.com/kyverno/policies>
- Cloud Custodian — YAML DSL for cloud guardrails;
  <https://www.techtarget.com/searchitoperations/news/252525522/Cloud-Custodian-spans-FinOps-SecOps-cloud-policies>

Architecture & enforcement primitives:
- XACML 3.0 — PEP/PDP/PAP/PIP, obligations vs advice (OASIS);
  <https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html>
- NIST SP 800-162 — Guide to Attribute-Based Access Control (ABAC);
  <https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-162.pdf>
- HashiCorp Sentinel — advisory / soft-mandatory / hard-mandatory enforcement
  levels; <https://developer.hashicorp.com/sentinel/docs/concepts/enforcement-levels>
- DMN (Decision Model and Notation) — decision tables for non-programmers (OMG);
  <https://www.omg.org/dmn/>

AI-agent governance context and the policy-as-prompt alternative:
- *Policy-as-Prompt: Turning AI Governance Rules into Guardrails for AI Agents*
  (arXiv 2509.23994); <https://arxiv.org/abs/2509.23994>
- *Agentic AI Safety Playbook 2025 — Guardrails, Permissions & Auditability*;
  <https://dextralabs.com/blog/agentic-ai-safety-playbook-guardrails-permissions-auditability/>
- Change risk scoring / blast radius (Port; LaunchDarkly);
  <https://docs.port.io/guides/all/calculate-blast-radius-with-ai/>
