# Arbiter — Matching Semantics & Decision Performance

> Two questions, one document:
>
> 1. **Is regex the right way to match policy?** Agents paraphrase. A rule that
>    blocks `delete` should also catch "remove," "purge," "wipe," `DROP`,
>    `TRUNCATE`. Regex misses synonyms (false negatives) and over-fires on
>    innocent text (false positives).
> 2. **Why is a decision slow, and how do we hit a 10-minute RTO?** Today every
>    request linearly scans every rule. Under an incident, that overhead is the
>    last thing an on-call wants.
>
> Both have the same root cause and the same fix shape: **stop matching on raw
> strings; match on a normalized, typed representation of the action — then index
> and cache that representation.** Canonicalization makes matching both *more
> accurate* (Part 1) and *more cacheable/indexable* (Part 2).

---

# Part 1 — Matching: regex is a thin last layer, not the foundation

## 1.1 The real problem isn't regex syntax — it's the layer it runs on

Your instinct is right, but it's worth being precise about *why*, because it
changes the fix.

Regex operates on **surface text**. It has no idea what the text *means*. That
produces two failure modes, and they pull in opposite directions:

- **False negatives (the synonym problem you raised).** A rule keyed on
  `\bdelete\b` does not fire on "remove," "purge," "wipe," `DROP`, `TRUNCATE`, or
  `EXECUTE('DEL' || 'ETE …')`. As agents get more capable they paraphrase and
  reach for whichever verb the underlying tool actually exposes. The blocklist
  is always one synonym behind.
- **False positives.** `\bdelete\b` also fires on `SELECT 'delete' AS label` or a
  log line that merely contains the word. Over-broad patterns block legitimate
  work — and an attacker can *weaponize* that to cause denial-of-service by
  deliberately tripping the filter ([ACM 2025, "LLM Safeguard is a Double-Edged
  Sword"](https://dl.acm.org/doi/10.1145/3733800.3763264)).

These aren't bugs in a particular regex — they are inherent to matching meaning
by pattern-matching characters. Two structural facts make this formal:

- Regex literally **cannot** parse nested structure: balanced parentheses are a
  context-free language, beyond regular languages. So any sufficiently nested SQL
  / JSON / expression defeats it by construction
  ([Snyk](https://snyk.io/articles/sast-sql-injection/),
  ["Why Regex Can't Save Your Database"](https://sheebanw.medium.com/why-regex-cant-save-your-database-i-built-an-ast-based-sql-guard-for-ai-agents-89e1818227b9)).
- OS/SQL keywords **overlap with ordinary English**, so intent can't be decided
  from the word alone — you need the surrounding structure
  ([SC Media, "Rethinking Regex"](https://www.scworld.com/resource/rethinking-regex-smarter-detection-for-a-modern-threat-landscape)).

**Conclusion:** regex stays in the toolbox, but only as a cheap *last* check on a
single already-normalized field. It must not be the primary matching mechanism.

## 1.2 The fix is four layers, in priority order

Defense-in-depth, cheapest and most reliable first. Regex is layer 4.

```
┌────────────────────────────────────────────────────────────────────┐
│ L1  ALLOWLIST / CAPABILITY MODEL   default-deny on a closed verb set │  ← structural
│ L2  TYPED, CONSTRAINED INPUTS      enums + schema, not free strings  │  ← structural
│ L3  CANONICALIZATION               synonyms→capability; SQL→AST class │  ← semantic, deterministic
│ L4  REGEX / STRING CHECK           last-mile on one normalized field  │  ← surface
│ ── optional ──                                                        │
│ L5  EMBEDDING / LLM INTENT (ADVISORY ONLY, never the enforcer)        │  ← probabilistic
└────────────────────────────────────────────────────────────────────┘
```

### L1 — Allowlist + capability model (the actual answer to synonyms)

This is the single most important point in this document.

The synonym problem **disappears under default-deny.** If the policy enumerates
what the agent *may* do and denies everything else, then "remove," "purge,"
"wipe" don't need to be anticipated — anything not on the allowlist is denied by
construction. Blocklists are reactive and "always one synonym behind";
allowlists are "default-deny" and dramatically shrink the attack surface
([Zluri](https://www.zluri.com/blog/allowlisting-vs-blocklisting),
[StrongDM PoLP](https://www.strongdm.com/blog/principle-of-least-privilege)).

This is also the consensus prompt-injection defense: **don't rely on the model to
police itself; constrain it deterministically from outside** to a set of
pre-approved actions (the "Action-Selector" pattern), so even a fully
jailbroken agent can only pick from safe options
([Anthropic](https://www.anthropic.com/research/mitigating-prompt-injection),
[OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/),
[arXiv 2506.08837](https://arxiv.org/html/2506.08837)).

Arbiter already fails closed (no matching rule → DENY). The shift is to make
that *the design center*, not the fallback: author policies as "allow these
capabilities under these conditions," and treat DENY rules as narrow exceptions
within an already-restricted set.

### L2 — Typed, constrained inputs (shrink what the agent can even say)

The agent shouldn't hand us `sql: "DELETE FROM ..."` as free text when the
action is really "delete rows." MCP tools are defined with JSON Schema and can
constrain parameters to **enums** and typed fields rather than free-form strings,
which "constrains what an agent can express and reduces ambiguity"
([modelcontextprotocol.io](https://modelcontextprotocol.io/docs/concepts/tools),
[Anthropic, MCP tools](https://www.anthropic.com/engineering/mcp-tools)).

Where we control the tool surface, prefer `delete_rows(table, older_than_days)`
over `run_sql(string)`. A structured action has nothing to paraphrase — there is
no synonym for an enum value.

### L3 — Canonicalization (where paraphrase actually gets solved)

When free text is unavoidable (a generic `run_db_query`, an HTTP body),
normalize it to a **canonical capability** *before* any rule runs:

- **Synonym → capability map.** A small, owned, versioned table folds
  `{delete, remove, purge, wipe, erase, drop, truncate}` → capability
  `data.destroy`. Policies match the *capability*, never the verb. Adding a newly
  observed synonym is a one-line data change shipped to every customer — not a
  per-customer regex edit.
- **SQL → AST classification.** Parse the statement and classify by node type
  (`DropStatement`, `DeleteStatement`, `TruncateStatement`). This "understands the
  shape of the query, not just the text," catching `'DR'||'OP'`, `S3LECT`
  obfuscation, and nested forms regex can't
  ([Snyk](https://snyk.io/articles/sast-sql-injection/),
  ["Why Regex Can't Save Your Database"](https://sheebanw.medium.com/why-regex-cant-save-your-database-i-built-an-ast-based-sql-guard-for-ai-agents-89e1818227b9)).
  When a statement won't parse, classify it `unparseable` and **fail closed**.

Canonicalization is deterministic and fast (microseconds), so it's safe on the
hot path — unlike L5.

### L4 — Regex / string check (demoted, not deleted)

Still useful for narrow, well-anchored last-mile checks on a *single normalized
field* (e.g. detecting an AWS key shape in one parameter). It runs after L1–L3
have already constrained and normalized the input, so its blast radius for
false-positives/negatives is small.

### L5 — Embedding / LLM intent (advisory only, never the enforcer)

Tempting for "did the agent *mean* something destructive," but it must **not**
gate execution:

- **Latency.** An LLM judge adds seconds; interactive budgets are ~200ms
  ([Datadog](https://www.datadoghq.com/blog/llm-guardrails-best-practices/)).
  Even embeddings are ~100ms vs ~500–2000ms for an LLM call
  ([Truto](https://truto.one/blog/how-to-implement-semantic-routing-for-ai-agents-to-select-api-endpoints/)).
- **Non-determinism.** Same input, different verdict — unacceptable for an
  enforcement decision and impossible to audit/repro
  ([Datadog](https://www.datadoghq.com/blog/llm-guardrails-best-practices/)).
- **Self-defeating.** Using a model to police a model inherits the model's own
  weaknesses, and false positives become a DoS vector
  ([ACM 2025](https://dl.acm.org/doi/10.1145/3733800.3763264)).

**Correct role:** run an embedding classifier *asynchronously, off the hot path*
to (a) flag "this canonicalized to `data.read`, but it semantically smells like
`data.destroy`" for human review, and (b) **auto-suggest new synonyms for the L3
map**. The model improves the deterministic layer over time; it never *is* the
deterministic layer. This is the standard "fast deterministic checks first,
escalate to heavy checks only when needed" pattern
([BudEcosystem survey](https://blog.budecosystem.com/a-survey-on-llm-guardrails-methods-best-practices-and-optimisations/)).

## 1.3 What this changes in Arbiter

- A new **`capability`** field on conditions: `{ capability: data.destroy }`
  matches regardless of which verb/synonym/SQL form produced it.
- A **canonicalization stage** in the pipeline *before* evaluation populates
  `ctx.capability`, `ctx.sql_class`, etc. (a PIP-style enrichment).
- The shipped **synonym map** and **SQL classifier** are owned, versioned, and
  shared across tenants (the same library/“pack” distribution model as v2).
- Regex remains available via the existing `matches` op, now explicitly a
  last-mile tool, not the recommended default.

---

# Part 2 — Performance: compile, slice, cache, and a break-glass fast path

## 2.1 Where the time actually goes

Be precise about the budget. Today `evaluate_policy()` does a **linear scan**:
every request walks rules top-to-bottom until first match. But for a single tool
call against ~dozens of rules, that scan is **microseconds**. The latency a
customer feels is almost never the rule loop — it's the **I/O and enrichment
around it**:

| Stage | Typical cost | Notes |
|---|---|---|
| Network proxy → PDP | ~1–10 ms | round trip; dominates if remote |
| Load active policy bundle | DB hit unless cached | per-request DB read is the classic killer |
| **Rule scan (the part you suspected)** | **µs–low ms** | linear, but tiny N |
| Signal/context enrichment (v2) | **0–seconds** | a `blast_radius` or incident lookup can call another system — this is the real variable cost |
| Audit write | ~0 (already async) | already off hot path |

So the optimization order is: **(1) kill per-request I/O, (2) make enrichment
lazy, (3) index the scan, (4) cache whole decisions, (5) give incidents a
fast path.** Indexing the scan matters at scale and for analyzability, but it's
not where the first milliseconds come from — say so honestly.

## 2.2 The five techniques (in impact order)

### T1 — Compile + cache the policy in memory; never read DB on the hot path

Load and parse each bundle **once** at activation, keep the compiled form in
process memory (and a shared cache), and evaluate locally. This is the
**local/sidecar PDP** pattern: co-locating evaluation removes the network +
DB round-trip and yields sub-millisecond decisions versus tens of ms for a
remote call ([Aserto](https://www.aserto.com/blog/authorization-latency-optimize-performance),
[Oso](https://www.osohq.com/post/authorization-latency-local-pdp),
[Styra](https://styra.com/blog/authorization-microservices-latency/)). For
Arbiter: parse YAML → compiled object at upload/activate, not per `/v1/decide`.

### T2 — Lazy, tiered signal evaluation (don't compute what you don't need)

v2 signals can be expensive (an incident-severity or blast-radius lookup may hit
another service). Two rules:

1. **Evaluate signals lazily, memoized per request** — only when a condition
   actually references them, and at most once each.
2. **Order conditions cheap-first.** Check the free, local facts (`action`,
   `params.*`, capability) before any signal that costs I/O; first failing
   condition short-circuits the rule. This is the same "cheap checks first,
   escalate only when needed" principle as the matching layers.

This is usually the **largest real latency win** once T1 removes the DB hit,
because it turns "always pay for every signal" into "pay only for the signals on
the path to the verdict."

### T3 — Index/slice rules by action (stop scanning irrelevant rules)

Instead of one flat list, compile rules into a **map keyed by the action(s) they
can match**, plus a small always-check list for action-agnostic rules. At
decision time, pull only the slice for `ctx.action`. This is exactly Cedar's
**policy slicing** — "quickly slice the full policy set to evaluate only those
relevant," sound (same result as evaluating all), <1 ms with hundreds of
policies ([Cedar](https://docs.cedarpolicy.com/auth/authorization.html)) — and
OPA's **rule indexing** ([OPA perf](https://www.openpolicyagent.org/docs/policy-performance)).
For very large/shared rule sets where many rules share conditions, a **RETE**
network makes matching nearly independent of rule count by sharing condition
nodes ([Wikipedia](https://en.wikipedia.org/wiki/Rete_algorithm),
[Drools](https://docs.drools.org/latest/drools-docs/html_single/index.html)) —
but that's only worth it past hundreds of rules.

### T4 — Decision cache for repeated identical calls

Agents loop; the same `(tenant, agent, action, canonical-params, policy-version)`
recurs. Cache the verdict keyed on that tuple with a short **TTL**, and include
**policy version** in the key so activating a new policy auto-invalidates
([Cerbos](https://www.cerbos.dev/blog/caching-authorization-decisions)).
Caution: only cache decisions that don't depend on volatile signals (e.g. don't
cache a verdict gated on live CPU), or scope the TTL to the signal's freshness.

### T5 — Break-glass fast path (the answer to the 10-min RTO)

This is the direct fix for the incident scenario. A **break-glass** mode lets a
named human bypass the slow parts of the control under a declared emergency,
*time-boxed and heavily audited* — standard practice
([StrongDM](https://www.strongdm.com/blog/break-glass-access),
[Cerbos](https://www.cerbos.dev/blog/break-glass-procedures)). In Arbiter:

- An operator opens an **incident token** (tenant-scoped, e.g. 30-min TTL,
  reason required).
- While active, matching agents/actions evaluate against a **pre-compiled
  incident policy slice** that (a) skips expensive non-safety signals and
  (b) auto-approves the pre-declared "safe to do during an incident" set, while
  **still hard-denying** the never-allowed set (destroy data, disable WAF,
  touch PCI).
- Every break-glass decision is flagged in the audit log; the token auto-expires
  and triggers a **post-incident review**.

This converts "policy overhead vs RTO" from a tradeoff into a *mode*: normal mode
optimizes for control, incident mode optimizes for speed **without** discarding
the small set of inviolable denials. The point of break-glass is exactly to keep
emergencies from being blocked while preserving accountability.

## 2.3 Target budget after changes

| | Today (worst case) | After T1–T4 | Incident (T5) |
|---|---|---|---|
| DB read per call | yes | **none** (in-mem) | none |
| Expensive signals | always | **only if referenced** | skipped unless safety-critical |
| Rule work | scan all | **slice by action** | tiny incident slice |
| Repeat calls | full eval | **cache hit** | cache hit |
| Typical decision | ms–tens of ms | **sub-ms–low-ms** | sub-ms |

The RTO worry is addressed twice over: steady-state gets sub-millisecond via
T1–T4, and genuine emergencies get an explicit, audited fast lane via T5.

---

# Part 3 — How the two halves reinforce each other

Canonicalization (Part 1, L3) is also a **performance enabler** (Part 2):

- A canonical capability is a **stable cache key** (T4). Raw SQL strings vary
  infinitely and never cache; `capability: data.destroy` caches cleanly.
- A canonical action is what you **index/slice on** (T3).
- Typed/enum inputs (L2) make both the matcher and the cache simpler and faster.

So the same move — *normalize the action before you match it* — is what makes
matching accurate **and** makes evaluation fast. That's the design throughline.

---

# Part 4 — Positioning / moat

- **Deterministic, analyzable enforcement + probabilistic *assist*.** Competitors
  reach for an LLM judge in the enforcement path and inherit its latency and
  non-determinism. Arbiter keeps enforcement deterministic (allowlist + canonical
  capabilities) and uses models only off-path to *improve the rules*. That's the
  trustworthy-and-fast quadrant compliance teams can sign off on.
- **A shared canonicalization library is a flywheel.** Every new synonym or SQL
  evasion observed in the field improves one owned map/classifier that ships to
  all tenants — the Kyverno/Sigma library dynamic, now for *intent* not just
  patterns. Hard for a single-tenant competitor to match.
- **Break-glass as a product feature, not a hack.** "Hit your RTO during an
  incident *without* turning governance off" is a concrete enterprise selling
  point that pure policy engines don't frame.

---

# Part 5 — Recommended sequencing

1. **Canonicalization stage + `capability` condition** (Part 1 L3 + L1 emphasis).
   Biggest accuracy win; also unlocks caching/slicing keys. Backward compatible.
2. **Compile-on-activate + in-memory eval** (T1). Biggest steady-state latency win.
3. **Lazy/tiered signals** (T2). Largest win once DB I/O is gone.
4. **Action-indexed slices** (T3) + **decision cache** (T4). Scale + repeat-call wins.
5. **Break-glass incident mode** (T5). Directly sells the RTO story.

Embedding/LLM intent (L5) stays an **async advisory** throughout — it never
enters the enforcement path.

---

# Sources

Matching / semantics:
- Snyk — SAST for SQL injection (AST vs regex): <https://snyk.io/articles/sast-sql-injection/>
- "Why Regex Can't Save Your Database — AST-based SQL guard for AI agents": <https://sheebanw.medium.com/why-regex-cant-save-your-database-i-built-an-ast-based-sql-guard-for-ai-agents-89e1818227b9>
- SC Media — Rethinking Regex: <https://www.scworld.com/resource/rethinking-regex-smarter-detection-for-a-modern-threat-landscape>
- Allowlist vs blocklist (Zluri): <https://www.zluri.com/blog/allowlisting-vs-blocklisting>
- Capability-based security (Wikipedia): <https://en.wikipedia.org/wiki/Capability-based_security>
- Principle of Least Privilege (StrongDM): <https://www.strongdm.com/blog/principle-of-least-privilege>
- Anthropic — Mitigating prompt injection: <https://www.anthropic.com/research/mitigating-prompt-injection>
- OWASP LLM01:2025 Prompt Injection: <https://genai.owasp.org/llmrisk/llm01-prompt-injection/>
- Design Patterns for Securing LLM Agents (arXiv 2506.08837): <https://arxiv.org/html/2506.08837>
- MCP tools / schemas: <https://modelcontextprotocol.io/docs/concepts/tools>, <https://www.anthropic.com/engineering/mcp-tools>
- LLM-as-judge latency/non-determinism (Datadog): <https://www.datadoghq.com/blog/llm-guardrails-best-practices/>
- Semantic routing latency (Truto): <https://truto.one/blog/how-to-implement-semantic-routing-for-ai-agents-to-select-api-endpoints/>
- Guardrail false-positive DoS (ACM 2025): <https://dl.acm.org/doi/10.1145/3733800.3763264>
- LLM guardrails survey (BudEcosystem): <https://blog.budecosystem.com/a-survey-on-llm-guardrails-methods-best-practices-and-optimisations/>

Performance:
- Cedar authorization / policy slicing: <https://docs.cedarpolicy.com/auth/authorization.html>
- OPA policy performance / rule indexing: <https://www.openpolicyagent.org/docs/policy-performance>
- OPA partial evaluation (Styra): <https://www.styra.com/blog/partial-evaluation-the-infinite-possibilities/>
- RETE algorithm (Wikipedia): <https://en.wikipedia.org/wiki/Rete_algorithm>
- Drools performance tuning: <https://docs.drools.org/latest/drools-docs/html_single/index.html>
- Authorization latency / local PDP (Aserto): <https://www.aserto.com/blog/authorization-latency-optimize-performance>
- Local PDP latency (Oso): <https://www.osohq.com/post/authorization-latency-local-pdp>
- Authorization microservices latency (Styra): <https://styra.com/blog/authorization-microservices-latency/>
- Caching authorization decisions (Cerbos): <https://www.cerbos.dev/blog/caching-authorization-decisions>
- Break-glass access (StrongDM): <https://www.strongdm.com/blog/break-glass-access>
- Break-glass procedures (Cerbos): <https://www.cerbos.dev/blog/break-glass-procedures>
