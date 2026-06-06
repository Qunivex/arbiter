# Arbiter — Matching, Decision Speed & Enterprise Posture

> A focused follow-up to three questions, answered as a *design*, not a build-out.
> Each part ends with a short "what to actually do" so nothing here is
> over-engineered. Where a topic is already covered in depth, this doc points at
> the existing design rather than repeating it:
>
> - Matching internals & the canonicalization pipeline → `DESIGN_matching_and_performance.md` Part 1
> - Performance internals (compile/slice/cache/break-glass) → `DESIGN_matching_and_performance.md` Part 2
> - Policy language (signals/guards/packs) → `DESIGN_policy_language_v2.md`
> - Deployment pointer / shadow / explanations → `DESIGN_pointer_shadow_explanations.md`
>
> This doc sharpens the **regex decision**, gives the **lean version of the speed
> story**, and adds the part that has no home yet: **enterprise security
> comparison + scalability**.

---

## 0. The three answers in one line each

1. **Regex** is fine as a *narrow last-mile check on one already-normalized
   field*. It is the wrong thing to make decisions on. The synonym drift you
   described gets worse as agents get smarter — and the fix is not "better
   regex," it is **flipping the default to deny** on a **canonical capability**.
2. **Decision speed** today is bounded by *I/O around the rule loop*, not the
   loop itself — but "read every rule on every call" still hurts at scale and is
   trivially fixable. Compile once, hold in memory, slice by action, cache the
   verdict, and give incidents an explicit fast lane.
3. **Enterprise security**: Arbiter already sits at the right control point (the
   *action*, not the model), which is exactly where OPA/Cedar/Cerbos don't reach
   for agents. The gaps that block an enterprise sale are **agent identity,
   tamper-evident audit, and SIEM export** — all small. **Scalability** is
   already good by construction (stateless decision path); the only real
   bottleneck is the audit write, which is already async.

---

# Part 1 — Is regex a good thing?

## 1.1 The short, honest answer

Regex matches **characters**, not **meaning**. That single fact produces the two
failures you intuited, and they pull in opposite directions:

- **False negatives — the synonym problem.** A rule keyed on `delete` does not
  fire on *remove, purge, wipe, erase, drop, truncate*, or an obfuscated
  `'DR'||'OP'`. As models get more capable they paraphrase freely and reach for
  whichever verb the underlying tool actually exposes, so a blocklist is
  permanently "one synonym behind." This is the exact scenario you raised: a
  policy that says "don't delete" and an agent that says "let me *remove* it."
- **False positives — the over-fire problem.** `\bdelete\b` also matches
  `SELECT 'delete' AS label` or a log line that merely contains the word.
  Over-broad patterns block legitimate work, and an attacker can *weaponize*
  that: deliberately trip the filter to cause a denial-of-service (the
  "safeguard is a double-edged sword" result).

These are not bugs in a particular pattern. They are inherent to deciding intent
from surface text. Two facts make it formal: regex literally cannot parse nested
structure (balanced parentheses are context-free, beyond regular languages), and
SQL/OS keywords overlap with ordinary English, so the word alone never settles
intent — you need the surrounding structure. Industry security guidance is
converging on the same conclusion: keyword blocklists are easy for attackers to
bypass, and semantic/structural checks are needed instead
([SentinelOne MCP security](https://www.sentinelone.com/cybersecurity-101/cybersecurity/mcp-security/),
["Why Regex Can't Save Your Database"](https://sheebanw.medium.com/why-regex-cant-save-your-database-i-built-an-ast-based-sql-guard-for-ai-agents-89e1818227b9)).

So: **regex stays in the toolbox, demoted to a last-mile check. It must not be
the primary matcher.** That is already the position in
`DESIGN_matching_and_performance.md`; the point worth driving home is *why the
demotion alone isn't enough* — you also have to change the default.

## 1.2 The real fix is the default, not the pattern

The synonym problem **disappears under default-deny.** If the policy enumerates
what the agent *may* do (an allowlist of canonical capabilities) and denies
everything else, then *remove / purge / wipe* never need to be anticipated —
anything that isn't on the allowlist is denied by construction. Blocklists are
reactive ("always one synonym behind"); allowlists are default-deny and shrink
the attack surface to a closed set
([Zluri, allowlist vs blocklist](https://www.zluri.com/blog/allowlisting-vs-blocklisting)).

This is also the consensus prompt-injection defense: don't trust the model to
police itself; constrain it deterministically from the outside to a set of
pre-approved actions, so even a fully jailbroken agent can only pick from safe
options ([OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/),
[Design Patterns for Securing LLM Agents, arXiv 2506.08837](https://arxiv.org/html/2506.08837)).

Arbiter already fails closed (no matching rule → DENY). The design move is to
make that the **center of how policies are authored**, not a fallback:

```
match a CANONICAL CAPABILITY, never a verb:
   {delete, remove, purge, wipe, erase, drop, truncate, rm} → capability data.destroy
author "allow these capabilities under these conditions";
treat DENY rules as narrow exceptions inside an already-restricted set.
```

Adding a newly observed synonym becomes a **one-line change to one shared map**,
shipped to every tenant — not a regex edit in each customer's YAML. (This is the
`capability` condition + canonicalization stage already specified in the
matching doc and demonstrated in `prototype/matching_and_perf.py`.)

## 1.3 A decision rule for when regex is acceptable

To keep this from being hand-wavy, here is the rule the codebase should follow.
Use the `matches` operator **only** when all three hold:

1. It runs on a **single field that is already normalized/typed** (e.g. one
   parameter known to be a string), *after* L1 allowlist + L3 canonicalization.
2. It is checking a **well-anchored, structural shape**, not a concept — e.g.
   "does this look like an AWS key / credit-card number," where the shape is the
   thing. ("Does the agent *intend* something destructive" is a concept; regex
   must not be asked that.)
3. A false match is **safe-by-direction** — it tightens (deny/redact), never
   loosens. Never use regex as the sole reason to *allow*.

Everything else routes through capability canonicalization (deterministic,
microseconds) — and for free-text SQL, through an **AST classifier** that keys
on node type (`DropStatement`, `DeleteStatement`) rather than text, catching
`'DR'||'OP'` and nested forms regex can't, and failing closed when a statement
won't parse.

## 1.4 What about an LLM / embeddings deciding intent?

Tempting, because it would "understand" synonyms natively. **Keep it out of the
enforcement path.** An LLM judge adds seconds against an interactive budget of
~200 ms, is non-deterministic (same input, different verdict — un-auditable),
and inherits the model's own weaknesses while turning false positives into a DoS
vector. Correct role: run an embedding/LLM classifier **asynchronously, off the
hot path** to flag "this canonicalized to `data.read` but smells like
`data.destroy`" for human review and to **auto-suggest new synonyms for the
shared map.** The model *improves the deterministic layer over time; it never is
the deterministic layer.*

### What to actually do (Part 1)

Nothing new to build beyond the matching doc. Concretely: (a) make default-deny
+ `capability` the documented authoring default; (b) add the three-point rule
above to the policy-authoring guide and to the linter (warn when `matches` is
used on a non-normalized field or as an `ALLOW` reason); (c) keep the synonym
map and SQL AST classifier as shared, versioned packs. That is the whole design.

---

# Part 2 — Make the decision fast (and hit the 10-minute RTO)

## 2.1 First, locate the real cost honestly

The instinct that "the agent reads every policy action on every request, and
that's slow" is *half* right. For a single tool call against dozens of rules, the
linear scan is **microseconds**. What a customer actually feels is the **I/O
around the loop**:

| Stage | Typical cost | Is it the loop? |
|---|---|---|
| Proxy → PDP network hop | ~1–10 ms | no |
| **Load active policy (DB read per call)** | **the classic killer** | no — it's the read |
| Rule scan ("read every rule") | µs – low ms | yes, but tiny |
| Signal/context enrichment (v2) | 0 – *seconds* | no — external lookups |
| Audit write | ~0 (already async) | no |

So "read every rule" is rarely where the milliseconds go *today*. But it becomes
real in two cases you care about: **large/shared rule sets** (hundreds of rules),
and the **incident scenario** where every saved millisecond and every avoided
external lookup counts against an RTO. Both are fixable cheaply.

## 2.2 The lean fix set (impact order)

This is the minimal version of `DESIGN_matching_and_performance.md` Part 2 — the
four moves that matter, nothing more.

1. **Compile once, hold in memory, never read DB on the hot path.** Parse YAML →
   compiled object at *upload/activate*, keep it in process memory plus the
   shared cache; evaluate locally. This is the embeddable/local-PDP pattern that
   takes decisions from tens of ms to sub-ms by removing the network + DB
   round-trip ([Cerbos, embeddable PDPs](https://www.cerbos.dev/news/rise-of-embeddable-pdps-in-architectures),
   [OWASP Microservices Security](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html)).
   Arbiter already has a Redis cache with a 30 s TTL in `PolicyService`; the
   change is to compile on activate and key the cache by policy **etag** so a new
   activation invalidates instantly (already specified in the pointer doc).
2. **Slice by action — stop scanning irrelevant rules.** Compile the flat rule
   list into a **map keyed by the action(s) each rule can match**, plus a small
   always-check list for action-agnostic rules. At decision time, evaluate only
   the slice for `ctx.action`. This is exactly Cedar's *policy slicing* and OPA's
   *rule indexing* — sound (same result as scanning all) and sub-ms with
   hundreds of policies. This is the direct, correct answer to "it reads every
   policy." (RETE / condition-sharing networks only become worth it past several
   hundred rules — **don't build that yet**.)
3. **Cache the verdict for repeated identical calls.** Agents loop; the same
   `(tenant, agent, canonical-action, canonical-params, policy-etag)` recurs.
   Cache the verdict on that tuple with a short TTL; include the policy etag so
   activation auto-invalidates. Only cache verdicts that don't depend on volatile
   signals (don't cache a decision gated on live CPU).
4. **Break-glass incident mode — the actual answer to the 10-min RTO.** Convert
   "policy overhead vs. RTO" from a tradeoff into a *mode*. An operator opens a
   tenant-scoped **incident token** (e.g. 30-min TTL, reason required). While
   active, matching agents/actions evaluate against a tiny **pre-compiled
   incident slice** that (a) skips expensive non-safety signals and (b)
   auto-approves the pre-declared "safe during an incident" set — while **still
   hard-denying the inviolable set** (destroy data, disable WAF, touch PCI).
   Every break-glass decision is flagged; the token auto-expires into a
   post-incident review. This is standard practice
   ([Cerbos break-glass](https://www.cerbos.dev/blog/break-glass-procedures)) and
   it's the feature that actually sells the RTO story: *hit your RTO without
   turning governance off.*

## 2.3 Why this is enough

Canonicalization (Part 1) and speed (Part 2) are the same move seen twice: a
canonical capability is both the thing you **match accurately** and the **stable
cache/slice key**. Raw SQL strings vary infinitely and never cache;
`capability: data.destroy` caches and slices cleanly. After these four moves the
steady-state decision is sub-millisecond to low-ms, and incidents get an explicit
audited fast lane. No new infrastructure is required for any of it.

### What to actually do (Part 2)

Implement in this order, each independently shippable: **compile-on-activate +
in-memory eval → action slice map → decision cache (etag-keyed) → break-glass
mode.** Skip RETE, skip per-rule sharding, skip anything fancier until a real
customer crosses hundreds of rules or millions of rps.

---

# Part 3 — Enterprise security & scalability

This is the part with no existing home. Two questions: **how does Arbiter's
security compare at an enterprise bar, and will it scale?**

## 3.1 Why Arbiter is at the *right* layer (the thing generic engines miss)

The agentic threat that justifies the product is the **"lethal trifecta"**: when
an agent simultaneously has access to private data, exposure to untrusted
content, and a way to communicate externally, a single poisoned input can make it
exfiltrate data or take a destructive action — with no traditional code
vulnerability involved ([Simon Willison, The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)).
MCP makes this concrete: a 2025 study of 1,899 open-source MCP servers found
**5.5% exhibited tool-poisoning vulnerabilities** (altered tool descriptions,
injected responses, redirected data flows)
([TrueFoundry, MCP tool poisoning](https://www.truefoundry.com/blog/blog-mcp-tool-poisoning-gateway-defense)),
and 2025 saw real incidents (Asana cross-tenant contamination; CVE-2025-49596 on
MCP Inspector).

Prompt-injection filters and model-security tools watch *text*; they cannot stop
the resulting `delete_user(id=42)` tool call. Arbiter gates the **action**, which
is the one place the blast radius is actually contained. That is the enterprise
story: **deterministic action authorization at the MCP boundary.** Keep it.

## 3.2 Comparison at the enterprise bar

| Capability | OPA | Cedar / AWS Verified Permissions | Cerbos | **Arbiter today** | Gap to close |
|---|---|---|---|---|---|
| Agent-action gating (MCP-native) | ✗ (generic authz) | ✗ | partial (AI-positioned) | **✓** | — |
| Human-in-the-loop approval | ✗ | ✗ | ✗ | **✓** | — |
| Fail-closed default | ✓ | ✓ | ✓ | **✓** | — |
| Multi-tenant isolation | manual | ✓ | ✓ | **✓** | — |
| **Agent identity** | external | external (entities) | external | **API key only** | **real workload identity** |
| **Tamper-evident audit** | decision logs | CloudTrail-backed | audit sink | **plain Postgres rows** | **hash-chain / signing** |
| **SIEM / warehouse export** | ✓ (decision logs) | ✓ (AWS-native) | ✓ | **✗** | **export sink** |
| Transport auth proxy↔PDP | mTLS-capable | AWS IAM | mTLS-capable | **bearer key** | **mTLS** |
| Stateless horizontal scale | ✓ | ✓ (managed) | ✓ | **✓** | — |

Read this honestly: Arbiter **wins the things that are about agents** (action
gating, approvals, MCP-native) and **trails on the generic enterprise-hardening
checkboxes** that mature authz products inherited years ago. None of the gaps are
deep; they're the difference between a great demo and passing a security review.

## 3.3 Security suggestions — prioritized, deliberately small

Three close the sale; two are agent-specific differentiators. Do the first three
first.

**S1 — Tamper-evident audit (do this first; it's the cheapest big win).**
Today `decisions` is mutable Postgres rows. Make the log **append-only and
hash-chained**: each row stores `prev_hash` and `hash = H(prev_hash ‖ row)`, so
any edit or deletion breaks the chain and is detectable. Optionally sign each
decision (or a periodic Merkle root) with a tenant key. This is the exact control
the **EU AI Act Article 12** record-keeping mandate points at — automatic,
lifetime, tamper-evident logs for high-risk AI, with full high-risk obligations
applicable **August 2, 2026** ([artificialintelligenceact.eu Art. 12](https://artificialintelligenceact.eu/article/12/),
[ISMS.online Art. 12](https://www.isms.online/iso-42001/eu-ai-act/article-12/)) —
and it's what SOC 2 / HIPAA auditors want. Implementation is one `prev_hash`
column + a hash on write; no new service.

**S2 — Real agent identity (replace "the API key is the identity").**
A bare `ak_…` answers "which key" but not "which agent, owned by which team,
acting for which user." The standards to adopt already exist and need no
proprietary extension: **workload identity (SPIFFE/SPIRE or signed JWT/OIDC)** to
attest the agent, and **OAuth token-exchange (RFC 8693)** so an orchestrator's
token is swapped for a narrower, scoped sub-token per subagent — least privilege
by construction ([Riptides, SPIFFE meets OAuth2](https://riptides.io/blog-post/spiffe-meets-oauth2-current-landscape-for-secure-workload-identity-in-the-agentic-ai-era/),
[Permit.io, agent identity](https://www.permit.io/blog/agent-identity-security)).
This matters now because **non-human identities outnumber humans ~144:1 and two
thirds of enterprises have had a breach via a compromised NHI**
([The Hacker News, NHI crisis](https://thehackernews.com/expert-insights/2026/05/the-non-human-identity-crisis-why-your.html),
[Oasis Security](https://www.oasis.security/blog/identity-security-2025-ai-agents)).
Minimal version: accept a signed agent JWT alongside the API key, record
`agent_identity` + `owner_team` on every decision. Full SPIFFE/mTLS can come
later.

**S3 — SIEM / warehouse export.** Security teams will not adopt a control whose
records live only in your Postgres. Stream the decision log to Splunk / Datadog /
S3-Parquet (a simple async sink off the same batched writer that already exists).
This is table-stakes for enterprise and is a day-or-two add, not a project.

**S4 — mTLS between proxy and PDP.** Mutual TLS (or SPIFFE SVIDs) so a leaked
bearer token can't impersonate the proxy. Small, big checkbox.

**S5 — Egress / PII guard on tool args (the differentiator that closes the
trifecta).** When the upstream tool can reach the network (`http_request`) or
carry data out, gate the destination against a tenant allow-list and scan
`params.*` for secrets/PII (deterministic shape checks — see Part 1.3 — verdict
DENY or TRANSFORM-to-redact). This directly removes the *exfiltration vector* leg
of the lethal trifecta, which is precisely what model-layer tools can't do.

Everything else (anomaly detection, step-up approvals, bidirectional response
inspection) is real but **later** — don't build it for this round.

## 3.4 Scalability — already good by construction; protect that

The decision path is the thing that must scale, and after Part 2 it is **fully
stateless and in-memory**: no synchronous DB read, no external call on the common
path. That is the same architecture that lets Cerbos/OPA run **thousands of
checks/sec per instance at sub-ms latency and scale horizontally behind a load
balancer because no instance holds unique state**
([Cerbos, low latency](https://www.cerbos.dev/blog/low-latency-in-authorization),
[Cerbos vs OPA](https://www.cerbos.dev/blog/cerbos-vs-opa)). Arbiter inherits
this for free as long as the decision path stays side-effect-free.

The scaling design, kept minimal:

- **Decision plane scales out, not up.** PDP instances are identical and
  stateless; add replicas behind the LB. Policy lives in process memory
  (refreshed on etag change), so more replicas ≠ more DB load.
- **Redis is a shared cache, never a dependency.** Cache miss falls back to the
  in-memory compiled policy; Redis down ≠ PDP down.
- **The only real write bottleneck is audit — and it's already async/batched.**
  At very high rps the batched writer is the thing to watch; the relief valve is
  to point the same writer at an append-only/columnar sink (S3-Parquet) or a
  queue, separating the write-heavy audit plane from the read-light decision
  plane. Postgres stays the system of record; it is not on the hot path.
- **Multi-tenant fairness.** Per-tenant rate/spend limits (already on the
  roadmap) double as a noisy-neighbor guard, so one runaway agent loop can't
  starve the shared decision plane.
- **What NOT to do yet:** no sharding, no custom storage engine, no global
  consensus. The stateless-replica + in-memory-policy + async-audit shape carries
  you to very high throughput before any of that is warranted.

### What to actually do (Part 3)

Ship **S1 (hash-chain audit) → S2 (signed agent identity, minimal) → S3 (SIEM
export)** in that order — these three turn "good demo" into "passes a security
review" and map straight onto EU AI Act / SOC 2 expectations. Add **S4 (mTLS)**
and **S5 (egress/PII guard)** next. Leave the scalability architecture as-is
(stateless decision plane + async audit); just make sure the Part 2 changes keep
the decision path free of synchronous I/O, and move audit to a queue/columnar
sink only when write volume actually demands it.

---

# Part 4 — The whole thing on one page

| # | Move | Effort | Why |
|---|---|---|---|
| 1 | Default-deny + `capability` as the authoring default; regex demoted by the 3-point rule | low | Kills the synonym problem at the root, not one pattern at a time |
| 2 | Compile-on-activate + in-memory eval; action **slice map**; etag-keyed **decision cache** | low–med | Removes per-call DB I/O and the "scan every rule" cost |
| 3 | **Break-glass incident mode** | low | The real answer to a 10-min RTO without disabling governance |
| 4 | **Hash-chain / signed audit** | low | EU AI Act Art. 12 + SOC 2; cheapest enterprise unlock |
| 5 | **Signed agent identity** (JWT/OIDC now, SPIFFE later) | med | "Who is agent X, owned by whom" — the NHI gap |
| 6 | **SIEM/warehouse export** | low | Security teams won't trust a control siloed in your DB |
| 7 | mTLS proxy↔PDP; egress/PII guard on tool args | med | Hardening + closes the exfiltration leg of the lethal trifecta |

Keep enforcement **deterministic and analyzable**; use models only **off the hot
path** to improve the rules. Scale by **adding stateless replicas**, not by
adding machinery. That combination — fast, deterministic, auditable, and
agent-shaped — is the quadrant the generic policy engines and the model-layer
guardrails both miss.

---

# Sources

Matching / regex / agent guardrails:
- OWASP LLM01:2025 Prompt Injection — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/>
- Design Patterns for Securing LLM Agents (arXiv 2506.08837) — <https://arxiv.org/html/2506.08837>
- Allowlist vs blocklist (Zluri) — <https://www.zluri.com/blog/allowlisting-vs-blocklisting>
- Why Regex Can't Save Your Database (AST-based SQL guard) — <https://sheebanw.medium.com/why-regex-cant-save-your-database-i-built-an-ast-based-sql-guard-for-ai-agents-89e1818227b9>
- MCP security guide (SentinelOne) — <https://www.sentinelone.com/cybersecurity-101/cybersecurity/mcp-security/>

Decision speed / scaling architecture:
- The Rise of Embeddable PDPs (Cerbos) — <https://www.cerbos.dev/news/rise-of-embeddable-pdps-in-architectures>
- Why low latency matters in authorization (Cerbos) — <https://www.cerbos.dev/blog/low-latency-in-authorization>
- Cerbos vs OPA (stateless, horizontal scale) — <https://www.cerbos.dev/blog/cerbos-vs-opa>
- OWASP Microservices Security Cheat Sheet (embedded PDP, in-memory) — <https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html>
- Break-glass procedures (Cerbos) — <https://www.cerbos.dev/blog/break-glass-procedures>
- Cedar policy slicing — <https://docs.cedarpolicy.com/auth/authorization.html>
- OPA policy performance / rule indexing — <https://www.openpolicyagent.org/docs/policy-performance>

Enterprise security / agent identity / compliance:
- The lethal trifecta for AI agents (Simon Willison) — <https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/>
- MCP tool poisoning / gateway defense (TrueFoundry) — <https://www.truefoundry.com/blog/blog-mcp-tool-poisoning-gateway-defense>
- The Non-Human Identity Crisis (The Hacker News) — <https://thehackernews.com/expert-insights/2026/05/the-non-human-identity-crisis-why-your.html>
- Identity Security 2025: AI Agents & NHIs (Oasis Security) — <https://www.oasis.security/blog/identity-security-2025-ai-agents>
- SPIFFE meets OAuth2 for agentic AI (Riptides) — <https://riptides.io/blog-post/spiffe-meets-oauth2-current-landscape-for-secure-workload-identity-in-the-agentic-ai-era/>
- Agent identity security (Permit.io) — <https://www.permit.io/blog/agent-identity-security>
- EU AI Act Article 12 (record-keeping) — <https://artificialintelligenceact.eu/article/12/>
- Is your AI logging Article 12-ready? (ISMS.online) — <https://www.isms.online/iso-42001/eu-ai-act/article-12/>
