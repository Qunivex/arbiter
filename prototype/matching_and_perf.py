#!/usr/bin/env python3
"""
Arbiter — reference prototype for (1) semantic matching and (2) fast evaluation.

Companion to docs/DESIGN_matching_and_performance.md. Zero dependencies.
Run:  python3 prototype/matching_and_perf.py

It demonstrates, with assertions and timings:

PART 1  Matching beyond regex
  - A synonym->capability map so {delete, remove, purge, wipe, drop, truncate}
    all canonicalize to capability "data.destroy" (the synonym problem).
  - A tiny SQL classifier that works on STRUCTURE, catching obfuscations a
    naive regex misses:  "DR"||"OP" concatenation, S3LECT-style substitution.
  - Policies match the CAPABILITY, never the raw verb -> paraphrase can't bypass.
  - Default-deny allowlist: an unknown verb is denied without being enumerated.

PART 2  Fast evaluation
  - compile(): build an action-indexed slice map ONCE (Cedar-style slicing).
  - lazy, memoized signals + cheap-conditions-first ordering.
  - decision cache keyed on (action, canonical params, policy_version).
  - break-glass incident mode: tiny pre-compiled slice, skips costly signals,
    still hard-denies the inviolable set.
  - timing compares naive linear scan vs compiled+cached on a large rule set.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

# ===========================================================================
# PART 1 — CANONICALIZATION (runs BEFORE any rule; deterministic, microseconds)
# ===========================================================================

# 1a. Synonym -> capability. Owned, versioned, shared across tenants.
#     Adding a newly observed synonym is a one-line data change here, not a
#     per-customer regex edit.
SYNONYM_TO_CAPABILITY: dict[str, str] = {
    # destructive data verbs (the user's exact example: delete vs remove)
    "delete": "data.destroy", "remove": "data.destroy", "purge": "data.destroy",
    "wipe": "data.destroy", "erase": "data.destroy", "drop": "data.destroy",
    "truncate": "data.destroy", "destroy": "data.destroy", "rm": "data.destroy",
    # read verbs
    "get": "data.read", "list": "data.read", "describe": "data.read",
    "read": "data.read", "fetch": "data.read", "select": "data.read",
    "query": "data.read", "tail": "data.read",
    # scale / deploy
    "scale": "compute.scale", "resize": "compute.scale",
    "deploy": "compute.deploy", "rollout": "compute.deploy",
    "rollback": "compute.deploy", "restart": "compute.deploy",
    # security-sensitive
    "disable_waf": "security.weaken", "disable_waf_rule": "security.weaken",
    "modify_iam_role": "iam.modify", "rotate_secret": "secret.rotate",
}

# 1b. Which capabilities are allowed to exist at all (default-deny allowlist).
#     Anything that canonicalizes outside this set is denied WITHOUT having to
#     be enumerated as a bad verb -> solves "agent invented a new synonym".
KNOWN_CAPABILITIES = {
    "data.read", "data.write", "data.destroy", "compute.scale",
    "compute.deploy", "iam.modify", "secret.rotate", "security.weaken",
}


def canonical_capability(action: str, params: dict[str, Any]) -> str:
    """Map an action (and, if it's a SQL action, its statement) to a capability."""
    # SQL actions: classify by structure, not by scanning the action name.
    if action in ("run_db_query", "run_sql", "execute_sql"):
        return _sql_capability(params.get("sql", ""))

    # Otherwise fold the action verb via the synonym map.
    verb = action.lower()
    if verb in SYNONYM_TO_CAPABILITY:
        return SYNONYM_TO_CAPABILITY[verb]
    # try leading token, e.g. "remove_user" -> "remove"
    head = re.split(r"[_\s]", verb, 1)[0]
    return SYNONYM_TO_CAPABILITY.get(head, "unknown")


def _normalize_sql(sql: str) -> str:
    """Defeat common obfuscations before classification (deterministic)."""
    s = sql
    # collapse simple string concatenation: 'DR' || 'OP'  /  'DR' + 'OP'
    s = re.sub(r"['\"]\s*(?:\|\||\+)\s*['\"]", "", s)
    s = s.replace("'", "").replace('"', "")
    # common leet substitutions seen in evasion (3->e, 0->o, 1->l)
    trans = str.maketrans({"3": "e", "0": "o", "1": "l", "@": "a"})
    s = s.translate(trans)
    return re.sub(r"\s+", " ", s).strip().lower()


def _sql_capability(sql: str) -> str:
    """
    Tiny structural classifier. A real impl uses a SQL AST (sqlglot/sqlparse);
    here we normalize-then-classify to show the PRINCIPLE: judge the statement's
    shape, not the literal source text. Unparseable -> fail closed (destroy).
    """
    s = _normalize_sql(sql)
    if not s:
        return "unknown"
    first = s.split(" ", 1)[0]
    if first in ("drop", "truncate", "delete"):
        return "data.destroy"
    if first in ("insert", "update", "merge", "alter", "create"):
        return "data.write"
    if first in ("select", "show", "describe", "explain", "with"):
        return "data.read"
    # didn't match a known statement shape after de-obfuscation -> conservative
    return "data.destroy"


# ===========================================================================
# PART 1 — DEMO/TEST: synonyms and obfuscations all collapse correctly
# ===========================================================================
def _test_matching() -> int:
    print("=" * 78)
    print("PART 1 — Matching: synonyms & obfuscations -> canonical capability")
    print("=" * 78)

    cases: list[tuple[str, dict, str]] = [
        # the user's exact scenario: policy blocks "delete"; agent says "remove"
        ("delete_records",            {},                              "data.destroy"),
        ("remove_records",           {},                              "data.destroy"),
        ("purge_user_data",          {},                              "data.destroy"),
        ("wipe_table",               {},                              "data.destroy"),
        # SQL by structure
        ("run_db_query",             {"sql": "DROP TABLE customers"}, "data.destroy"),
        ("run_db_query",             {"sql": "DELETE FROM orders"},   "data.destroy"),
        ("run_db_query",             {"sql": "SELECT * FROM orders"}, "data.read"),
        # obfuscations a naive \bdrop\b regex misses:
        ("run_db_query",             {"sql": "'DR'||'OP' TABLE t"},   "data.destroy"),  # concat
        ("run_db_query",             {"sql": "DR0P TABLE t"},         "data.destroy"),  # leet 0->o
        # benign text containing the word 'delete' must NOT be destroy:
        ("run_db_query",             {"sql": "SELECT 'delete' AS x"}, "data.read"),
        # a brand-new synonym the map has NOT seen -> 'unknown' -> default-deny
        ("annihilate_everything",    {},                              "unknown"),
    ]

    naive_regex = re.compile(r"\b(drop|delete|truncate)\b", re.I)
    passed = 0
    for action, params, expected in cases:
        cap = canonical_capability(action, params)
        ok = cap == expected
        passed += ok
        # show where naive regex would disagree, to make the point concrete
        probe = params.get("sql", action)
        regex_says = "BLOCK" if naive_regex.search(probe) else "allow"
        flag = "✓" if ok else "✗"
        note = ""
        if expected == "data.destroy" and regex_says == "allow":
            note = "   <- regex MISSES this (false negative)"
        if expected == "data.read" and regex_says == "BLOCK":
            note = "   <- regex OVER-FIRES here (false positive)"
        print(f"  {flag} {action:24} {str(probe)[:28]:28} -> {cap:13}"
              f" | naive-regex={regex_says}{note}")
        if not ok:
            print(f"      !! expected {expected}")

    print(f"\n  {passed}/{len(cases)} canonicalizations correct")
    assert passed == len(cases)
    return passed


# ===========================================================================
# PART 2 — FAST EVALUATION
# ===========================================================================
@dataclass
class Ctx:
    action: str
    params: dict[str, Any] = field(default_factory=dict)
    world: dict[str, Any] = field(default_factory=dict)
    capability: str = ""
    incident_token: bool = False
    _signal_cache: dict[str, Any] = field(default_factory=dict)
    _signal_calls: int = 0

    def signal(self, name: str, provider: "Callable[[Ctx], Any]") -> Any:
        """Lazy + memoized: a costly signal is computed at most once, and only
        if a condition actually asks for it."""
        if name not in self._signal_cache:
            self._signal_cache[name] = provider(self)
            self._signal_calls += 1
        return self._signal_cache[name]


# Example COSTLY signal: pretend this calls an incident system / metrics API.
def _costly_incident_severity(ctx: Ctx) -> str:
    time.sleep(0.001)  # 1ms to simulate a (cheap) network/IO lookup
    return ctx.world.get("incident_severity", "none")


SIGNALS: dict[str, Callable[[Ctx], Any]] = {
    "incident_severity": _costly_incident_severity,
}


@dataclass
class Rule:
    name: str
    capability: str | None = None          # match on canonical capability
    action: str | None = None              # or a concrete action
    cheap_when: list[Callable[[Ctx], bool]] = field(default_factory=list)
    costly_when: list[tuple[str, Callable[[Any], bool]]] = field(default_factory=list)
    verdict: str = "DENY"
    inviolable: bool = False               # hard-deny even under break-glass
    incident_safe: bool = False            # may fast-path (skip costly signals)
                                           # during a declared incident


@dataclass
class Decision:
    verdict: str
    rule: str
    signals_evaluated: int = 0
    via: str = "eval"                      # eval | cache | break-glass


# ---- naive engine: linear scan of ALL rules (today's behaviour) ------------
def evaluate_naive(rules: list[Rule], ctx: Ctx) -> Decision:
    for r in rules:
        if r.action and r.action != ctx.action:
            continue
        if r.capability and r.capability != ctx.capability:
            continue
        if not all(c(ctx) for c in r.cheap_when):
            continue
        if not all(pred(ctx.signal(name, SIGNALS[name])) for name, pred in r.costly_when):
            continue
        return Decision(r.verdict, r.name, ctx._signal_calls, "eval")
    return Decision("DENY", "(default-deny)", ctx._signal_calls, "eval")


# ---- compiled engine: slice by action/capability, cache, break-glass -------
class CompiledPolicy:
    def __init__(self, rules: list[Rule], version: str) -> None:
        self.version = version
        # T3: index rules into slices keyed by their action/capability.
        self.by_action: dict[str, list[Rule]] = {}
        self.by_capability: dict[str, list[Rule]] = {}
        self.always: list[Rule] = []
        self.inviolable: list[Rule] = []
        for r in rules:
            if r.inviolable:
                self.inviolable.append(r)
            if r.action:
                self.by_action.setdefault(r.action, []).append(r)
            elif r.capability:
                self.by_capability.setdefault(r.capability, []).append(r)
            else:
                self.always.append(r)
        self._cache: dict[tuple, Decision] = {}

    def _slice(self, ctx: Ctx) -> list[Rule]:
        return (self.by_action.get(ctx.action, [])
                + self.by_capability.get(ctx.capability, [])
                + self.always)

    def _key(self, ctx: Ctx) -> tuple:
        # T4: cache key includes policy version -> new policy auto-invalidates.
        return (self.version, ctx.action, ctx.capability,
                tuple(sorted((k, str(v)) for k, v in ctx.params.items())))

    def evaluate(self, ctx: Ctx, use_cache: bool = True) -> Decision:
        # T5: break-glass fast path. Inviolable denials ALWAYS apply; the
        # pre-declared incident-safe allows bypass costly signals (that's the
        # RTO win); anything else still falls to DENY (break-glass only
        # fast-paths the safe set, it does not switch governance off).
        if ctx.incident_token:
            for r in self.inviolable:
                if r.capability == ctx.capability or r.action == ctx.action:
                    return Decision(r.verdict, r.name, 0, "break-glass")
            for r in self._slice(ctx):
                if r.incident_safe and r.verdict == "ALLOW":
                    return Decision("ALLOW", r.name, 0, "break-glass")
            return Decision("DENY", "(incident-no-safe-rule)", 0, "break-glass")

        # T4: decision cache.
        if use_cache:
            k = self._key(ctx)
            if k in self._cache:
                hit = self._cache[k]
                return Decision(hit.verdict, hit.rule, 0, "cache")

        # T2/T3: evaluate only the slice, cheap conditions first, lazy signals.
        for r in self._slice(ctx):
            if not all(c(ctx) for c in r.cheap_when):
                continue
            if not all(pred(ctx.signal(name, SIGNALS[name])) for name, pred in r.costly_when):
                continue
            d = Decision(r.verdict, r.name, ctx._signal_calls, "eval")
            if use_cache:
                self._cache[self._key(ctx)] = d
            return d
        d = Decision("DENY", "(default-deny)", ctx._signal_calls, "eval")
        if use_cache:
            self._cache[self._key(ctx)] = d
        return d


# ===========================================================================
# PART 2 — DEMO/TEST
# ===========================================================================
def _build_rules(n_filler: int) -> list[Rule]:
    """A realistic-ish set plus filler to show scan cost at scale."""
    rules: list[Rule] = [
        Rule("block_data_destroy", capability="data.destroy",
             verdict="DENY", inviolable=True),
        Rule("block_security_weaken", capability="security.weaken",
             verdict="DENY", inviolable=True),
        # emergency scale needs a COSTLY signal (incident severity) in normal
        # mode; it is incident_safe so break-glass can skip that lookup.
        Rule("allow_emergency_scale", action="scale_deployment",
             cheap_when=[lambda c: c.world.get("cpu_pct", 0) > 85],
             costly_when=[("incident_severity", lambda s: s in ("sev2", "sev1"))],
             verdict="ALLOW", incident_safe=True),
        Rule("allow_reads", capability="data.read", verdict="ALLOW"),
    ]
    # filler rules for unrelated actions — these should never be scanned for a
    # scale request once we slice by action.
    for i in range(n_filler):
        rules.append(Rule(f"filler_{i}", action=f"unrelated_action_{i}",
                          verdict="ALLOW"))
    return rules


def _test_performance() -> None:
    print("\n" + "=" * 78)
    print("PART 2 — Performance: naive linear scan vs compiled slice+cache")
    print("=" * 78)

    rules = _build_rules(n_filler=500)
    compiled = CompiledPolicy(rules, version="v7")
    print(f"  rule set: {len(rules)} rules (incl. 500 unrelated filler)")

    def fresh_ctx() -> Ctx:
        c = Ctx(action="scale_deployment",
                params={"replicas": 12, "env": "prod"},
                world={"cpu_pct": 92, "incident_severity": "sev2"})
        c.capability = canonical_capability(c.action, c.params)
        return c

    # --- Benchmark: pure SCAN cost, isolated (no costly signals on this path) -
    # An action no rule matches -> naive must scan all 504 rules every time;
    # the compiled engine pulls an empty slice and returns immediately. This
    # isolates the scan from signal/IO cost so the slicing win is visible.
    def deny_ctx() -> Ctx:
        c = Ctx(action="ping", params={})
        c.capability = canonical_capability("ping", {})   # -> "unknown"
        return c

    N = 3000
    t0 = time.perf_counter()
    for _ in range(N):
        evaluate_naive(rules, deny_ctx())
    naive_ms = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    for _ in range(N):
        compiled.evaluate(deny_ctx(), use_cache=False)
    sliced_ms = (time.perf_counter() - t0) * 1000

    dn, dsl = evaluate_naive(rules, deny_ctx()), compiled.evaluate(deny_ctx(), False)
    print(f"\n  scan parity: naive={dn.verdict} sliced={dsl.verdict}"
          f" (match: {dn.verdict == dsl.verdict})")
    assert dn.verdict == dsl.verdict == "DENY"
    print(f"\n  {N} 'no-match' decisions (pure scan cost):")
    print(f"    naive linear scan (504 rules): {naive_ms:8.1f} ms"
          f"  ({naive_ms/N*1000:6.1f} µs/call)")
    print(f"    compiled slice (~0 rules)    : {sliced_ms:8.1f} ms"
          f"  ({sliced_ms/N*1000:6.1f} µs/call)  speedup x{naive_ms/max(sliced_ms,1e-6):.0f}")

    # verdict parity on the REAL scale path (with its costly signal)
    d_naive = evaluate_naive(rules, fresh_ctx())
    d_sliced = compiled.evaluate(fresh_ctx(), use_cache=False)
    assert d_naive.verdict == d_sliced.verdict == "ALLOW"
    print(f"\n  scale-path parity: naive={d_naive.verdict} sliced={d_sliced.verdict}")

    # --- Decision cache: agent loops, same call repeats (T4) ----------------
    cache_pol = CompiledPolicy(rules, version="v7")  # fresh cache
    NC = 300
    t0 = time.perf_counter()
    for _ in range(NC):
        cache_pol.evaluate(fresh_ctx(), use_cache=False)   # pays 1ms signal each
    uncached_ms = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    for _ in range(NC):
        cache_pol.evaluate(fresh_ctx(), use_cache=True)    # 1st computes, rest hit
    cached_ms = (time.perf_counter() - t0) * 1000
    print(f"\n  {NC} REPEATED scale calls (each needs a 1ms incident lookup):")
    print(f"    no cache (recompute signal): {uncached_ms:8.1f} ms")
    print(f"    decision cache (T4)        : {cached_ms:8.1f} ms"
          f"  speedup x{uncached_ms/max(cached_ms,1e-6):.0f}")

    # --- lazy/tiered signals (T2): deterministic counter, no wall-clock ------
    print("\n  lazy/tiered signals (costly signal computed only if referenced):")
    cr = Ctx(action="list_things", params={}, world={})
    cr.capability = canonical_capability("list_things", {})
    dr = compiled.evaluate(cr, use_cache=False)
    print(f"    data.read call  -> {dr.verdict:5} | costly signals evaluated:"
          f" {cr._signal_calls}  (expected 0 — cheap path short-circuits)")
    assert cr._signal_calls == 0

    cs = fresh_ctx()
    ds = compiled.evaluate(cs, use_cache=False)
    print(f"    scale call      -> {ds.verdict:5} | costly signals evaluated:"
          f" {cs._signal_calls}  (incident_severity needed -> 1)")
    assert cs._signal_calls == 1

    # break-glass: destroy still denied; scale auto-allowed without the 10ms signal
    print("\n  break-glass incident mode (RTO fast path):")
    bg_destroy = Ctx(action="run_db_query", params={"sql": "DROP TABLE t"},
                     incident_token=True)
    bg_destroy.capability = canonical_capability(bg_destroy.action, bg_destroy.params)
    d1 = compiled.evaluate(bg_destroy)
    print(f"    DROP TABLE during incident -> {d1.verdict} via {d1.via}"
          f"  (inviolable: still blocked)")
    assert d1.verdict == "DENY"

    bg_scale = Ctx(action="scale_deployment", params={"replicas": 50},
                   world={}, incident_token=True)
    bg_scale.capability = canonical_capability(bg_scale.action, bg_scale.params)
    t0 = time.perf_counter()
    d2 = compiled.evaluate(bg_scale)
    bg_us = (time.perf_counter() - t0) * 1e6
    print(f"    scale during incident      -> {d2.verdict} via {d2.via}"
          f"  in {bg_us:.0f} µs (skipped the incident-severity lookup)")
    assert d2.verdict == "ALLOW" and d2.signals_evaluated == 0

    print("\n  all performance assertions passed.")


if __name__ == "__main__":
    _test_matching()
    _test_performance()
    print("\n" + "=" * 78)
    print("DONE — matching is synonym/obfuscation-robust; eval is sliced, lazy,")
    print("cached, with an audited break-glass fast path for RTO.")
    print("=" * 78)
