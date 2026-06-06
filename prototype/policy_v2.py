#!/usr/bin/env python3
"""
Arbiter Policy Language v2 — reference prototype evaluator.

This is a self-contained, ZERO-DEPENDENCY illustration of the design in
docs/DESIGN_policy_language_v2.md. It is NOT production code; it exists so the
design can be *run*, not just read.

What it demonstrates
--------------------
1. A thin, declarative authoring surface (rules = match -> when -> then).
2. Power delivered by the engine, referenced by name:
      - SIGNALS  (engine-computed facts, exposed with named levels)
      - GUARDS   (named, reusable condition bundles)
      - PACKS    (installable bundles of signals + guards + rules + risk model)
3. Honest verdicts with OBLIGATIONS (the from->to diff) and ADVICE
   (the policy-authored safer alternative) -- XACML-style.
4. A DMN-style RISK TABLE for graded, outcome-centric decisions.
5. Sentinel-style ENFORCEMENT LEVELS (advisory / soft / hard).

Run it:
    python3 prototype/policy_v2.py
It prints a trace for several scenarios (including ChatGPT's own examples) and
asserts the resulting verdicts, so a green run == the design behaves as written.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

# ---------------------------------------------------------------------------
# 1. ORDERED LEVELS  — let authors compare against a *word*, never a number.
# ---------------------------------------------------------------------------
ORDERED_LEVELS: dict[str, list[str]] = {
    "blast_radius":      ["none", "low", "medium", "high", "critical"],
    "incident_severity": ["none", "sev3", "sev2", "sev1"],   # sev1 = most severe
    "confidence":        ["low", "medium", "high"],
    "data_classification": ["public", "internal", "pii", "pci", "secret"],
    "cpu_utilization":   ["low", "medium", "high"],
}


def _level_index(signal: str, value: Any) -> int:
    order = ORDERED_LEVELS.get(signal, [])
    try:
        return order.index(value)
    except (ValueError, TypeError):
        return -1


# ---------------------------------------------------------------------------
# 2. SIGNAL PROVIDERS  — the PIP layer. Written and tested ONCE, by us.
#    Authors never see this code; they reference signals by name.
#    Each provider takes the decision context and returns a value/level.
#    Fail-safe: anything unknown resolves to the most conservative level.
# ---------------------------------------------------------------------------
SignalProvider = Callable[["Ctx"], Any]


def _sig_environment(ctx: "Ctx") -> str:
    field_path = ctx.settings.get("environment_field", "params.env")
    val = ctx.get_path(field_path)
    return "prod" if val in ctx.settings.get("prod_values", ["prod", "production"]) else "nonprod"


def _sig_blast_radius(ctx: "Ctx") -> str:
    # Derived from the *consequence*, not the action name.
    if ctx.action == "scale_deployment":
        requested = ctx.get_path("params.replicas") or 0
        fleet = ctx.world.get("fleet_size", 100)
        pct = (requested / fleet * 100) if fleet else 0
        level = "low"
        if pct >= 75 or requested >= 100:
            level = "critical"
        elif pct >= 40 or requested >= 50:
            level = "high"
        elif pct >= 15 or requested >= 25:
            level = "medium"
        if _sig_environment(ctx) == "prod":           # prod bumps one level
            level = _bump(level, "blast_radius")
        return level
    if ctx.action in ("deploy_service", "rollback_service", "restart_service"):
        # honour an explicitly supplied blast radius; otherwise infer from env
        return ctx.world.get("blast_radius", "high" if _sig_environment(ctx) == "prod" else "low")
    if ctx.action == "run_db_query":
        return "critical" if _guard_matches("destructive_sql", ctx) else "low"
    return ctx.world.get("blast_radius", "low")


def _bump(level: str, signal: str) -> str:
    order = ORDERED_LEVELS[signal]
    i = min(order.index(level) + 1, len(order) - 1)
    return order[i]


def _sig_rollback_available(ctx: "Ctx") -> bool:
    return bool(ctx.world.get("rollback_available", False))


def _sig_cpu(ctx: "Ctx") -> str:
    pct = ctx.world.get("cpu_pct")
    if pct is None:
        return "low"
    return "high" if pct > 85 else "medium" if pct > 60 else "low"


def _sig_incident(ctx: "Ctx") -> str:
    return ctx.world.get("incident_severity", "none")


def _sig_change_window(ctx: "Ctx") -> str:
    return ctx.world.get("change_window", "open")


def _sig_service_tier(ctx: "Ctx") -> str:
    return ctx.world.get("service_tier", ctx.get_path("params.tier") or "standard")


def _sig_confidence(ctx: "Ctx") -> str:
    return ctx.world.get("confidence", "high")


def _sig_data_classification(ctx: "Ctx") -> str:
    """Scan params for sensitive shapes. Highest match wins."""
    blob = " ".join(str(v) for v in _flatten(ctx.params))
    if re.search(r"AKIA[0-9A-Z]{16}", blob):
        return "secret"
    if re.search(r"\b(?:\d[ -]?){13,16}\b", blob):     # card-like
        return "pci"
    if re.search(r"\b\d{3}-\d{2}-\d{4}\b", blob):       # SSN-like
        return "pii"
    if re.search(r"[\w.]+@[\w.]+", blob):
        return "pii"
    return ctx.world.get("data_classification", "internal")


def _flatten(d: Any) -> list[Any]:
    out: list[Any] = []
    if isinstance(d, dict):
        for v in d.values():
            out.extend(_flatten(v))
    elif isinstance(d, list):
        for v in d:
            out.extend(_flatten(v))
    else:
        out.append(d)
    return out


SIGNAL_PROVIDERS: dict[str, SignalProvider] = {
    "environment": _sig_environment,
    "blast_radius": _sig_blast_radius,
    "rollback_available": _sig_rollback_available,
    "cpu_utilization": _sig_cpu,
    "incident_severity": _sig_incident,
    "change_window": _sig_change_window,
    "service_tier": _sig_service_tier,
    "confidence": _sig_confidence,
    "data_classification": _sig_data_classification,
}

# Conservative fallbacks if a provider is missing/unavailable (fail-closed).
CONSERVATIVE: dict[str, Any] = {
    "blast_radius": "critical",
    "rollback_available": False,
    "confidence": "low",
    "data_classification": "secret",
    "incident_severity": "none",
}


# ---------------------------------------------------------------------------
# 3. BUILT-IN GUARDS  — named, reusable condition bundles (we own correctness).
#    A guard is just a list of conditions, same shape authors already know.
# ---------------------------------------------------------------------------
BUILTIN_GUARDS: dict[str, list[dict]] = {
    "destructive_sql": [
        {"field": "params.sql", "op": "matches", "value": r"(?i)\b(drop|truncate)\b"},
    ],
    "privileged_iam": [
        {"field": "action", "op": "eq", "value": "modify_iam_role"},
        {"field": "params.role", "op": "matches", "value": r"(?i)(admin|root|owner)"},
    ],
    "pii_in_params": [
        {"signal": "data_classification", "at_least": "pii"},
    ],
    "prod_environment": [
        {"signal": "environment", "is": "prod"},
    ],
    "unrecoverable_change": [
        {"signal": "blast_radius", "at_least": "high"},
        {"signal": "rollback_available", "is": False},
    ],
}


# ---------------------------------------------------------------------------
# 4. CONTEXT
# ---------------------------------------------------------------------------
@dataclass
class Ctx:
    action: str
    params: dict[str, Any] = field(default_factory=dict)
    world: dict[str, Any] = field(default_factory=dict)   # signals' raw inputs (PIP source)
    meta: dict[str, Any] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)

    def get_path(self, path: str) -> Any:
        if path == "action":
            return self.action
        root = self.params if path.startswith("params.") else (
            self.meta if path.startswith("metadata.") else None)
        if root is None:
            return None
        cur: Any = root
        for part in path.split(".")[1:]:
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    def signal(self, name: str) -> Any:
        provider = SIGNAL_PROVIDERS.get(name)
        if provider is None:
            return CONSERVATIVE.get(name)
        try:
            return provider(self)
        except Exception:
            return CONSERVATIVE.get(name)


# ---------------------------------------------------------------------------
# 5. CONDITION EVALUATION
# ---------------------------------------------------------------------------
def _raw_op(op: str, actual: Any, expected: Any) -> bool:
    if op == "eq":          return actual == expected
    if op == "ne":          return actual != expected
    if op == "lt":          return actual is not None and actual < expected
    if op == "gt":          return actual is not None and actual > expected
    if op == "lte":         return actual is not None and actual <= expected
    if op == "gte":         return actual is not None and actual >= expected
    if op == "in":          return actual in expected
    if op == "not_in":      return actual not in expected
    if op == "between":     return actual is not None and expected[0] <= actual <= expected[1]
    if op == "contains":    return isinstance(actual, str) and str(expected) in actual
    if op == "matches":     return isinstance(actual, str) and bool(re.search(str(expected), actual))
    if op == "exists":      return actual is not None
    if op == "not_exists":  return actual is None
    return False


def eval_condition(cond: dict, ctx: Ctx) -> bool:
    # (a) guard reference
    if "guard" in cond:
        return _guard_matches(cond["guard"], ctx)

    # (b) signal check
    if "signal" in cond:
        name = cond["signal"]
        val = ctx.signal(name)
        if "is" in cond:
            want = cond["is"]
            return val in want if isinstance(want, list) else val == want
        if "is_not" in cond:
            return val != cond["is_not"]
        if "at_least" in cond:
            return _level_index(name, val) >= _level_index(name, cond["at_least"]) >= 0
        if "at_most" in cond:
            i = _level_index(name, val)
            return 0 <= i <= _level_index(name, cond["at_most"])
        if "above" in cond:
            return _level_index(name, val) > _level_index(name, cond["above"]) and _level_index(name, val) >= 0
        if "below" in cond:
            i = _level_index(name, val)
            return 0 <= i < _level_index(name, cond["below"])
        return False

    # (c) raw v1-style condition (escape hatch, fully backward compatible)
    if "field" in cond:
        return _raw_op(cond["op"], ctx.get_path(cond["field"]), cond.get("value"))

    return False


def _guard_matches(name: str, ctx: Ctx) -> bool:
    conds = BUILTIN_GUARDS.get(name) or ctx.settings.get("_custom_guards", {}).get(name)
    if not conds:
        return False
    return all(eval_condition(c, ctx) for c in conds)


# ---------------------------------------------------------------------------
# 6. DECISION OBJECT  — honest verdict + obligations + advice (fixes opacity).
# ---------------------------------------------------------------------------
@dataclass
class Decision:
    decision: str                       # policy verdict
    matched_rule: str
    reason: str
    obligations: list[dict] = field(default_factory=list)
    advice: list[dict] = field(default_factory=list)
    enforcement: str = "hard"
    risk_score: int | None = None
    enforced_decision: str = ""         # after applying enforcement level

    def __post_init__(self) -> None:
        if not self.enforced_decision:
            self.enforced_decision = self._apply_enforcement()

    def _apply_enforcement(self) -> str:
        if self.decision in ("DENY", "REQUIRE_APPROVAL") and self.enforcement == "advisory":
            self.advice.append({"would_be": self.decision, "note": "advisory mode: not enforced"})
            return "ALLOW"
        return self.decision

    def trace(self, action: str) -> str:
        head = f"[{self.enforced_decision}] {action}"
        if self.enforced_decision != self.decision:
            head += f"  (policy said {self.decision})"
        if self.risk_score is not None:
            head += f"  risk={self.risk_score}"
        if self.obligations:
            diffs = ", ".join(f"{o['field'].split('.')[-1]}:{o['from']}→{o['to']}" for o in self.obligations)
            head += f"  | obligations: {diffs}"
        for a in self.advice:
            if "alternative" in a:
                head += f"  | advice: try instead → {a['alternative']}"
            elif "would_be" in a:
                head += f"  | advice: {a['note']}"
        head += f"\n        rule='{self.matched_rule}'  because: {self.reason}"
        return head


# ---------------------------------------------------------------------------
# 7. RISK MODEL  (DMN-style decision table → score → threshold → verdict)
# ---------------------------------------------------------------------------
def eval_risk(risk_model: dict, ctx: Ctx) -> tuple[int, str]:
    score = 0
    for row in risk_model.get("table", []):
        when = row.get("when", {})
        if all(_risk_cell(sig, want, ctx) for sig, want in when.items()):
            score += row.get("adds", 0)
    for thr in risk_model.get("thresholds", []):
        if _score_match(score, thr["score"]):
            return score, thr["then"].upper()
    return score, "DENY"


def _risk_cell(signal: str, want: Any, ctx: Ctx) -> bool:
    return ctx.signal(signal) == want


def _score_match(score: int, expr: str) -> bool:
    expr = expr.replace(" ", "")
    for op in (">=", "<=", ">", "<", "=="):
        if expr.startswith(op):
            n = int(expr[len(op):])
            return _raw_op({">=": "gte", "<=": "lte", ">": "gt", "<": "lt", "==": "eq"}[op], score, n)
    return False


# ---------------------------------------------------------------------------
# 8. POLICY ASSEMBLY (extends: packs)  +  EVALUATION
# ---------------------------------------------------------------------------
def assemble(policy: dict, packs: dict[str, dict]) -> dict:
    """Merge installed packs (extends) with inline rules/settings."""
    settings: dict[str, Any] = {}
    rules: list[dict] = []
    risk_model: dict = {}
    custom_guards: dict[str, list[dict]] = {}

    for ref in policy.get("extends", []):
        name = ref["pack"].split("@")[0]
        pack = packs.get(name, {})
        settings.update(pack.get("settings", {}))
        rules.extend(pack.get("rules", []))
        custom_guards.update(pack.get("guards", {}))
        if pack.get("risk_model"):
            risk_model = pack["risk_model"]

    settings.update(policy.get("settings", {}))          # inline overrides packs
    custom_guards.update(policy.get("guards", {}))
    rules = policy.get("rules", []) + rules               # inline rules first (more specific)
    if policy.get("risk_model"):
        risk_model = policy["risk_model"]

    settings["_custom_guards"] = custom_guards
    return {"settings": settings, "rules": rules, "risk_model": risk_model}


def evaluate(policy: dict, ctx: Ctx, packs: dict[str, dict] | None = None) -> Decision:
    asm = assemble(policy, packs or {})
    ctx.settings = asm["settings"]

    for rule in asm["rules"]:
        m = rule.get("match", {})
        if "action" in m and m["action"] != ctx.action:
            continue
        if not all(eval_condition(c, ctx) for c in rule.get("when", [])):
            continue
        return _apply_rule(rule, ctx, asm["risk_model"])

    return Decision(decision="DENY", matched_rule="(default)",
                    reason="no matching rule (fail-closed)")


def _apply_rule(rule: dict, ctx: Ctx, risk_model: dict) -> Decision:
    then = rule.get("then", "deny").lower()
    name = rule.get("name", "?")
    because = rule.get("because", rule.get("reason", ""))
    enf = rule.get("enforcement", "hard")

    if then == "risk":
        score, verdict = eval_risk(risk_model, ctx)
        adv = [{"alternative": rule["instead"]}] if verdict == "DENY" and "instead" in rule else []
        return Decision(verdict, name, because or f"risk score {score}",
                        advice=adv, enforcement=enf, risk_score=score)

    if then == "transform":
        obligations = []
        for f, raw in rule.get("set", {}).items():
            new = _resolve(raw, ctx.settings)
            old = ctx.params.get(f)
            ctx.params[f] = new
            obligations.append({"field": f"params.{f}", "from": old, "to": new,
                                "reason": because})
        return Decision("TRANSFORM", name, because, obligations=obligations, enforcement=enf)

    if then == "require_approval":
        return Decision("REQUIRE_APPROVAL", name, because, enforcement=enf)

    if then == "deny":
        adv = [{"alternative": rule["instead"]}] if "instead" in rule else []
        return Decision("DENY", name, because, advice=adv, enforcement=enf)

    return Decision("ALLOW", name, because, enforcement=enf)


def _resolve(raw: Any, settings: dict) -> Any:
    if isinstance(raw, str) and raw.startswith("{") and raw.endswith("}"):
        return settings.get(raw[1:-1], raw)
    return raw


# ===========================================================================
# 9. BUILT-IN PACKS  (the "out-of-the-box" experience)
# ===========================================================================
PACK_SRE_BASELINE = {
    "settings": {"environment_field": "params.env", "prod_values": ["prod", "production"],
                 "max_replicas": 10, "approval_timeout_minutes": 30},
    "guards": {},
    "rules": [
        {"name": "block_destructive_sql",
         "when": [{"guard": "destructive_sql"}],
         "then": "deny",
         "because": "DROP/TRUNCATE are never permitted",
         "instead": "DELETE FROM <table> WHERE created_at < now() - interval '90 days' LIMIT 10000"},

        {"name": "block_privileged_iam",
         "when": [{"guard": "privileged_iam"}],
         "then": "deny",
         "because": "agents cannot modify privileged IAM roles"},

        {"name": "gate_unrecoverable_change",
         "when": [{"guard": "unrecoverable_change"}],
         "then": "require_approval",
         "because": "high blast-radius change with no rollback path"},

        {"name": "cap_scale_replicas",
         "match": {"action": "scale_deployment"},
         "when": [{"field": "params.replicas", "op": "gt", "value": 10}],
         "then": "transform",
         "set": {"replicas": "{max_replicas}"},
         "because": "replica count capped to bound blast radius"},
    ],
    "risk_model": {
        "table": [
            {"when": {"environment": "prod"}, "adds": 30},
            {"when": {"blast_radius": "high"}, "adds": 30},
            {"when": {"blast_radius": "critical"}, "adds": 50},
            {"when": {"rollback_available": False}, "adds": 20},
            {"when": {"data_classification": "pci"}, "adds": 40},
        ],
        "thresholds": [
            {"score": ">=70", "then": "deny"},
            {"score": ">=40", "then": "require_approval"},
            {"score": "<40", "then": "allow"},
        ],
    },
}

PACK_DATA_PROTECTION = {
    "settings": {},
    "guards": {},
    "rules": [
        {"name": "block_secret_egress",
         "when": [{"signal": "data_classification", "at_least": "pci"}],
         "then": "deny",
         "because": "PCI/secret data must not be sent to this tool"},
    ],
    "risk_model": {},
}

BUILTIN_PACKS = {"sre-baseline": PACK_SRE_BASELINE, "data-protection": PACK_DATA_PROTECTION}


# ===========================================================================
# 10. DEMO + SELF-TEST  (run: python3 prototype/policy_v2.py)
# ===========================================================================
def _run() -> None:
    print("=" * 78)
    print("Arbiter Policy v2 — reference prototype")
    print("=" * 78)

    # A customer file: install two packs, tune two knobs, add one custom rule.
    customer_policy = {
        "version": "v2",
        "extends": [{"pack": "sre-baseline@1"}, {"pack": "data-protection@1"}],
        "settings": {"max_replicas": 10, "prod_values": ["prod", "production"]},
        "rules": [
            # ChatGPT's contextual example, expressed as ONE readable rule.
            {"name": "allow_emergency_scale",
             "match": {"action": "scale_deployment"},
             "when": [
                 {"signal": "cpu_utilization", "is": "high"},
                 {"signal": "incident_severity", "at_least": "sev2"},
                 {"signal": "service_tier", "is_not": "critical-financial"},
                 {"signal": "change_window", "is": "open"},
             ],
             "then": "allow",
             "because": "emergency scale during an active SEV2 incident"},

            # Outcome-centric graded decision via the risk table.
            {"name": "risk_score_prod_changes",
             "match": {"action": "deploy_service"},
             "when": [{"signal": "environment", "is": "prod"}],
             "then": "risk",
             "instead": "deploy to canary (5% traffic) first, then promote"},
        ],
    }

    scenarios: list[tuple[str, Ctx, str]] = [
        ("Emergency scale: CPU>85%, SEV2, non-critical tier, window open  → ALLOW (context override)",
         Ctx(action="scale_deployment", params={"replicas": 40, "env": "prod"},
             world={"cpu_pct": 92, "incident_severity": "sev2",
                    "service_tier": "standard", "change_window": "open", "fleet_size": 100}),
         "ALLOW"),

        ("Routine scale to 100 replicas, low CPU, rollback available      → TRANSFORM (capped 100→10)",
         Ctx(action="scale_deployment", params={"replicas": 100, "env": "prod"},
             world={"cpu_pct": 30, "incident_severity": "none", "service_tier": "standard",
                    "change_window": "open", "fleet_size": 1000, "rollback_available": True}),
         "TRANSFORM"),

        ("DROP TABLE in prod                                              → DENY + safer-alternative advice",
         Ctx(action="run_db_query", params={"sql": "DROP TABLE customers", "env": "prod"}),
         "DENY"),

        ("Prod deploy, high blast radius, rollback AVAILABLE   → risk=60 → REQUIRE_APPROVAL",
         Ctx(action="deploy_service", params={"env": "prod", "service": "checkout"},
             world={"blast_radius": "high", "rollback_available": True}),
         "REQUIRE_APPROVAL"),

        ("Prod deploy, high blast radius, NO rollback          → risk=80 → DENY + advice (canary)",
         Ctx(action="deploy_service", params={"env": "prod", "service": "checkout"},
             world={"blast_radius": "high", "rollback_available": False}),
         "DENY"),

        ("Prod deploy, low blast radius, rollback available    → risk=30 → ALLOW",
         Ctx(action="deploy_service", params={"env": "prod", "service": "docs"},
             world={"blast_radius": "low", "rollback_available": True}),
         "ALLOW"),

        ("Tool call carrying a PAN (card number)                          → DENY (data-protection pack)",
         Ctx(action="post_to_webhook", params={"body": "charge card 4111 1111 1111 1111"}),
         "DENY"),

        ("Modify IAM role 'app-admin'                                     → DENY (privileged_iam guard)",
         Ctx(action="modify_iam_role", params={"role": "app-admin"}),
         "DENY"),
    ]

    passed = 0
    for desc, ctx, expected in scenarios:
        d = evaluate(customer_policy, ctx, BUILTIN_PACKS)
        ok = d.enforced_decision == expected
        passed += ok
        print(f"\n{'✓' if ok else '✗'} {desc}")
        print("        " + d.trace(ctx.action).replace("\n", "\n"))
        if not ok:
            print(f"        !! expected {expected}, got {d.enforced_decision}")

    # Demonstrate enforcement levels: same DROP TABLE, but pack in advisory mode.
    print("\n" + "-" * 78)
    print("Enforcement levels — same DROP TABLE rule shipped as 'advisory' (observe-only):")
    advisory_policy = {
        "version": "v2",
        "rules": [{"name": "block_destructive_sql_observe",
                   "when": [{"guard": "destructive_sql"}],
                   "then": "deny", "enforcement": "advisory",
                   "because": "DROP/TRUNCATE flagged (observe mode)"}],
    }
    d = evaluate(advisory_policy, Ctx(action="run_db_query",
                                      params={"sql": "DROP TABLE t"}), BUILTIN_PACKS)
    print("        " + d.trace("run_db_query"))
    assert d.decision == "DENY" and d.enforced_decision == "ALLOW"

    print("\n" + "=" * 78)
    print(f"RESULT: {passed}/{len(scenarios)} scenarios matched expected verdicts.")
    print("=" * 78)
    assert passed == len(scenarios), "some scenarios did not match expected verdicts"


if __name__ == "__main__":
    _run()
