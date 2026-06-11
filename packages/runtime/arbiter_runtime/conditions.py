"""Hardened condition evaluation (Build Plan P1.1 + P1.2).

Two safety properties the original packages/policy/arbiter_policy/dsl.py lacks:

  P1.1  Crash-proof: any exception inside a single condition (e.g. comparing
        "750" (str) < 500 (int)) resolves the condition to False and is logged,
        never propagated. A hostile agent cannot turn type-confused params into
        a 500 error or skip evaluation.

  P1.2  Bounded regex: patterns are validated at policy-load time and matched
        against length-capped input, so a catastrophic-backtracking pattern
        cannot pin a CPU (ReDoS) and DoS every agent behind the fail-closed PDP.

Field resolution and the operator set mirror the production DSL exactly, so
policies are portable between this runtime layer and the pydantic evaluator.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timezone
from typing import Any

from arbiter_runtime.context import RuntimeContext

log = logging.getLogger("arbiter_runtime.conditions")

# ReDoS guards. Python's stdlib `re` uses a backtracking engine with NO eval
# timeout, and (this is the key lesson) capping the *input* length does not save
# you from catastrophic patterns — (a|aa)+b backtracks exponentially on only a
# few dozen characters. So the real defense is LOAD-TIME REJECTION of dangerous
# patterns; the input cap below is only secondary defense against linear-time
# patterns scanning huge inputs (e.g. ".*foo" over a 10 MB string).
#
# Production must additionally run google-re2 (no backtracking) or the `regex`
# module with a hard per-match timeout. Documented in docs/RUNBOOK_MVP2.md.
MAX_PATTERN_LEN = 512
MAX_MATCH_INPUT = 2048

# Catch a group that itself contains a quantifier or alternation and is then
# quantified — the shape behind (a+)+, (a*)*, (.*)*, (.+)+, (a|aa)+, (ab|a)*.
# This is deliberately CONSERVATIVE: it may reject some benign patterns such as
# (ab|cd)* (non-overlapping alternatives are actually linear). Distinguishing
# safe from unsafe alternation is undecidable in general, so for a security
# control we err toward rejection and tell the author to rewrite or anchor.
_CATASTROPHIC = re.compile(r"\([^)]*[+*|][^)]*\)\s*[*+]")

OPERATORS = {
    "eq", "ne", "lt", "gt", "lte", "gte",
    "in", "not_in", "between",
    "contains", "matches",
    "exists", "not_exists",
    "host_in",  # MVP2 addition: URL/host allow-listing for egress (P3.6 seed)
}


class PolicyValidationError(ValueError):
    """Raised at load time for an unsafe or malformed condition."""


def validate_pattern(pattern: str) -> None:
    """Reject unsafe regex at policy-load time (fail before activation)."""
    if len(pattern) > MAX_PATTERN_LEN:
        raise PolicyValidationError(
            f"regex too long ({len(pattern)} > {MAX_PATTERN_LEN})"
        )
    if _CATASTROPHIC.search(pattern):
        raise PolicyValidationError(
            f"regex {pattern!r} has a nested-quantifier shape prone to "
            f"catastrophic backtracking (ReDoS); rewrite it"
        )
    try:
        re.compile(pattern)
    except re.error as exc:
        raise PolicyValidationError(f"invalid regex {pattern!r}: {exc}") from exc


def _safe_search(pattern: str, value: str) -> bool:
    return bool(re.search(pattern, value[:MAX_MATCH_INPUT]))


def _nested_get(d: Any, dotted: str) -> Any:
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _host_of(value: Any) -> str | None:
    """Extract a hostname from a URL or bare host, defeating the common tricks
    (userinfo@, #fragment, :port). evil.com#good.com must resolve to evil.com."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    # Strip scheme.
    if "://" in s:
        s = s.split("://", 1)[1]
    # Authority ends at the first / ? #.
    for sep in ("/", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]
    # Strip userinfo (user:pass@host).
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    # Strip port.
    if s.startswith("["):  # IPv6 literal [::1]:443
        s = s[1:].split("]", 1)[0]
    elif ":" in s:
        s = s.rsplit(":", 1)[0]
    return s.lower() or None


def resolve_field(field: str, ctx: RuntimeContext) -> Any:
    if field == "action":
        return ctx.action
    if field == "agent_id":
        return ctx.agent_id
    if field == "tenant_id":
        return ctx.tenant_id
    if field == "session_id":
        return ctx.session_id
    if field.startswith("params."):
        return _nested_get(ctx.params, field[len("params."):])
    if field.startswith("metadata."):
        return _nested_get(ctx.metadata, field[len("metadata."):])
    if field.startswith("runtime."):
        # Attestation fields (docs 02 §4). Populated from verified workload identity
        # in production; in metadata for the simulation.
        return _nested_get(ctx.metadata, field)
    dt = datetime.fromtimestamp(ctx.now, tz=timezone.utc)
    if field == "time.hour":
        return dt.hour
    if field == "time.weekday":
        return dt.weekday()
    return None


def _apply(op: str, actual: Any, expected: Any) -> bool:
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "lt":
        return actual is not None and actual < expected
    if op == "gt":
        return actual is not None and actual > expected
    if op == "lte":
        return actual is not None and actual <= expected
    if op == "gte":
        return actual is not None and actual >= expected
    if op == "in":
        return actual in expected
    if op == "not_in":
        return actual not in expected
    if op == "between":
        lo, hi = expected[0], expected[1]
        return actual is not None and lo <= actual <= hi
    if op == "contains":
        return isinstance(actual, str) and str(expected) in actual
    if op == "matches":
        return isinstance(actual, str) and _safe_search(str(expected), actual)
    if op == "exists":
        return actual is not None
    if op == "not_exists":
        return actual is None
    if op == "host_in":
        host = _host_of(actual)
        if host is None:
            return False
        allow_list = expected if isinstance(expected, (list, tuple, set)) else [expected]
        for entry in allow_list:
            e = str(entry).lower()
            if host == e or host.endswith("." + e):
                return True
        return False
    return False


def evaluate_condition(cond: dict[str, Any], ctx: RuntimeContext) -> bool:
    """Evaluate one condition. ANY error -> False (crash-proof, P1.1)."""
    op = cond.get("op")
    field = cond.get("field", "")
    expected = cond.get("value")
    try:
        actual = resolve_field(field, ctx)
        return _apply(op, actual, expected)
    except Exception as exc:  # noqa: BLE001 — deliberate: never let a condition throw
        log.warning(
            "condition_error op=%s field=%s err=%s -> False", op, field, exc
        )
        return False
