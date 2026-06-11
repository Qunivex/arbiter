"""Hardened condition evaluation.

Safety properties (each one is a test in tests/test_conditions.py):

  1. Crash-proof — any exception inside a single condition (e.g. comparing the
     string "750" against the int 500) resolves the condition to False and is
     logged, never raised. A hostile agent cannot turn type-confused params
     into a 500 error.

  2. Bounded regex — `matches` patterns are validated at policy-load time
     (catastrophic-backtracking shapes rejected) and evaluated against
     length-capped input, so a policy author cannot ReDoS the decision path.

  3. Spoof-resistant host extraction — `host_in` defeats `evil.com#good.com`,
     `user@evil.com`, port and IPv6 tricks before matching the allow-list.

Conditions are plain dicts. Three forms:

    {"field": "params.amount", "op": "gt", "value": 500}     # leaf
    {"any": [<condition>, ...]}                              # OR group
    {"all": [<condition>, ...]}                              # AND group
    {"not": <condition>}                                     # negation
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any

from arbiter.engine.context import Ctx

log = logging.getLogger("arbiter.conditions")

MAX_PATTERN_LEN = 512
MAX_MATCH_INPUT = 4096

# A group that itself contains a quantifier or alternation, then quantified —
# the shape behind (a+)+, (.*)*, (a|aa)+. Deliberately conservative: rejecting
# a rare safe pattern is acceptable for a security control; allowing one
# catastrophic pattern is not.
_CATASTROPHIC = re.compile(r"\([^)]*[+*|][^)]*\)\s*[*+{]")

OPERATORS = {
    "eq", "ne", "lt", "gt", "lte", "gte",
    "in", "not_in", "between",
    "contains", "matches", "starts_with", "ends_with",
    "exists", "not_exists",
    "host_in",
}

_NEEDS_VALUE = OPERATORS - {"exists", "not_exists"}


class PolicyValidationError(ValueError):
    """Raised at policy-load time for an unsafe or malformed condition."""


def validate_pattern(pattern: str) -> None:
    """Reject unsafe regex before a policy can be activated."""
    if len(pattern) > MAX_PATTERN_LEN:
        raise PolicyValidationError(f"regex too long ({len(pattern)} > {MAX_PATTERN_LEN})")
    if _CATASTROPHIC.search(pattern):
        raise PolicyValidationError(
            f"regex {pattern!r} has a nested-quantifier shape prone to "
            "catastrophic backtracking (ReDoS); rewrite or anchor it"
        )
    try:
        re.compile(pattern)
    except re.error as exc:
        raise PolicyValidationError(f"invalid regex {pattern!r}: {exc}") from exc


def validate_condition(cond: dict[str, Any], where: str) -> None:
    """Structural validation of one condition (recursing into groups)."""
    if not isinstance(cond, dict):
        raise PolicyValidationError(f"{where}: condition must be a mapping")
    groups = [k for k in ("any", "all", "not") if k in cond]
    if groups:
        if len(cond) != 1:
            raise PolicyValidationError(f"{where}: group condition must have exactly one key")
        key = groups[0]
        if key == "not":
            validate_condition(cond["not"], f"{where}.not")
        else:
            items = cond[key]
            if not isinstance(items, list) or not items:
                raise PolicyValidationError(f"{where}.{key}: must be a non-empty list")
            for i, sub in enumerate(items):
                validate_condition(sub, f"{where}.{key}[{i}]")
        return

    op = cond.get("op")
    if op not in OPERATORS:
        raise PolicyValidationError(f"{where}: unknown op {op!r}")
    if not cond.get("field"):
        raise PolicyValidationError(f"{where}: condition needs a 'field'")
    value = cond.get("value")
    if op in _NEEDS_VALUE and value is None:
        raise PolicyValidationError(f"{where}: op '{op}' requires a value")
    if op == "between" and (not isinstance(value, list) or len(value) != 2):
        raise PolicyValidationError(f"{where}: 'between' requires [lo, hi]")
    if op in ("in", "not_in", "host_in") and not isinstance(value, list):
        raise PolicyValidationError(f"{where}: '{op}' requires a list")
    if op == "matches":
        validate_pattern(str(value))


# ── field resolution ──────────────────────────────────────────────────────────

def _nested_get(d: Any, dotted: str) -> Any:
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def host_of(value: Any) -> str | None:
    """Extract the hostname from a URL or bare host, defeating common tricks:
    evil.com#good.com, user:pass@evil.com, ports, IPv6 literals."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    for sep in ("/", "?", "#"):
        if sep in s:
            s = s.split(sep, 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    if s.startswith("["):           # IPv6 literal [::1]:443
        s = s[1:].split("]", 1)[0]
    elif ":" in s:
        s = s.rsplit(":", 1)[0]
    return s.lower() or None


def resolve_field(field: str, ctx: Ctx) -> Any:
    if field == "action":
        return ctx.action
    if field == "agent_id":
        return ctx.agent_id
    if field == "tenant_id":
        return ctx.tenant_id
    if field.startswith("params."):
        return _nested_get(ctx.params, field[len("params."):])
    if field.startswith("metadata."):
        return _nested_get(ctx.metadata, field[len("metadata."):])
    if field.startswith("result.") and ctx.result is not None:
        return _nested_get(ctx.result, field[len("result."):])
    dt = datetime.fromtimestamp(ctx.now, tz=timezone.utc)
    if field == "time.hour":
        return dt.hour
    if field == "time.weekday":
        return dt.weekday()
    return None


# ── evaluation ────────────────────────────────────────────────────────────────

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
    if op == "starts_with":
        return isinstance(actual, str) and actual.startswith(str(expected))
    if op == "ends_with":
        return isinstance(actual, str) and actual.endswith(str(expected))
    if op == "matches":
        return isinstance(actual, str) and bool(
            re.search(str(expected), actual[:MAX_MATCH_INPUT])
        )
    if op == "exists":
        return actual is not None
    if op == "not_exists":
        return actual is None
    if op == "host_in":
        host = host_of(actual)
        if host is None:
            return False
        for entry in expected if isinstance(expected, (list, tuple)) else [expected]:
            e = str(entry).lower()
            if host == e or host.endswith("." + e):
                return True
        return False
    return False


def evaluate_condition(
    cond: dict[str, Any], ctx: Ctx, trace: list[dict[str, Any]] | None = None
) -> bool:
    """Evaluate one condition (leaf or group). ANY error -> False, logged."""
    try:
        if "any" in cond:
            return any(evaluate_condition(c, ctx, trace) for c in cond["any"])
        if "all" in cond:
            return all(evaluate_condition(c, ctx, trace) for c in cond["all"])
        if "not" in cond:
            if not isinstance(cond["not"], dict):   # malformed -> fail safe (False)
                return False
            return not evaluate_condition(cond["not"], ctx, trace)

        field = cond.get("field", "")
        op = cond.get("op", "")
        if not field or op not in OPERATORS:   # malformed leaf -> fail safe
            log.warning("condition_malformed cond=%r -> False", cond)
            return False
        expected = cond.get("value")
        actual = resolve_field(field, ctx)
        try:
            passed = _apply(op, actual, expected)
        except Exception as exc:  # crash-proof: a condition can never throw
            log.warning("condition_error op=%s field=%s err=%s -> False", op, field, exc)
            passed = False
        if trace is not None:
            trace.append(
                {"field": field, "op": op, "expected": expected,
                 "actual": _safe_repr(actual), "passed": passed}
            )
        return passed
    except Exception as exc:  # malformed group shapes etc.
        log.warning("condition_error cond=%r err=%s -> False", cond, exc)
        return False


def _safe_repr(value: Any) -> Any:
    """Truncate large values before they ride along in traces / audit rows."""
    if isinstance(value, str) and len(value) > 256:
        return value[:256] + f"... ({len(value)} chars)"
    return value
