"""DSL condition evaluator — resolves dot-path fields and applies operators."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from arbiter_shared.context import DecisionContext

from arbiter_policy.schema import Condition


def _nested_get(d: dict[str, Any], key: str) -> Any:
    current: Any = d
    for part in key.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def resolve_field(field: str, ctx: DecisionContext) -> Any:
    if field == "action":
        return ctx.action
    if field == "agent_id":
        return ctx.agent_id
    if field == "tenant_id":
        return str(ctx.tenant_id)
    if field.startswith("params."):
        return _nested_get(ctx.params, field[7:])
    if field.startswith("metadata."):
        return _nested_get(ctx.request_metadata, field[9:])
    if field == "time.hour":
        return datetime.now(tz=timezone.utc).hour
    if field == "time.weekday":
        return datetime.now(tz=timezone.utc).weekday()
    return None


def evaluate_condition(cond: Condition, ctx: DecisionContext) -> bool:
    actual = resolve_field(cond.field, ctx)
    expected = cond.value

    match cond.op:
        case "eq":
            return actual == expected
        case "ne":
            return actual != expected
        case "lt":
            return actual is not None and actual < expected
        case "gt":
            return actual is not None and actual > expected
        case "lte":
            return actual is not None and actual <= expected
        case "gte":
            return actual is not None and actual >= expected
        case "in":
            return actual in expected
        case "not_in":
            return actual not in expected
        case "between":
            lo, hi = expected[0], expected[1]
            return actual is not None and lo <= actual <= hi
        case "contains":
            return isinstance(actual, str) and str(expected) in actual
        case "matches":
            return isinstance(actual, str) and bool(re.search(str(expected), actual))
        case "exists":
            return actual is not None
        case "not_exists":
            return actual is None
    return False
