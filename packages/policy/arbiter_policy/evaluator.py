"""Walks rules in order, returns first match."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from arbiter_shared.context import DecisionContext
from arbiter_shared.verdicts import VerdictType

from arbiter_policy.dsl import evaluate_condition
from arbiter_policy.schema import PolicyBundle, RequireApproval


@dataclass
class PolicyDecision:
    verdict_type: VerdictType
    reason: str
    matched_rule: str = ""
    transformed_params: dict[str, Any] | None = None
    require_approval: RequireApproval | None = None


def evaluate_policy(bundle: PolicyBundle, ctx: DecisionContext) -> PolicyDecision:
    for rule in bundle.rules:
        if rule.when and not all(evaluate_condition(c, ctx) for c in rule.when):
            continue

        if rule.verdict == VerdictType.TRANSFORM:
            new_params = {**ctx.params, **(rule.transform or {})}
            return PolicyDecision(
                verdict_type=VerdictType.TRANSFORM,
                reason=rule.reason or f"transformed by '{rule.name}'",
                matched_rule=rule.name,
                transformed_params=new_params,
            )

        if rule.verdict == VerdictType.REQUIRE_APPROVAL:
            return PolicyDecision(
                verdict_type=VerdictType.REQUIRE_APPROVAL,
                reason=rule.reason or f"approval required by '{rule.name}'",
                matched_rule=rule.name,
                require_approval=rule.require_approval,
            )

        return PolicyDecision(
            verdict_type=rule.verdict,
            reason=rule.reason or f"matched '{rule.name}'",
            matched_rule=rule.name,
        )

    return PolicyDecision(
        verdict_type=VerdictType.DENY,
        reason="no matching rule (default deny)",
    )
