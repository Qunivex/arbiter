"""Pydantic schema for Arbiter policy YAML.

Example:

    version: "v1"
    rules:
      - name: cap_large_refund
        when:
          - field: action
            op: eq
            value: process_refund
          - field: params.amount
            op: gt
            value: 500
        verdict: TRANSFORM
        transform:
          amount: 500
        reason: refund cap

      - name: approve_huge_refund
        when:
          - field: params.amount
            op: gt
            value: 5000
        verdict: REQUIRE_APPROVAL
        reason: manager approval required
        require_approval:
          timeout_minutes: 30

      - name: default_deny
        verdict: DENY
        reason: no matching rule
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from arbiter_shared.verdicts import VerdictType

ConditionOp = Literal[
    "eq", "ne", "lt", "gt", "lte", "gte",
    "in", "not_in", "between",
    "contains", "matches",
    "exists", "not_exists",
]


class Condition(BaseModel):
    field: str
    op: ConditionOp
    value: Any = None

    @model_validator(mode="after")
    def _check(self) -> "Condition":
        needs_value = {
            "eq", "ne", "lt", "gt", "lte", "gte",
            "in", "not_in", "between", "contains", "matches",
        }
        if self.op in needs_value and self.value is None:
            raise ValueError(f"operator '{self.op}' requires a value")
        if self.op == "between" and (
            not isinstance(self.value, list) or len(self.value) != 2
        ):
            raise ValueError("'between' requires [lo, hi]")
        if self.op in ("in", "not_in") and not isinstance(self.value, list):
            raise ValueError(f"'{self.op}' requires a list")
        return self


class RequireApproval(BaseModel):
    timeout_minutes: int = Field(default=30, gt=0, le=1440)


class PolicyRule(BaseModel):
    name: str
    when: list[Condition] = Field(default_factory=list)
    verdict: VerdictType
    reason: str = ""
    transform: dict[str, Any] | None = None
    require_approval: RequireApproval | None = None

    @model_validator(mode="after")
    def _check(self) -> "PolicyRule":
        if self.verdict == VerdictType.TRANSFORM and self.transform is None:
            raise ValueError("TRANSFORM verdict requires 'transform' mapping")
        if self.verdict == VerdictType.REQUIRE_APPROVAL and self.require_approval is None:
            self.require_approval = RequireApproval()
        return self


class PolicyBundle(BaseModel):
    version: str
    rules: list[PolicyRule] = Field(default_factory=list, min_length=1)
