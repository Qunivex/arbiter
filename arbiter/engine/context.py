"""Primitive, dependency-free context and verdict types.

Every decision layer takes a `Ctx` and produces (or amends) a `Verdict`.
No web framework, no database, no third-party types — so the same engine runs
inside the PDP server, inside the proxy, in tests, and in the offline simulator.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    TRANSFORM = "TRANSFORM"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class Ctx:
    """Everything a decision layer is allowed to see about one action."""

    tenant_id: str
    agent_id: str
    action: str
    params: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    api_key_id: str | None = None
    # Unix epoch seconds, captured once so every layer and every condition in
    # one decision observes the same instant (no per-condition now() drift).
    now: float = field(default_factory=time.time)
    # Set when evaluating an upstream *response* (fields rooted at result.*).
    result: dict[str, Any] | None = None


@dataclass
class LayerTiming:
    layer: str
    micros: float


@dataclass
class ConditionTrace:
    field: str
    op: str
    expected: Any
    actual: Any
    passed: bool


@dataclass
class RuleTrace:
    rule: str
    matched: bool
    conditions: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Verdict:
    decision: Decision
    reason: str
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    policy_version: str = ""
    policy_etag: int = 0
    mode: str = "enforce"
    matched_rule: str = ""
    matched_layer: str = ""
    transformed_params: dict[str, Any] | None = None
    approval_id: str | None = None
    # In monitor mode the enforced decision is ALLOW but we keep what *would*
    # have happened so the deny queue and audit log stay truthful.
    would_decision: str | None = None
    findings: list[str] = field(default_factory=list)
    timings: list[LayerTiming] = field(default_factory=list)
    trace: list[RuleTrace] | None = None
    inspect_response: bool = False

    @property
    def allowed(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.TRANSFORM)

    @property
    def latency_ms(self) -> float:
        return sum(t.micros for t in self.timings) / 1000.0

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "type": self.decision.value,
            "reason": self.reason,
            "request_id": self.request_id,
            "policy_version": self.policy_version,
            "policy_etag": self.policy_etag,
            "mode": self.mode,
            "matched_rule": self.matched_rule,
            "matched_layer": self.matched_layer,
            "transformed_params": self.transformed_params,
            "approval_id": self.approval_id,
            "would_decision": self.would_decision,
            "findings": self.findings,
            "latency_ms": round(self.latency_ms, 3),
            "layer_timings_us": {t.layer: round(t.micros, 1) for t in self.timings},
            "inspect_response": self.inspect_response,
        }
        if self.trace is not None:
            out["trace"] = [
                {"rule": t.rule, "matched": t.matched, "conditions": t.conditions}
                for t in self.trace
            ]
        return out
