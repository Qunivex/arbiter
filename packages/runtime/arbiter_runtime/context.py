"""Primitive, dependency-free context and verdict types for the runtime layers.

These mirror the values of arbiter_shared.VerdictType / DecisionContext but carry
no pydantic / DB dependency, so the layers are usable anywhere. The PDP adapter
(arbiter_runtime.adapter) converts to/from the pydantic models.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    TRANSFORM = "TRANSFORM"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class RuntimeContext:
    """Everything a decision layer is allowed to see about one action."""

    tenant_id: str
    agent_id: str
    action: str
    params: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    session_id: str = "default"
    # Unix epoch seconds; injected so every layer in one decision sees the same
    # instant (fixes the per-condition now() drift noted in docs/00_ASSESSMENT §Low).
    now: float = field(default_factory=time.time)


@dataclass
class LayerTiming:
    layer: str
    micros: float


@dataclass
class RuntimeVerdict:
    decision: Decision
    reason: str
    matched_layer: str = ""
    matched_rule: str = ""
    transformed_params: dict[str, Any] | None = None
    # Names of detectors / fields that fired (e.g. ["aws_secret_key", "params.note"]).
    findings: list[str] = field(default_factory=list)
    timings: list[LayerTiming] = field(default_factory=list)

    @property
    def total_micros(self) -> float:
        return sum(t.micros for t in self.timings)

    @property
    def allowed(self) -> bool:
        return self.decision in (Decision.ALLOW, Decision.TRANSFORM)

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "matched_layer": self.matched_layer,
            "matched_rule": self.matched_rule,
            "transformed_params": self.transformed_params,
            "findings": self.findings,
            "latency_us": round(self.total_micros, 1),
            "layer_timings_us": {t.layer: round(t.micros, 1) for t in self.timings},
        }
