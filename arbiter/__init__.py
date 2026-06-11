"""Arbiter — a zero-dependency action-governance blackbox for AI agents.

Every tool call an agent makes flows through Arbiter, which checks it against
a tenant-scoped policy and returns ALLOW, DENY, TRANSFORM, or REQUIRE_APPROVAL.
Fail-closed: ambiguity, errors, and outages resolve to DENY.

The package is pure Python stdlib (PyYAML optional, for YAML policies).
Run the whole platform with:  python -m arbiter run
"""
from arbiter.engine.context import Ctx, Decision, Verdict
from arbiter.engine.engine import DecisionEngine
from arbiter.engine.policy import Policy, load_policy

__version__ = "1.0.0"

__all__ = ["Ctx", "Decision", "Verdict", "DecisionEngine", "Policy", "load_policy", "__version__"]
