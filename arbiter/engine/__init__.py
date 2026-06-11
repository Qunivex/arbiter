"""The Arbiter decision engine — pure computation, no I/O.

Layers: freeze → rules → limits → content → behavior. See engine.py.
"""
from arbiter.engine.context import Ctx, Decision, Verdict
from arbiter.engine.engine import DecisionEngine
from arbiter.engine.linter import lint_policy, lint_source
from arbiter.engine.policy import Policy, load_policy

__all__ = [
    "Ctx", "Decision", "Verdict", "DecisionEngine",
    "Policy", "load_policy", "lint_policy", "lint_source",
]
