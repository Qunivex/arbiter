"""arbiter_runtime — the layered runtime-safety core (MVP2).

Pure-stdlib, framework-agnostic decision layers that sit on top of the existing
first-match policy evaluator. Everything here takes primitive inputs
(action, params, agent_id, ...) and returns a RuntimeVerdict, so the same code
runs inside the FastAPI PDP, inside an embedded data-plane proxy, or inside the
offline simulation harness — no web framework, no database, no pydantic required.

Layer order (see docs/02_TARGET_ARCHITECTURE.md §5):

    0 freeze     -> emergency stop, overrides everything
    1 rules      -> first-match YAML policy (hardened, crash-proof)
    2 limits     -> sliding-window rate / spend caps
    3 content    -> secret / PII detection on params

State (counters, freeze registry) lives behind small Protocols with in-memory
implementations — correct for "a few agents in early stage"; swap for Redis in
production without touching the engine.
"""
from __future__ import annotations

from arbiter_runtime.context import Decision, RuntimeContext, RuntimeVerdict
from arbiter_runtime.engine import DecisionEngine
from arbiter_runtime.freeze import FreezeRegistry, FreezeScope
from arbiter_runtime.policy import RuntimePolicy, load_policy

__all__ = [
    "Decision",
    "RuntimeContext",
    "RuntimeVerdict",
    "DecisionEngine",
    "FreezeRegistry",
    "FreezeScope",
    "RuntimePolicy",
    "load_policy",
]
