"""Behavioral layer — deterministic anomaly escalation, no ML.

Two signals, both scoped to (tenant, agent, action) and both only for actions
matching the policy's `behavior.watch` globs:

  * novel action  — this agent has NEVER performed this watched action before.
                    A coding agent suddenly calling payments.payout is exactly
                    the goal-hijack shape; escalate to a human.
  * spike         — more than `max_calls` of a watched action inside
                    `window_seconds`. Catches "called delete_* 47 times in
                    5 minutes" even when each call is individually allowed.

Escalation is REQUIRE_APPROVAL (default) or DENY — fuzzier signals escalate
to a human rather than silently deciding, keeping verdicts predictable.

The BaselineStore protocol abstracts persistence: in-memory for tests,
SQLite-backed in production so baselines survive restarts.
"""
from __future__ import annotations

import fnmatch
import threading
from collections import defaultdict, deque
from typing import Protocol

from arbiter.engine.context import Ctx
from arbiter.engine.policy import BehaviorConfig


class BaselineStore(Protocol):
    def seen_before(self, key: str) -> bool:
        """Has this (tenant, agent, action) ever been observed? Marks it seen."""

    def hit(self, key: str, now: float, window_s: int) -> int:
        """Record one event; return the count within the trailing window."""


class InMemoryBaselineStore:
    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def seen_before(self, key: str) -> bool:
        with self._lock:
            if key in self._seen:
                return True
            self._seen.add(key)
            return False

    def hit(self, key: str, now: float, window_s: int) -> int:
        with self._lock:
            dq = self._events[key]
            dq.append(now)
            cutoff = now - window_s
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)


class BehaviorLayer:
    def __init__(self, store: BaselineStore | None = None) -> None:
        self.store = store or InMemoryBaselineStore()

    def check(self, ctx: Ctx, cfg: BehaviorConfig) -> tuple[str | None, str]:
        """Return (escalation_verdict | None, reason)."""
        if not cfg.enabled:
            return None, ""
        if cfg.watch and not any(
            fnmatch.fnmatchcase(ctx.action, g) for g in cfg.watch
        ):
            return None, ""

        key = f"{ctx.tenant_id}:{ctx.agent_id}:{ctx.action}"

        if cfg.novel_action is not None and not self.store.seen_before(key):
            return cfg.novel_action, (
                f"behavioral escalation: first-ever '{ctx.action}' by agent "
                f"'{ctx.agent_id}' (novel watched action)"
            )

        if cfg.spike is not None:
            n = self.store.hit(f"{key}:spike", ctx.now, cfg.spike.window_seconds)
            if n > cfg.spike.max_calls:
                return cfg.spike.escalate, (
                    f"behavioral escalation: {n} calls of '{ctx.action}' in "
                    f"{cfg.spike.window_seconds}s (> {cfg.spike.max_calls})"
                )
        return None, ""
