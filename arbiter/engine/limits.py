"""Rate & spend limits — sliding-window counters.

Catches what per-call rules cannot see: thousands of individually-allowed
calls (a runaway loop), or a stream of small refunds summing to a large one.

Counters live behind the CounterStore protocol. InMemoryCounterStore is
correct for a single process; SqliteCounterStore (arbiter.store.db) shares
counters across the PDP/admin/proxy processes.
"""
from __future__ import annotations

import threading
from collections import defaultdict, deque
from typing import Protocol

from arbiter.engine.conditions import resolve_field
from arbiter.engine.context import Ctx
from arbiter.engine.policy import Limit

_MINUTE = 60
_DAY = 86_400


class CounterStore(Protocol):
    def hit(self, key: str, now: float, window_s: int) -> int:
        """Record one event at `now`; return the count within the trailing window."""

    def add(self, key: str, now: float, window_s: int, amount: float) -> float:
        """Add `amount` at `now`; return the sum within the trailing window."""


class InMemoryCounterStore:
    """Thread-safe sliding-window counters. O(events in window) memory."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._amounts: dict[str, deque[tuple[float, float]]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, now: float, window_s: int) -> int:
        with self._lock:
            dq = self._events[key]
            dq.append(now)
            cutoff = now - window_s
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq)

    def add(self, key: str, now: float, window_s: int, amount: float) -> float:
        with self._lock:
            dq = self._amounts[key]
            dq.append((now, amount))
            cutoff = now - window_s
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            return sum(a for _, a in dq)


def _num(value: object) -> float | None:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


class LimitLayer:
    def __init__(self, store: CounterStore | None = None) -> None:
        self.store = store or InMemoryCounterStore()

    def check(self, ctx: Ctx, limit: Limit) -> tuple[bool, str]:
        """Return (ok, reason). ok=False means the limit is exceeded -> DENY."""
        base = f"{ctx.tenant_id}:{ctx.agent_id}:{ctx.action}"

        if limit.calls_per_min is not None:
            n = self.store.hit(f"{base}:min", ctx.now, _MINUTE)
            if n > limit.calls_per_min:
                return False, f"rate limit: {n} calls/min > {limit.calls_per_min} for {ctx.action}"

        if limit.calls_per_day is not None:
            n = self.store.hit(f"{base}:day", ctx.now, _DAY)
            if n > limit.calls_per_day:
                return False, f"rate limit: {n} calls/day > {limit.calls_per_day} for {ctx.action}"

        if limit.sum_field is not None and limit.sum_per_day_max is not None:
            amount = _num(resolve_field(limit.sum_field, ctx))
            if amount is not None:
                total = self.store.add(f"{base}:sum:{limit.sum_field}", ctx.now, _DAY, amount)
                if total > limit.sum_per_day_max:
                    return False, (
                        f"spend limit: {limit.sum_field} sum {total:g}/day"
                        f" > {limit.sum_per_day_max:g}"
                    )
        return True, ""
