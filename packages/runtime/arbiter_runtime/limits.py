"""Rate & spend limits (Build Plan P2.1).

Catches the failure mode per-call rules cannot see: thousands of individually
allowed calls (a runaway loop or injection-driven exfiltration), or a stream of
small refunds that sum to a large one.

Counters live behind a CounterStore Protocol. The in-memory implementation is
correct for a single PDP / a few agents (early stage). Production swaps in a
Redis-backed store (sliding window via sorted sets) with no engine change.
"""
from __future__ import annotations

import threading
from collections import defaultdict, deque
from typing import Protocol

from arbiter_runtime.context import RuntimeContext
from arbiter_runtime.policy import Limit


class CounterStore(Protocol):
    def hit(self, key: str, now: float, window_s: int) -> int:
        """Record one event at `now` and return the count within the trailing window."""

    def add(self, key: str, now: float, window_s: int, amount: float) -> float:
        """Add `amount` at `now` and return the sum within the trailing window."""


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


_MINUTE = 60
_DAY = 86_400


def _num(value: object) -> float | None:
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


class LimitLayer:
    def __init__(self, store: CounterStore | None = None) -> None:
        self.store = store or InMemoryCounterStore()

    def check(self, ctx: RuntimeContext, limit: Limit) -> tuple[bool, str]:
        """Return (ok, reason). ok=False means the limit is exceeded -> DENY."""
        base = f"{ctx.tenant_id}:{ctx.agent_id}:{ctx.action}"

        if limit.calls_per_min is not None:
            n = self.store.hit(f"{base}:min", ctx.now, _MINUTE)
            if n > limit.calls_per_min:
                return False, (
                    f"rate limit: {n} calls/min > {limit.calls_per_min} "
                    f"for {ctx.action}"
                )

        if limit.calls_per_day is not None:
            n = self.store.hit(f"{base}:day", ctx.now, _DAY)
            if n > limit.calls_per_day:
                return False, (
                    f"rate limit: {n} calls/day > {limit.calls_per_day} "
                    f"for {ctx.action}"
                )

        if limit.sum_field is not None and limit.sum_per_day_max is not None:
            # sum_field looks like "params.amount"
            from arbiter_runtime.conditions import resolve_field

            raw = resolve_field(limit.sum_field, ctx)
            amount = _num(raw)
            if amount is not None:
                total = self.store.add(
                    f"{base}:sum:{limit.sum_field}", ctx.now, _DAY, amount
                )
                if total > limit.sum_per_day_max:
                    return False, (
                        f"spend limit: {limit.sum_field} sum {total:g}/day "
                        f"> {limit.sum_per_day_max:g}"
                    )

        return True, ""
