"""
Circuit breaker with rolling-window failure tracking.
States: CLOSED → OPEN → HALF_OPEN → CLOSED.
All state transitions are logged via structlog.
"""
from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Coroutine, TypeVar

import structlog

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

T = TypeVar("T")


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreakerConfig:
    failure_threshold: int = 5
    failure_rate_threshold: float = 0.5
    rolling_window_size: int = 100
    timeout_ms: int = 50
    recovery_time_ms: int = 30_000
    success_threshold: int = 3


class CircuitBreaker:
    def __init__(self, name: str, config: CircuitBreakerConfig | None = None) -> None:
        self.name = name
        self.config = config or CircuitBreakerConfig()
        self.state = CircuitState.CLOSED
        self._results: deque[bool] = deque(maxlen=self.config.rolling_window_size)
        self._consecutive_successes = 0
        self._opened_at: float | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def call(
        self,
        fn: Callable[[], Coroutine[Any, Any, T]],
        timeout_ms: int | None = None,
    ) -> T:
        timeout_s = (timeout_ms or self.config.timeout_ms) / 1000.0

        if self.state == CircuitState.OPEN:
            if self._should_attempt_reset():
                self._transition(CircuitState.HALF_OPEN)
            else:
                from arbiter_shared.exceptions import CircuitOpenError
                raise CircuitOpenError(f"circuit '{self.name}' is open")

        try:
            result = await asyncio.wait_for(fn(), timeout=timeout_s)
            self._record_success()
            return result
        except (asyncio.TimeoutError, Exception) as exc:
            self._record_failure()
            raise

    # ------------------------------------------------------------------
    # Internal state machine
    # ------------------------------------------------------------------

    def _should_attempt_reset(self) -> bool:
        if self._opened_at is None:
            return False
        elapsed_ms = (time.monotonic() - self._opened_at) * 1000
        return elapsed_ms >= self.config.recovery_time_ms

    def _record_success(self) -> None:
        self._results.append(True)
        if self.state == CircuitState.HALF_OPEN:
            self._consecutive_successes += 1
            if self._consecutive_successes >= self.config.success_threshold:
                self._transition(CircuitState.CLOSED)

    def _record_failure(self) -> None:
        self._results.append(False)
        self._consecutive_successes = 0
        if self.state == CircuitState.HALF_OPEN:
            self._transition(CircuitState.OPEN)
            return
        if self._should_open():
            self._transition(CircuitState.OPEN)

    def _should_open(self) -> bool:
        if len(self._results) < self.config.failure_threshold:
            return False
        failures = sum(1 for r in self._results if not r)
        rate = failures / len(self._results)
        return failures >= self.config.failure_threshold and rate >= self.config.failure_rate_threshold

    def _transition(self, new_state: CircuitState) -> None:
        old_state = self.state
        self.state = new_state
        if new_state == CircuitState.OPEN:
            self._opened_at = time.monotonic()
            self._consecutive_successes = 0
        elif new_state == CircuitState.CLOSED:
            self._opened_at = None
            self._consecutive_successes = 0
            self._results.clear()
        logger.info(
            "circuit_breaker_transition",
            name=self.name,
            from_state=old_state.value,
            to_state=new_state.value,
        )
