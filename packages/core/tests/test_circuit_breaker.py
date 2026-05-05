import asyncio

import pytest

from arbiter_core.circuit_breaker import CircuitBreaker, CircuitBreakerConfig, CircuitState
from arbiter_shared.exceptions import CircuitOpenError


@pytest.fixture
def breaker() -> CircuitBreaker:
    cfg = CircuitBreakerConfig(
        failure_threshold=3,
        failure_rate_threshold=0.5,
        rolling_window_size=10,
        timeout_ms=200,
        recovery_time_ms=100,
        success_threshold=2,
    )
    return CircuitBreaker("test", cfg)


async def _ok() -> str:
    return "ok"


async def _fail() -> str:
    raise ValueError("boom")


async def _slow() -> str:
    await asyncio.sleep(10)
    return "slow"


async def test_starts_closed(breaker: CircuitBreaker) -> None:
    assert breaker.state == CircuitState.CLOSED


async def test_success_stays_closed(breaker: CircuitBreaker) -> None:
    result = await breaker.call(_ok)
    assert result == "ok"
    assert breaker.state == CircuitState.CLOSED


async def test_opens_after_failures(breaker: CircuitBreaker) -> None:
    for _ in range(3):
        with pytest.raises(ValueError):
            await breaker.call(_fail)
    assert breaker.state == CircuitState.OPEN


async def test_open_raises_circuit_open_error(breaker: CircuitBreaker) -> None:
    for _ in range(3):
        with pytest.raises(ValueError):
            await breaker.call(_fail)
    with pytest.raises(CircuitOpenError):
        await breaker.call(_ok)


async def test_half_open_after_recovery_time(breaker: CircuitBreaker) -> None:
    for _ in range(3):
        with pytest.raises(ValueError):
            await breaker.call(_fail)
    assert breaker.state == CircuitState.OPEN

    # Force recovery time to have elapsed
    import time
    breaker._opened_at = time.monotonic() - 1.0  # type: ignore[attr-defined]

    # Next call should attempt (half-open) — fails again → stays open
    with pytest.raises(ValueError):
        await breaker.call(_fail)
    assert breaker.state == CircuitState.OPEN


async def test_closes_after_successes_in_half_open(breaker: CircuitBreaker) -> None:
    import time

    for _ in range(3):
        with pytest.raises(ValueError):
            await breaker.call(_fail)

    breaker._opened_at = time.monotonic() - 1.0  # type: ignore[attr-defined]

    # Transition to half-open by calling successfully
    breaker.state = CircuitState.HALF_OPEN
    await breaker.call(_ok)
    await breaker.call(_ok)
    assert breaker.state == CircuitState.CLOSED
