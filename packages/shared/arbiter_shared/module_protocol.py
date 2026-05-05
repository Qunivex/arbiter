from __future__ import annotations

from enum import Enum
from typing import Protocol, runtime_checkable

from pydantic import BaseModel

from arbiter_shared.context import DecisionContext


class HealthStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    DISABLED = "disabled"


class ModuleResult(BaseModel):
    success: bool
    value: dict[str, object]
    degraded: bool = False
    degraded_reason: str | None = None
    latency_ms: float = 0.0
    error: str | None = None


@runtime_checkable
class ArbiterModule(Protocol):
    id: str
    category: str
    dependencies: list[str]

    def default_config(self) -> dict[str, object]: ...
    def validate_config(self, config: dict[str, object]) -> tuple[bool, str | None]: ...
    async def is_healthy(self) -> HealthStatus: ...
    async def evaluate(self, ctx: DecisionContext, config: dict[str, object]) -> ModuleResult: ...
    async def degraded_evaluate(
        self, ctx: DecisionContext, config: dict[str, object], reason: str
    ) -> ModuleResult: ...
