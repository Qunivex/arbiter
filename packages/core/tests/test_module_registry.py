import pytest

from arbiter_core.exceptions import ModuleNotFoundError
from arbiter_core.module_registry import ModuleRegistry
from arbiter_shared.context import DecisionContext
from arbiter_shared.module_protocol import ArbiterModule, HealthStatus, ModuleResult


class _StubModule:
    id = "stub"
    category = "optional"
    dependencies: list[str] = []

    def default_config(self) -> dict[str, object]:
        return {}

    def validate_config(self, config: dict[str, object]) -> tuple[bool, str | None]:
        return True, None

    async def is_healthy(self) -> HealthStatus:
        return HealthStatus.HEALTHY

    async def evaluate(self, ctx: DecisionContext, config: dict[str, object]) -> ModuleResult:
        return ModuleResult(success=True, value={})

    async def degraded_evaluate(
        self, ctx: DecisionContext, config: dict[str, object], reason: str
    ) -> ModuleResult:
        return ModuleResult(success=False, value={}, degraded=True, degraded_reason=reason)


def test_register_and_get() -> None:
    reg = ModuleRegistry()
    mod = _StubModule()
    reg.register(mod)
    assert reg.get("stub") is mod


def test_get_unknown_raises() -> None:
    reg = ModuleRegistry()
    with pytest.raises(ModuleNotFoundError):
        reg.get("unknown")


def test_contains() -> None:
    reg = ModuleRegistry()
    reg.register(_StubModule())
    assert "stub" in reg
    assert "other" not in reg


def test_list_ids() -> None:
    reg = ModuleRegistry()
    reg.register(_StubModule())
    assert reg.list_ids() == ["stub"]
