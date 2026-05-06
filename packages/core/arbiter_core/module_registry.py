from __future__ import annotations

import structlog

from arbiter_core.exceptions import ModuleNotFoundError
from arbiter_shared.module_protocol import ArbiterModule

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class ModuleRegistry:
    def __init__(self) -> None:
        self._modules: dict[str, ArbiterModule] = {}

    def register(self, module: ArbiterModule) -> None:
        self._modules[module.id] = module
        logger.info("module_registered", module_id=module.id, category=module.category)

    def get(self, module_id: str) -> ArbiterModule:
        module = self._modules.get(module_id)
        if module is None:
            raise ModuleNotFoundError(module_id)
        return module

    def list_ids(self) -> list[str]:
        return list(self._modules.keys())

    def __contains__(self, module_id: str) -> bool:
        return module_id in self._modules
