"""
Module registration at app startup.
Week 1: no modules registered — will be populated in Week 3.
"""
from __future__ import annotations

import structlog

from arbiter_core.module_registry import ModuleRegistry

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


def register_modules(registry: ModuleRegistry) -> None:
    logger.info("module_bootstrap_complete", registered=registry.list_ids())
