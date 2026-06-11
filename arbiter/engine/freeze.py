"""Emergency freeze — the kill switch.

Layer 0 of the decision chain: a frozen scope denies everything, overriding
every rule, transform, and pending approval. Steady-state intent lives in
policy; incident response lives here — at 3am nobody writes YAML.

Scopes, broadest first: TENANT > AGENT > API_KEY. A check is a DENY if ANY
scope covering the caller is frozen. Freeze/unfreeze carry actor + reason and
are audited by the admin server.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol


class FreezeScope(str, Enum):
    TENANT = "tenant"
    AGENT = "agent"
    API_KEY = "api_key"


@dataclass
class FreezeRecord:
    scope: FreezeScope
    value: str            # the tenant_id / agent_id / api_key_id frozen
    reason: str
    actor: str
    created_at: float = field(default_factory=time.time)


class FreezeStore(Protocol):
    def is_frozen(self, scope: FreezeScope, value: str) -> FreezeRecord | None: ...
    def put(self, rec: FreezeRecord) -> None: ...
    def remove(self, scope: FreezeScope, value: str) -> FreezeRecord | None: ...
    def all(self) -> list[FreezeRecord]: ...


class InMemoryFreezeStore:
    def __init__(self) -> None:
        self._frozen: dict[tuple[str, str], FreezeRecord] = {}
        self._lock = threading.Lock()

    def is_frozen(self, scope: FreezeScope, value: str) -> FreezeRecord | None:
        with self._lock:
            return self._frozen.get((scope.value, value))

    def put(self, rec: FreezeRecord) -> None:
        with self._lock:
            self._frozen[(rec.scope.value, rec.value)] = rec

    def remove(self, scope: FreezeScope, value: str) -> FreezeRecord | None:
        with self._lock:
            return self._frozen.pop((scope.value, value), None)

    def all(self) -> list[FreezeRecord]:
        with self._lock:
            return list(self._frozen.values())


class FreezeRegistry:
    """Thin wrapper over a FreezeStore with mandatory reasons."""

    def __init__(self, store: FreezeStore | None = None) -> None:
        self.store = store or InMemoryFreezeStore()

    def freeze(self, scope: FreezeScope, value: str, *, reason: str, actor: str) -> None:
        if not reason:
            raise ValueError("freeze requires a reason")
        self.store.put(FreezeRecord(scope=scope, value=value, reason=reason, actor=actor))

    def unfreeze(self, scope: FreezeScope, value: str, *, actor: str) -> bool:
        return self.store.remove(scope, value) is not None

    def check(
        self, *, tenant_id: str, agent_id: str, api_key_id: str | None
    ) -> FreezeRecord | None:
        for scope, value in (
            (FreezeScope.TENANT, tenant_id),
            (FreezeScope.AGENT, agent_id),
            (FreezeScope.API_KEY, api_key_id),
        ):
            if value is None:
                continue
            rec = self.store.is_frozen(scope, value)
            if rec is not None:
                return rec
        return None

    def list_all(self) -> list[FreezeRecord]:
        return self.store.all()
