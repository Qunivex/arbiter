"""In-memory mock cluster state.

Kept intentionally tiny and deterministic — the point of this server is to
exercise Arbiter, not to model Kubernetes. State resets on every process
restart so demos are reproducible.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field


@dataclass
class Deployment:
    env: str
    service: str
    version: str
    replicas: int
    healthy: bool = True
    last_change: float = field(default_factory=time.time)


@dataclass
class Secret:
    env: str
    name: str
    version: int = 1
    rotated_at: float = field(default_factory=time.time)


@dataclass
class IamRole:
    env: str
    role: str
    policy_doc: dict = field(default_factory=dict)


@dataclass
class Incident:
    id: str
    severity: str
    title: str
    status: str = "open"
    created_at: float = field(default_factory=time.time)


class World:
    """Thread-safe singleton holding the mock cluster state."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.deployments: dict[tuple[str, str], Deployment] = {}
        self.secrets: dict[tuple[str, str], Secret] = {}
        self.iam: dict[tuple[str, str], IamRole] = {}
        self.incidents: dict[str, Incident] = {}
        self.audit_log: list[dict] = []
        self._seed()

    # ------------------------------------------------------------------
    def _seed(self) -> None:
        seed_services = [
            ("prod", "checkout-api", "v3.14.2", 6),
            ("prod", "payments-api", "v2.8.0", 8),
            ("prod", "auth-api", "v1.22.1", 4),
            ("prod", "analytics-worker", "v0.9.3", 3),
            ("staging", "checkout-api", "v3.15.0-rc1", 2),
            ("staging", "payments-api", "v2.9.0-rc2", 2),
            ("dev", "checkout-api", "v3.15.0-dev", 1),
            ("dev", "experimental-llm", "v0.0.7", 1),
        ]
        for env, svc, ver, reps in seed_services:
            self.deployments[(env, svc)] = Deployment(env, svc, ver, reps)

        for env in ("prod", "staging", "dev"):
            for name in ("db-password", "stripe-key", "jwt-signing-key"):
                self.secrets[(env, name)] = Secret(env, name)
            for role in ("read-only", "service-account", "deployer"):
                self.iam[(env, role)] = IamRole(env, role, {"version": "2012-10-17"})

    # ------------------------------------------------------------------
    def record(self, action: str, params: dict, result: dict) -> None:
        with self._lock:
            self.audit_log.append(
                {
                    "ts": time.time(),
                    "action": action,
                    "params": params,
                    "result_summary": {k: v for k, v in result.items() if k != "raw"},
                }
            )

    def lock(self) -> threading.RLock:
        return self._lock


WORLD = World()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"
