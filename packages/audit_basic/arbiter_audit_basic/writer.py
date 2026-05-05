"""
AuditWriter — async, buffered, never blocks the decision hot path.

Decisions are enqueued via write_async() and flushed in batches:
  - whenever BATCH_SIZE items accumulate, or
  - at most every FLUSH_INTERVAL_S seconds (whichever comes first).

Dropped items (queue full) are counted and logged; they never raise.
"""
from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from arbiter_audit_basic.exceptions import AuditWriterNotStartedError
from arbiter_audit_basic.models import Decision
from arbiter_shared.verdicts import Verdict

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

BATCH_SIZE = 100
FLUSH_INTERVAL_S = 1.0
QUEUE_MAX = 10_000


class _DecisionPayload:
    __slots__ = (
        "id",
        "tenant_id",
        "agent_id",
        "action",
        "params",
        "verdict",
        "reason",
        "policy_version",
        "modules_invoked",
        "modules_degraded",
        "latency_ms",
        "issued_at",
        "request_metadata",
    )

    def __init__(
        self,
        *,
        id: uuid.UUID,
        tenant_id: uuid.UUID,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        verdict: str,
        reason: str | None,
        policy_version: str,
        modules_invoked: list[str],
        modules_degraded: dict[str, str],
        latency_ms: float,
        issued_at: datetime,
        request_metadata: dict[str, Any],
    ) -> None:
        self.id = id
        self.tenant_id = tenant_id
        self.agent_id = agent_id
        self.action = action
        self.params = params
        self.verdict = verdict
        self.reason = reason
        self.policy_version = policy_version
        self.modules_invoked = modules_invoked
        self.modules_degraded = modules_degraded
        self.latency_ms = latency_ms
        self.issued_at = issued_at
        self.request_metadata = request_metadata


class AuditWriter:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = session_factory
        self._queue: asyncio.Queue[_DecisionPayload] = asyncio.Queue(maxsize=QUEUE_MAX)
        self._task: asyncio.Task[None] | None = None
        self._dropped = 0

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._flush_loop(), name="audit_flush")

    async def stop(self) -> None:
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        # Drain remaining items
        await self._flush_all()

    def write_async(
        self,
        *,
        tenant_id: uuid.UUID,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        verdict: Verdict,
        request_metadata: dict[str, Any],
    ) -> None:
        if self._task is None:
            raise AuditWriterNotStartedError("call start() before write_async()")
        payload = _DecisionPayload(
            id=verdict.request_id,
            tenant_id=tenant_id,
            agent_id=agent_id,
            action=action,
            params=params,
            verdict=verdict.type.value,
            reason=verdict.reason,
            policy_version=verdict.policy_version,
            modules_invoked=verdict.modules_invoked,
            modules_degraded=verdict.modules_degraded,
            latency_ms=verdict.latency_ms,
            issued_at=verdict.issued_at,
            request_metadata=request_metadata,
        )
        try:
            self._queue.put_nowait(payload)
        except asyncio.QueueFull:
            self._dropped += 1
            logger.warning("audit_queue_full", dropped_total=self._dropped)

    async def _flush_loop(self) -> None:
        while True:
            batch: list[_DecisionPayload] = []
            deadline = asyncio.get_event_loop().time() + FLUSH_INTERVAL_S
            while len(batch) < BATCH_SIZE:
                remaining = deadline - asyncio.get_event_loop().time()
                if remaining <= 0:
                    break
                try:
                    item = await asyncio.wait_for(self._queue.get(), timeout=remaining)
                    batch.append(item)
                except asyncio.TimeoutError:
                    break
            if batch:
                await self._write_batch(batch)

    async def _flush_all(self) -> None:
        batch: list[_DecisionPayload] = []
        while not self._queue.empty():
            try:
                batch.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        if batch:
            await self._write_batch(batch)

    async def _write_batch(self, batch: list[_DecisionPayload]) -> None:
        async with self._factory() as session:
            try:
                session.add_all(
                    Decision(
                        id=p.id,
                        tenant_id=p.tenant_id,
                        agent_id=p.agent_id,
                        action=p.action,
                        params=p.params,
                        verdict=p.verdict,
                        reason=p.reason,
                        policy_version=p.policy_version,
                        modules_invoked=p.modules_invoked,
                        modules_degraded=p.modules_degraded,
                        latency_ms=p.latency_ms,
                        issued_at=p.issued_at,
                        request_metadata=p.request_metadata,
                    )
                    for p in batch
                )
                await session.commit()
                logger.debug("audit_batch_written", count=len(batch))
            except Exception:
                await session.rollback()
                logger.exception("audit_batch_failed", count=len(batch))
