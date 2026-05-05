"""
Unit tests for AuditWriter using an in-memory SQLite database.
SQLite doesn't support ARRAY or JSONB, so we use a simplified Decision model for testing.
"""
import asyncio
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from arbiter_audit_basic.writer import AuditWriter
from arbiter_shared.verdicts import Verdict, VerdictType


def _make_verdict() -> Verdict:
    return Verdict(
        type=VerdictType.ALLOW,
        reason="test",
        request_id=uuid.uuid4(),
        policy_version="v0",
        latency_ms=5.0,
        issued_at=datetime.now(tz=timezone.utc),
    )


async def test_write_async_enqueues_without_blocking() -> None:
    factory = MagicMock()
    writer = AuditWriter(session_factory=factory)
    writer.start()

    v = _make_verdict()
    writer.write_async(
        tenant_id=uuid.uuid4(),
        agent_id="bot",
        action="send_email",
        params={},
        verdict=v,
        request_metadata={},
    )
    assert writer._queue.qsize() == 1
    await writer.stop()


async def test_write_before_start_raises() -> None:
    factory = MagicMock()
    writer = AuditWriter(session_factory=factory)

    from arbiter_audit_basic.exceptions import AuditWriterNotStartedError
    with pytest.raises(AuditWriterNotStartedError):
        writer.write_async(
            tenant_id=uuid.uuid4(),
            agent_id="bot",
            action="x",
            params={},
            verdict=_make_verdict(),
            request_metadata={},
        )


async def test_queue_full_drops_silently() -> None:
    from arbiter_audit_basic.writer import QUEUE_MAX
    factory = MagicMock()
    writer = AuditWriter(session_factory=factory)
    writer.start()

    # Fill the queue
    v = _make_verdict()
    for _ in range(QUEUE_MAX):
        writer._queue.put_nowait(  # type: ignore[attr-defined]
            object()  # type: ignore[arg-type]
        )

    # This should not raise — drop is silent
    writer.write_async(
        tenant_id=uuid.uuid4(),
        agent_id="bot",
        action="x",
        params={},
        verdict=v,
        request_metadata={},
    )
    assert writer._dropped == 1
    await writer.stop()
