"""ApprovalService + ApprovalRequest model.

When the policy verdict is REQUIRE_APPROVAL the PDP creates an ApprovalRequest
(status=pending) and returns its ID to the caller. The MCP proxy or operator UI
then polls until status moves to approved/denied/expired.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import structlog
from sqlalchemy import DateTime, Index, Text, select, update
from sqlalchemy import UUID as SQLUUID
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from arbiter_audit_basic.models import Decision, ManualApprovalAudit
from arbiter_shared.exceptions import ApprovalError

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class ApprovalBase(DeclarativeBase):
    pass


class ApprovalRequest(ApprovalBase):
    __tablename__ = "approval_requests"
    __table_args__ = (
        Index("idx_approvals_pending", "tenant_id", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        SQLUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(SQLUUID(as_uuid=True), nullable=False)
    agent_id: Mapped[str] = mapped_column(Text, nullable=False)
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(SQLUUID(as_uuid=True), nullable=True)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(tz=timezone.utc)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)


class ApprovalService:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        tenant_id: uuid.UUID,
        agent_id: str,
        action: str,
        params: dict[str, Any],
        reason: str,
        timeout_minutes: int,
        api_key_id: uuid.UUID | None = None,
    ) -> ApprovalRequest:
        req = ApprovalRequest(
            tenant_id=tenant_id,
            agent_id=agent_id,
            api_key_id=api_key_id,
            action=action,
            params=params,
            reason=reason,
            expires_at=datetime.now(tz=timezone.utc) + timedelta(minutes=timeout_minutes),
        )
        self._session.add(req)
        await self._session.flush()
        logger.info("approval_created", id=str(req.id), tenant_id=str(tenant_id))
        return req

    async def get(self, request_id: uuid.UUID) -> ApprovalRequest:
        result = await self._session.execute(
            select(ApprovalRequest).where(ApprovalRequest.id == request_id)
        )
        req = result.scalar_one_or_none()
        if req is None:
            raise ApprovalError(f"approval {request_id} not found")
        # Auto-expire if past TTL
        if req.status == "pending" and datetime.now(tz=timezone.utc) >= req.expires_at:
            req.status = "expired"
            req.resolved_at = datetime.now(tz=timezone.utc)
            await self._session.flush()
        return req

    async def list(
        self,
        *,
        tenant_id: uuid.UUID | None = None,
        status: str | None = None,
        agent_id: str | None = None,
        limit: int = 100,
    ) -> list[ApprovalRequest]:
        q = select(ApprovalRequest)
        if tenant_id:
            q = q.where(ApprovalRequest.tenant_id == tenant_id)
        if status:
            q = q.where(ApprovalRequest.status == status)
        if agent_id:
            q = q.where(ApprovalRequest.agent_id == agent_id)
        q = q.order_by(ApprovalRequest.created_at.desc()).limit(limit)
        result = await self._session.execute(q)
        return list(result.scalars().all())

    async def resolve(
        self,
        request_id: uuid.UUID,
        *,
        approved: bool,
        resolved_by: str,
        note: str | None = None,
    ) -> ApprovalRequest:
        req = await self.get(request_id)
        if req.status != "pending":
            raise ApprovalError(f"approval is already {req.status}")
        now = datetime.now(tz=timezone.utc)
        req.status = "approved" if approved else "denied"
        req.resolved_at = now
        req.resolved_by = resolved_by
        req.resolution_note = note

        verdict_str = "ALLOW" if approved else "DENY"
        reason_str = note or ("manual_approval_granted" if approved else "manual_approval_denied")

        # Write to the main decisions table (keeps the unified audit trail intact)
        self._session.add(
            Decision(
                id=uuid.uuid4(),
                tenant_id=req.tenant_id,
                agent_id=req.agent_id,
                api_key_id=req.api_key_id,
                action=req.action,
                params=req.params,
                verdict=verdict_str,
                reason=reason_str,
                policy_version="manual",
                latency_ms=0.0,
                issued_at=now,
                request_metadata={"source": "manual_approval"},
                resolved_by=resolved_by,
                approval_request_id=req.id,
            )
        )

        # Also write a dedicated row to manual_approval_audit so the full
        # manual-review history (who, when, why) is queryable on its own.
        self._session.add(
            ManualApprovalAudit(
                approval_request_id=req.id,
                tenant_id=req.tenant_id,
                agent_id=req.agent_id,
                api_key_id=req.api_key_id,
                action=req.action,
                params=req.params,
                verdict="approved" if approved else "denied",
                resolved_by=resolved_by,
                resolution_note=note,
                resolved_at=now,
            )
        )

        await self._session.flush()
        logger.info(
            "approval_resolved",
            id=str(request_id),
            status=req.status,
            resolved_by=resolved_by,
            resolved_at=now.isoformat(),
        )
        return req

    async def expire_pending(self) -> int:
        now = datetime.now(tz=timezone.utc)
        result = await self._session.execute(
            update(ApprovalRequest)
            .where(
                ApprovalRequest.status == "pending",
                ApprovalRequest.expires_at <= now,
            )
            .values(status="expired", resolved_at=now)
        )
        return result.rowcount or 0
