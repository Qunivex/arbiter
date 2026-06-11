"""Agent model and service.

Agents are first-class entities identified by a name string (the same value
that flows through decisions/approvals as agent_id) and scoped to a tenant.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import structlog
from sqlalchemy import DateTime, Index, Text, delete, select
from sqlalchemy import UUID as SQLUUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from arbiter_policy.models import PolicyBundleRecord
from arbiter_tenancy.models import ApiKey

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

_VALID_STATUSES = {"active", "inactive"}


class AgentBase(DeclarativeBase):
    pass


class Agent(AgentBase):
    __tablename__ = "agents"
    __table_args__ = (Index("idx_agents_tenant", "tenant_id", "status"),)

    id: Mapped[uuid.UUID] = mapped_column(
        SQLUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(SQLUUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    display_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(tz=timezone.utc),
    )


class AgentNotFoundError(Exception):
    pass


class AgentService:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        tenant_id: uuid.UUID,
        name: str,
        display_name: str | None = None,
    ) -> Agent:
        agent = Agent(tenant_id=tenant_id, name=name, display_name=display_name)
        self._session.add(agent)
        await self._session.flush()
        logger.info("agent_created", id=str(agent.id), name=name, tenant_id=str(tenant_id))
        return agent

    async def get(self, agent_id: uuid.UUID) -> Agent:
        result = await self._session.execute(
            select(Agent).where(Agent.id == agent_id)
        )
        agent = result.scalar_one_or_none()
        if agent is None:
            raise AgentNotFoundError(f"agent {agent_id} not found")
        return agent

    async def get_by_name(self, tenant_id: uuid.UUID, name: str) -> Agent | None:
        result = await self._session.execute(
            select(Agent).where(Agent.tenant_id == tenant_id, Agent.name == name)
        )
        return result.scalar_one_or_none()

    async def list(self, tenant_id: uuid.UUID) -> list[Agent]:
        result = await self._session.execute(
            select(Agent)
            .where(Agent.tenant_id == tenant_id)
            .order_by(Agent.created_at.asc())
        )
        return list(result.scalars().all())

    async def set_status(self, agent_id: uuid.UUID, status: str) -> Agent:
        if status not in _VALID_STATUSES:
            raise ValueError(f"invalid status '{status}'; must be one of {_VALID_STATUSES}")
        agent = await self.get(agent_id)
        agent.status = status
        await self._session.flush()
        logger.info("agent_status_updated", id=str(agent_id), status=status)
        return agent

    async def update(
        self,
        agent_id: uuid.UUID,
        *,
        display_name: str | None = ...,  # type: ignore[assignment]
        status: str | None = None,
    ) -> Agent:
        agent = await self.get(agent_id)
        if display_name is not ...:
            agent.display_name = display_name
        if status is not None:
            if status not in _VALID_STATUSES:
                raise ValueError(f"invalid status '{status}'")
            agent.status = status
        # NOTE: status changes do NOT cascade to api_keys or policies. The
        # auth layer (`resolve_tenant_from_api_key`) walks the parent chain
        # and rejects if any link is inactive, so reactivating the agent
        # restores only the keys that were already active before — no need
        # to remember a "previous status".
        await self._session.flush()
        return agent

    async def delete(self, agent_id: uuid.UUID) -> None:
        agent = await self.get(agent_id)
        # Cascade delete: policies → api_keys → agent.
        # Collect the agent's api_key IDs first so we can purge their policies.
        key_ids = list(
            (await self._session.execute(
                select(ApiKey.id).where(ApiKey.agent_id == agent_id)
            )).scalars().all()
        )
        if key_ids:
            await self._session.execute(
                delete(PolicyBundleRecord).where(PolicyBundleRecord.api_key_id.in_(key_ids))
            )
            await self._session.execute(delete(ApiKey).where(ApiKey.id.in_(key_ids)))
        await self._session.delete(agent)
        await self._session.flush()
        logger.info("agent_deleted", id=str(agent_id), keys_purged=len(key_ids))
