from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, Text
from sqlalchemy import UUID as SQLUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

# Note: ApiKey.agent_id stores the agent UUID but we don't declare a SQLAlchemy-level
# FK to the agents table here because Agent lives in a different DeclarativeBase
# (AgentBase). The FK constraint exists in the actual DB migration — this is just
# the ORM model, which only needs to know its own base's tables.


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(
        SQLUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=datetime.utcnow
    )
    access_password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)

    api_keys: Mapped[list[ApiKey]] = relationship(
        "ApiKey", back_populates="tenant", lazy="select", cascade="all, delete-orphan"
    )

    def is_active(self) -> bool:
        return self.status == "active"

    def has_password(self) -> bool:
        return self.access_password_hash is not None


class ApiKey(Base):
    __tablename__ = "api_keys"
    __table_args__ = (
        Index(
            "idx_api_keys_lookup",
            "key_lookup",
            postgresql_where="revoked_at IS NULL",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        SQLUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        SQLUUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[uuid.UUID | None] = mapped_column(SQLUUID(as_uuid=True), nullable=True)
    upstream_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    # HMAC-SHA256 hex digest of the raw key (constant-time lookup, no bcrypt scan)
    key_lookup: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    name: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=datetime.utcnow
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    tenant: Mapped[Tenant] = relationship("Tenant", back_populates="api_keys")

    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def is_usable(self) -> bool:
        return self.revoked_at is None and self.status == "active"
