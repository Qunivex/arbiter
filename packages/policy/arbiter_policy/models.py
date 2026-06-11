from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Index, Text
from sqlalchemy import UUID as SQLUUID
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class PolicyBase(DeclarativeBase):
    pass


class PolicyBundleRecord(PolicyBase):
    __tablename__ = "policy_bundles"
    # Uniqueness + at-most-one-active are enforced via partial indexes
    # scoped to api_key_id (see migration 0007). Same version string can
    # be reused across API keys; only one active policy per (tenant, key).
    __table_args__ = (Index("idx_policy_bundle_tenant", "tenant_id"),)

    id: Mapped[uuid.UUID] = mapped_column(
        SQLUUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        SQLUUID(as_uuid=True), nullable=False
    )
    # NULL  → tenant-wide fallback policy.
    # Non-NULL → applies exclusively to this API key.
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(SQLUUID(as_uuid=True), nullable=True)
    version: Mapped[str] = mapped_column(Text, nullable=False)
    yaml_source: Mapped[str] = mapped_column(Text, nullable=False)
    parsed_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=datetime.utcnow
    )
    uploaded_by: Mapped[str | None] = mapped_column(Text, nullable=True)
