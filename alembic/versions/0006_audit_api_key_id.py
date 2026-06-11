"""Add api_key_id to decisions and manual_approval_audit so the UI can filter by key."""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0006_audit_api_key_id"
down_revision = "0005_api_key_upstream_url"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "decisions",
        sa.Column("api_key_id", sa.dialects.postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_index(
        "idx_decisions_api_key",
        "decisions",
        ["tenant_id", "api_key_id", "issued_at"],
    )

    op.add_column(
        "manual_approval_audit",
        sa.Column("api_key_id", sa.dialects.postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_index(
        "idx_manual_approval_audit_api_key",
        "manual_approval_audit",
        ["tenant_id", "api_key_id", "resolved_at"],
    )

    op.add_column(
        "approval_requests",
        sa.Column("api_key_id", sa.dialects.postgresql.UUID(as_uuid=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("approval_requests", "api_key_id")
    op.drop_index("idx_manual_approval_audit_api_key", table_name="manual_approval_audit")
    op.drop_column("manual_approval_audit", "api_key_id")
    op.drop_index("idx_decisions_api_key", table_name="decisions")
    op.drop_column("decisions", "api_key_id")
