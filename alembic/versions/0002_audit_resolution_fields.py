"""decisions: add resolved_by/approval_request_id; add manual_approval_audit table"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002_audit_resolution_fields"
down_revision = "0001_init"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Add audit linkage columns to the decisions table
    op.add_column(
        "decisions",
        sa.Column("resolved_by", sa.Text, nullable=True),
    )
    op.add_column(
        "decisions",
        sa.Column(
            "approval_request_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("approval_requests.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("idx_decisions_approval", "decisions", ["approval_request_id"])

    # Separate audit table specifically for manual approval/denial actions.
    # Every time an admin approves or denies a request this gets a row —
    # making it easy to query the full manual-review audit trail without
    # scanning the main decisions table.
    op.create_table(
        "manual_approval_audit",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "approval_request_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("approval_requests.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("agent_id", sa.Text, nullable=False),
        sa.Column("action", sa.Text, nullable=False),
        sa.Column("params", postgresql.JSONB, nullable=False, server_default="{}"),
        # 'approved' or 'denied'
        sa.Column("verdict", sa.Text, nullable=False),
        sa.Column("resolved_by", sa.Text, nullable=False),
        sa.Column("resolution_note", sa.Text, nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index(
        "idx_manual_approval_audit_tenant",
        "manual_approval_audit",
        ["tenant_id", "resolved_at"],
    )
    op.create_index(
        "idx_manual_approval_audit_request",
        "manual_approval_audit",
        ["approval_request_id"],
    )


def downgrade() -> None:
    op.drop_index("idx_manual_approval_audit_request", table_name="manual_approval_audit")
    op.drop_index("idx_manual_approval_audit_tenant", table_name="manual_approval_audit")
    op.drop_table("manual_approval_audit")
    op.drop_index("idx_decisions_approval", table_name="decisions")
    op.drop_column("decisions", "approval_request_id")
    op.drop_column("decisions", "resolved_by")
