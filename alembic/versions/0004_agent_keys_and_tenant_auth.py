"""agent_id+status on api_keys; api_key_id on policy_bundles; access_password_hash on tenants"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004_agent_keys_and_tenant_auth"
down_revision = "0003_agents_and_agent_policies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── api_keys: link to agent + explicit status ─────────────────────────
    op.add_column(
        "api_keys",
        sa.Column(
            "agent_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agents.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "api_keys",
        sa.Column("status", sa.Text, nullable=False, server_default="active"),
    )
    op.create_index("idx_api_keys_agent", "api_keys", ["agent_id"])

    # ── policy_bundles: link to api_key for per-key policy scoping ────────
    op.add_column(
        "policy_bundles",
        sa.Column(
            "api_key_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("api_keys.id", ondelete="CASCADE"),
            nullable=True,
        ),
    )
    # Unique: at most one active policy per api_key
    op.execute(
        "CREATE UNIQUE INDEX idx_policy_active_key "
        "ON policy_bundles (api_key_id) "
        "WHERE is_active = TRUE AND api_key_id IS NOT NULL"
    )
    # Unique version per (tenant, api_key)
    op.execute(
        "CREATE UNIQUE INDEX uq_policy_key_version "
        "ON policy_bundles (api_key_id, version) WHERE api_key_id IS NOT NULL"
    )

    # ── tenants: optional access password ────────────────────────────────
    op.add_column(
        "tenants",
        sa.Column("access_password_hash", sa.Text, nullable=True),
    )


def downgrade() -> None:
    op.drop_column("tenants", "access_password_hash")
    op.execute("DROP INDEX IF EXISTS uq_policy_key_version")
    op.execute("DROP INDEX IF EXISTS idx_policy_active_key")
    op.drop_column("policy_bundles", "api_key_id")
    op.drop_index("idx_api_keys_agent", table_name="api_keys")
    op.drop_column("api_keys", "status")
    op.drop_column("api_keys", "agent_id")
