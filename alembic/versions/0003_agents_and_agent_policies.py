"""agents table; agent_name scoping on policy_bundles for per-agent policies"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_agents_and_agent_policies"
down_revision = "0002_audit_resolution_fields"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── agents ────────────────────────────────────────────────────────────
    # First-class entities identified by `name` (the string used as agent_id
    # in decisions / approval requests), scoped to a tenant.
    op.create_table(
        "agents",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.Text, nullable=False),
        sa.Column("display_name", sa.Text, nullable=True),
        sa.Column("status", sa.Text, nullable=False, server_default="active"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("idx_agents_tenant", "agents", ["tenant_id", "status"])
    op.create_unique_constraint("uq_agents_tenant_name", "agents", ["tenant_id", "name"])

    # ── policy_bundles: agent_name ────────────────────────────────────────
    # NULL  → tenant-wide policy (existing behaviour, lookup fallback).
    # Non-NULL → agent-specific policy; takes priority over tenant-wide
    #            when the PDP evaluates a decision for that agent.
    op.add_column(
        "policy_bundles",
        sa.Column("agent_name", sa.Text, nullable=True),
    )

    # Replace the old (tenant_id, version) unique constraint with two
    # partial unique indexes so NULLs are handled correctly in Postgres
    # (NULL != NULL in unique indexes by default).
    op.drop_constraint("uq_policy_tenant_version", "policy_bundles", type_="unique")
    op.execute(
        "CREATE UNIQUE INDEX uq_policy_tenant_version_global "
        "ON policy_bundles (tenant_id, version) WHERE agent_name IS NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_policy_agent_version "
        "ON policy_bundles (tenant_id, agent_name, version) WHERE agent_name IS NOT NULL"
    )

    # Replace active-policy index with two partial unique indexes:
    # at most one active tenant-wide bundle, and at most one active bundle
    # per (tenant, agent_name) pair.
    op.drop_index("idx_policy_active", table_name="policy_bundles")
    op.execute(
        "CREATE UNIQUE INDEX idx_policy_active_global "
        "ON policy_bundles (tenant_id) "
        "WHERE is_active = TRUE AND agent_name IS NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX idx_policy_active_agent "
        "ON policy_bundles (tenant_id, agent_name) "
        "WHERE is_active = TRUE AND agent_name IS NOT NULL"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS idx_policy_active_agent")
    op.execute("DROP INDEX IF EXISTS idx_policy_active_global")
    op.create_index(
        "idx_policy_active",
        "policy_bundles",
        ["tenant_id"],
        postgresql_where=sa.text("is_active = TRUE"),
    )
    op.execute("DROP INDEX IF EXISTS uq_policy_agent_version")
    op.execute("DROP INDEX IF EXISTS uq_policy_tenant_version_global")
    op.create_unique_constraint(
        "uq_policy_tenant_version", "policy_bundles", ["tenant_id", "version"]
    )
    op.drop_column("policy_bundles", "agent_name")
    op.drop_constraint("uq_agents_tenant_name", "agents", type_="unique")
    op.drop_index("idx_agents_tenant", table_name="agents")
    op.drop_table("agents")
