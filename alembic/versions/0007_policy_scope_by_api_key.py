"""Re-scope policy_bundles uniqueness from agent_name to api_key_id.

Migration 0003 created partial unique indexes keyed on `agent_name`, but the
service layer has since moved to per-API-key policies (api_key_id column added
in an earlier migration). Those old indexes still treated every modern upload
as "tenant-wide" (because agent_name is always NULL now), which broke:

  - uploading the same version under a different API key
    → idx uq_policy_tenant_version_global
  - activating a second key's policy
    → idx_policy_active_global

This migration drops the agent_name-scoped indexes and replaces them with
api_key_id-scoped equivalents, then drops the now-dead agent_name column.
"""
from __future__ import annotations

from alembic import op

revision = "0007_policy_scope_by_api_key"
down_revision = "0006_audit_api_key_id"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Drop the agent_name-scoped indexes from migration 0003.
    op.execute("DROP INDEX IF EXISTS uq_policy_tenant_version_global")
    op.execute("DROP INDEX IF EXISTS uq_policy_agent_version")
    op.execute("DROP INDEX IF EXISTS idx_policy_active_global")
    op.execute("DROP INDEX IF EXISTS idx_policy_active_agent")

    # Version uniqueness scoped to (tenant, api_key).
    # Tenant-wide bundles (api_key_id IS NULL) keep their own namespace so the
    # operator can still upload a tenant-default policy if they ever want one.
    op.execute(
        "CREATE UNIQUE INDEX uq_policy_tenant_version "
        "ON policy_bundles (tenant_id, version) "
        "WHERE api_key_id IS NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_policy_api_key_version "
        "ON policy_bundles (tenant_id, api_key_id, version) "
        "WHERE api_key_id IS NOT NULL"
    )

    # At most one ACTIVE policy per (tenant, api_key), and at most one
    # active tenant-wide fallback.
    op.execute(
        "CREATE UNIQUE INDEX idx_policy_active_tenant "
        "ON policy_bundles (tenant_id) "
        "WHERE is_active = TRUE AND api_key_id IS NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX idx_policy_active_api_key "
        "ON policy_bundles (tenant_id, api_key_id) "
        "WHERE is_active = TRUE AND api_key_id IS NOT NULL"
    )

    # agent_name has been replaced by api_key_id; drop the dead column.
    op.drop_column("policy_bundles", "agent_name")


def downgrade() -> None:
    # Recreate agent_name (nullable, dead data not restored).
    import sqlalchemy as sa
    op.add_column("policy_bundles", sa.Column("agent_name", sa.Text, nullable=True))

    op.execute("DROP INDEX IF EXISTS idx_policy_active_api_key")
    op.execute("DROP INDEX IF EXISTS idx_policy_active_tenant")
    op.execute("DROP INDEX IF EXISTS uq_policy_api_key_version")
    op.execute("DROP INDEX IF EXISTS uq_policy_tenant_version")

    # Recreate the 0003 indexes.
    op.execute(
        "CREATE UNIQUE INDEX uq_policy_tenant_version_global "
        "ON policy_bundles (tenant_id, version) WHERE agent_name IS NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_policy_agent_version "
        "ON policy_bundles (tenant_id, agent_name, version) WHERE agent_name IS NOT NULL"
    )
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
