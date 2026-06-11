"""Add upstream_url to api_keys"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_api_key_upstream_url"
down_revision = "0004_agent_keys_and_tenant_auth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("api_keys", sa.Column("upstream_url", sa.Text, nullable=True))


def downgrade() -> None:
    op.drop_column("api_keys", "upstream_url")
