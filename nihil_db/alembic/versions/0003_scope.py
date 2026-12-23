"""engagement scope per workspace

Revision ID: 0003_scope
Revises: 0002_notes
Create Date: 2026-12-21
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0003_scope"
down_revision = "0002_notes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Skip what exists, so a database built by create_all still reaches the later migrations.
    if sa.inspect(op.get_bind()).has_table("scope"):
        return
    op.create_table(
        "scope",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("network", sa.String(length=64), nullable=False),
        sa.Column("exclude", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("workspace_id", "network", name="uq_scope_workspace_network"),
    )
    op.create_index("ix_scope_workspace_id", "scope", ["workspace_id"])


def downgrade() -> None:
    op.drop_index("ix_scope_workspace_id", table_name="scope")
    op.drop_table("scope")
