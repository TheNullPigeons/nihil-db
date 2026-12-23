"""host tags (smb-signing-off, laps-off, esc8...), one row per tag and source

Revision ID: 0008_host_tags
Revises: 0007_owned
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0008_host_tags"
down_revision = "0007_owned"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("host_tags"):
        return  # see 0003
    op.create_table(
        "host_tags",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("host_id", sa.Integer(), sa.ForeignKey("hosts.id"), nullable=False),
        sa.Column("tag", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("host_id", "tag", "source", name="uq_host_tag_source"),
    )
    op.create_index("ix_host_tags_host_id", "host_tags", ["host_id"])
    op.create_index("ix_host_tags_workspace_tag", "host_tags", ["workspace_id", "tag"])


def downgrade() -> None:
    op.drop_index("ix_host_tags_workspace_tag", table_name="host_tags")
    op.drop_index("ix_host_tags_host_id", table_name="host_tags")
    op.drop_table("host_tags")
