"""notes on hosts and services

Revision ID: 0002_notes
Revises: 0001_initial
Create Date: 2026-12-21
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0002_notes"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "notes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.Integer(), sa.ForeignKey("workspaces.id"), nullable=False),
        sa.Column("host_id", sa.Integer(), sa.ForeignKey("hosts.id"), nullable=False),
        sa.Column("service_id", sa.Integer(), sa.ForeignKey("services.id"), nullable=True),
        sa.Column("ntype", sa.String(length=128), nullable=False),
        sa.Column("data", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_notes_workspace_id", "notes", ["workspace_id"])
    op.create_index("ix_notes_host_id", "notes", ["host_id"])
    op.create_index("ix_notes_service_id", "notes", ["service_id"])


def downgrade() -> None:
    op.drop_index("ix_notes_service_id", table_name="notes")
    op.drop_index("ix_notes_host_id", table_name="notes")
    op.drop_index("ix_notes_workspace_id", table_name="notes")
    op.drop_table("notes")
