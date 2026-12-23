"""hosts marked owned (compromised)

Revision ID: 0007_owned
Revises: 0006_last_seen
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0007_owned"
down_revision = "0006_last_seen"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "owned" in {c["name"] for c in sa.inspect(op.get_bind()).get_columns("hosts")}:
        return  # see 0003
    op.add_column("hosts", sa.Column("owned", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("hosts") as batch:
        batch.drop_column("owned")
