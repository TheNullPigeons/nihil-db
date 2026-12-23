"""last time an import saw each service and note

Revision ID: 0006_last_seen
Revises: 0005_note_severity
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0006_last_seen"
down_revision = "0005_note_severity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    for table in ("services", "notes"):
        if "last_seen" in {c["name"] for c in inspector.get_columns(table)}:
            continue  # see 0003
        op.add_column(table, sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True))
        op.execute(f"UPDATE {table} SET last_seen = created_at")


def downgrade() -> None:
    for table in ("services", "notes"):
        with op.batch_alter_table(table) as batch:
            batch.drop_column("last_seen")
