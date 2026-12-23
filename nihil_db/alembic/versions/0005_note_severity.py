"""note severity (info, low, medium, high, critical)

Revision ID: 0005_note_severity
Revises: 0004_roles
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0005_note_severity"
down_revision = "0004_roles"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("notes", sa.Column("severity", sa.String(length=16), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("notes") as batch:
        batch.drop_column("severity")
