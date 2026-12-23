"""host roles (DC, ADCS, MSSQL...)

Revision ID: 0004_roles
Revises: 0003_scope
Create Date: 2026-12-21
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "0004_roles"
down_revision = "0003_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "roles" in {c["name"] for c in sa.inspect(op.get_bind()).get_columns("hosts")}:
        return  # see 0003
    op.add_column("hosts", sa.Column("roles", sa.String(length=255), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("hosts") as batch:
        batch.drop_column("roles")
