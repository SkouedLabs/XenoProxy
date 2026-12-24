"""Investigations: case tasks, custom node kinds and declared HTTP enrichers.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0028
Revises: 0027
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.core import schema_guards as guards

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB


def _stamp(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def upgrade() -> None:
    guards.create_table(
        "investigation_tasks",
        sa.Column("id", UUID, primary_key=True),
        sa.Column(
            "investigation_id",
            UUID,
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("done", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.String(128), nullable=False),
        _stamp("created_at"),
        sa.Column("done_by", sa.String(128)),
        sa.Column("done_at", sa.DateTime(timezone=True)),
    )
    guards.create_index(
        "ix_investigation_tasks_investigation_id", "investigation_tasks", ["investigation_id"]
    )
    guards.create_table(
        "investigation_kinds",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("name", sa.String(32), nullable=False, unique=True),
        sa.Column("label", sa.String(64), nullable=False),
        sa.Column("icon", sa.String(32), nullable=False),
        sa.Column("colour", sa.String(16), nullable=False),
        sa.Column("fields", JSONB, nullable=False, server_default="[]"),
        sa.Column("created_by", sa.String(128), nullable=False),
        _stamp("created_at"),
    )
    guards.create_table(
        "investigation_templates",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("name", sa.String(48), nullable=False, unique=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("spec", JSONB, nullable=False),
        sa.Column("secrets", JSONB, nullable=False, server_default="{}"),
        sa.Column("created_by", sa.String(128), nullable=False),
        _stamp("created_at"),
        _stamp("updated_at"),
    )


def downgrade() -> None:
    for table in ("investigation_templates", "investigation_kinds", "investigation_tasks"):
        if guards.has_table(table):
            op.drop_table(table)
