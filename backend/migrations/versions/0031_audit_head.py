"""Audit trail: keyed hashes and a signed copy of the last link.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0031
Revises: 0030
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.core import schema_guards as guards

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column(
        "audit_events",
        sa.Column("hash_version", sa.SmallInteger, nullable=False, server_default="1"),
    )
    guards.create_table(
        "audit_head",
        sa.Column("id", sa.SmallInteger, primary_key=True, autoincrement=False),
        sa.Column("seq", sa.BigInteger),
        sa.Column("entry_hash", sa.String(64)),
        sa.Column("mac", sa.String(64)),
        sa.CheckConstraint("id = 1", name="ck_audit_head_single_row"),
    )
    op.execute("INSERT INTO audit_head (id) VALUES (1) ON CONFLICT (id) DO NOTHING")


def downgrade() -> None:
    op.drop_table("audit_head")
    guards.drop_column("audit_events", "hash_version")
