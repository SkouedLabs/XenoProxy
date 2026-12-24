"""Sessions: remember when their owner last proved who they are.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0032
Revises: 0031
"""

from __future__ import annotations

import sqlalchemy as sa

from app.core import schema_guards as guards

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column("sessions", sa.Column("confirmed_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    guards.drop_column("sessions", "confirmed_at")
