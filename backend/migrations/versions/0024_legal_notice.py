"""An analyst's acceptance of the sign-in legal notice, and when it was given.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0024
Revises: 0023
"""

from __future__ import annotations

import sqlalchemy as sa

from app.core import schema_guards as guards

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column("users", sa.Column("legal_notice_version", sa.String(64), nullable=True))
    guards.add_column(
        "users",
        sa.Column("legal_notice_accepted_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    guards.drop_column("users", "legal_notice_accepted_at")
    guards.drop_column("users", "legal_notice_version")
