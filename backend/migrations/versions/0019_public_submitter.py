"""Public submissions record the caller's address and user agent.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0019
Revises: 0018
"""

from __future__ import annotations

import sqlalchemy as sa

from app.core import schema_guards as guards

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column("jobs", sa.Column("submitter_ip", sa.String(64), nullable=True))
    guards.add_column("jobs", sa.Column("submitter_user_agent", sa.String(512), nullable=True))


def downgrade() -> None:
    guards.drop_column("jobs", "submitter_user_agent")
    guards.drop_column("jobs", "submitter_ip")
