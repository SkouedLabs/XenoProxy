"""A plugin report records how its requests left: a proxy profile, direct, or the cache.

Only the profile name is stored, never the proxy address. Reports written before this
revision keep a null route.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0023
Revises: 0022
"""

from __future__ import annotations

import sqlalchemy as sa

from app.core import schema_guards as guards

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column("plugin_reports", sa.Column("route", sa.String(64), nullable=True))


def downgrade() -> None:
    guards.drop_column("plugin_reports", "route")
