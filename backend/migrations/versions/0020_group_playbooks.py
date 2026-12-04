"""Groups can limit their members to a set of playbooks.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0020
Revises: 0019
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY

from app.core import schema_guards as guards

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column(
        "groups",
        sa.Column(
            "playbook_names",
            ARRAY(sa.String(128)),
            nullable=False,
            server_default="{}",
        ),
    )
