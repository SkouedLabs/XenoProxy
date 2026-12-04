"""A TLP level per plugin (administrator override) and per playbook.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0021
Revises: 0020
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ENUM

from app.core import schema_guards as guards

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def _tlp() -> ENUM:
    # The type already exists since revision 0002; it is only referenced here.
    return ENUM("CLEAR", "GREEN", "AMBER", "RED", name="tlp", create_type=False)


def upgrade() -> None:
    guards.add_column("plugin_configs", sa.Column("tlp_override", _tlp(), nullable=True))
    guards.add_column(
        "playbooks",
        sa.Column("tlp", _tlp(), nullable=False, server_default="AMBER"),
    )
