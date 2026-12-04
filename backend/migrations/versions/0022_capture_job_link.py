"""A screenshot taken by the screenshot analyzer belongs to the job it was taken for.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0022
Revises: 0021
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from app.core import schema_guards as guards

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column(
        "captures",
        sa.Column(
            "job_id",
            UUID(as_uuid=True),
            sa.ForeignKey("jobs.id", ondelete="CASCADE"),
            nullable=True,
        ),
    )
    guards.create_index("ix_captures_job_id", "captures", ["job_id"])


def downgrade() -> None:
    guards.drop_index("ix_captures_job_id", "captures")
    guards.drop_column("captures", "job_id")
