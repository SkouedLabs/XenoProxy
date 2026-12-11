"""Files a sandbox produced for an analysis (Joe Sandbox reports, IOC lists, screenshots).

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0025
Revises: 0024
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from app.core import schema_guards as guards

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.create_table(
        "sandbox_artifacts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "job_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("jobs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "report_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("plugin_reports.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("content_type", sa.String(128), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )
    guards.create_index("ix_sandbox_artifacts_job_id", "sandbox_artifacts", ["job_id"])
    guards.create_index("ix_sandbox_artifacts_report_id", "sandbox_artifacts", ["report_id"])


def downgrade() -> None:
    guards.drop_index("ix_sandbox_artifacts_report_id", "sandbox_artifacts")
    guards.drop_index("ix_sandbox_artifacts_job_id", "sandbox_artifacts")
    if guards.has_table("sandbox_artifacts"):
        guards.op.drop_table("sandbox_artifacts")
