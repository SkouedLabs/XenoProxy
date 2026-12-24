"""Investigations: graph enrichers, node editing, analyses, sub-graphs, flows and sharing.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0027
Revises: 0026
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.core import schema_guards as guards

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB


def _stamp(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def upgrade() -> None:
    guards.add_column(
        "investigations",
        sa.Column("parent_id", UUID, sa.ForeignKey("investigations.id", ondelete="CASCADE")),
    )
    guards.create_index("ix_investigations_parent_id", "investigations", ["parent_id"])
    guards.add_column(
        "investigations",
        sa.Column("shared_user_ids", postgresql.ARRAY(UUID), nullable=False, server_default="{}"),
    )

    guards.add_column("investigation_nodes", sa.Column("flag", sa.String(16)))
    guards.add_column(
        "investigation_nodes", sa.Column("note", sa.Text(), nullable=False, server_default="")
    )
    guards.add_column(
        "investigation_nodes", sa.Column("props", JSONB, nullable=False, server_default="{}")
    )

    # Keys are compared lower-cased; scan results used to keep the provider's case.
    op.execute(
        "UPDATE investigation_nodes n SET value_key = lower(n.value_key) "
        "WHERE n.value_key <> lower(n.value_key) AND NOT EXISTS ("
        "SELECT 1 FROM investigation_nodes o WHERE o.investigation_id = n.investigation_id "
        "AND o.kind = n.kind AND o.id <> n.id AND lower(o.value_key) = lower(n.value_key))"
    )

    guards.create_table(
        "investigation_notes",
        sa.Column("id", UUID, primary_key=True),
        sa.Column(
            "investigation_id",
            UUID,
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("body", sa.Text(), nullable=False, server_default=""),
        sa.Column("updated_by", sa.String(128), nullable=False),
        _stamp("created_at"),
        _stamp("updated_at"),
    )
    guards.create_index(
        "ix_investigation_notes_investigation_id", "investigation_notes", ["investigation_id"]
    )

    guards.create_table(
        "investigation_flows",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.String(512), nullable=False, server_default=""),
        sa.Column("input_kind", sa.String(32), nullable=False),
        sa.Column("steps", JSONB, nullable=False, server_default="[]"),
        sa.Column("created_by_id", UUID, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_by", sa.String(128), nullable=False),
        _stamp("created_at"),
        _stamp("updated_at"),
    )
    guards.create_table(
        "investigation_flow_runs",
        sa.Column("id", UUID, primary_key=True),
        sa.Column(
            "investigation_id",
            UUID,
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("flow_id", UUID, sa.ForeignKey("investigation_flows.id", ondelete="SET NULL")),
        sa.Column("flow_name", sa.String(120), nullable=False),
        sa.Column("steps", JSONB, nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("scans_launched", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("scans_refused", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("message", sa.String(256)),
        sa.Column("requested_by_id", UUID, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("requested_by", sa.String(128), nullable=False),
        _stamp("created_at"),
        _stamp("updated_at"),
    )
    guards.create_index(
        "ix_investigation_flow_runs_investigation_id",
        "investigation_flow_runs",
        ["investigation_id"],
    )

    # A graph enricher runs without a job: its state and result live on the scan row.
    op.alter_column("investigation_scans", "job_id", existing_type=UUID, nullable=True)
    for column in (
        sa.Column("status", sa.String(16)),
        sa.Column("error", sa.String(512)),
        sa.Column("result", JSONB),
        sa.Column(
            "flow_run_id", UUID, sa.ForeignKey("investigation_flow_runs.id", ondelete="CASCADE")
        ),
        sa.Column("step_id", sa.String(32)),
    ):
        guards.add_column("investigation_scans", column)
    guards.create_index(
        "ix_investigation_scans_flow_run_id", "investigation_scans", ["flow_run_id"]
    )


def downgrade() -> None:
    guards.drop_index("ix_investigation_scans_flow_run_id", "investigation_scans")
    op.execute("DELETE FROM investigation_scans WHERE job_id IS NULL")
    for column in ("step_id", "flow_run_id", "result", "error", "status"):
        guards.drop_column("investigation_scans", column)
    op.alter_column("investigation_scans", "job_id", existing_type=UUID, nullable=False)
    for table in ("investigation_flow_runs", "investigation_flows", "investigation_notes"):
        if guards.has_table(table):
            op.drop_table(table)
    for column in ("props", "note", "flag"):
        guards.drop_column("investigation_nodes", column)
    guards.drop_index("ix_investigations_parent_id", "investigations")
    guards.drop_column("investigations", "shared_user_ids")
    guards.drop_column("investigations", "parent_id")
