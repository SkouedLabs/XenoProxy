"""Investigation graphs (experimental): investigations, nodes, edges and scans.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0026
Revises: 0025
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from app.core import schema_guards as guards

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None

UUID = postgresql.UUID(as_uuid=True)


def _created_at() -> sa.Column:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
    )


def _investigation_fk() -> sa.Column:
    return sa.Column(
        "investigation_id",
        UUID,
        sa.ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
    )


def upgrade() -> None:
    guards.create_table(
        "investigations",
        sa.Column("id", UUID, primary_key=True),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("description", sa.String(1024), nullable=False, server_default=""),
        sa.Column(
            "tlp",
            # The type exists since revision 0002; it is only referenced here.
            postgresql.ENUM("CLEAR", "GREEN", "AMBER", "RED", name="tlp", create_type=False),
            nullable=False,
            server_default="AMBER",
        ),
        sa.Column(
            "visible_to_group_ids",
            postgresql.ARRAY(UUID),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("created_by_id", UUID, sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("created_by", sa.String(128), nullable=False),
        _created_at(),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    guards.create_table(
        "investigation_nodes",
        sa.Column("id", UUID, primary_key=True),
        _investigation_fk(),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("value", sa.String(512), nullable=False),
        sa.Column("value_key", sa.String(512), nullable=False),
        sa.Column("origin", sa.String(64), nullable=False),
        sa.Column("pos_x", sa.Float()),
        sa.Column("pos_y", sa.Float()),
        sa.Column("data", postgresql.JSONB(), nullable=False, server_default="{}"),
        _created_at(),
        sa.UniqueConstraint("investigation_id", "kind", "value_key", name="uq_investigation_node"),
    )
    guards.create_index(
        "ix_investigation_nodes_investigation_id", "investigation_nodes", ["investigation_id"]
    )
    guards.create_table(
        "investigation_edges",
        sa.Column("id", UUID, primary_key=True),
        _investigation_fk(),
        sa.Column(
            "source_id",
            UUID,
            sa.ForeignKey("investigation_nodes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_id",
            UUID,
            sa.ForeignKey("investigation_nodes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("relation", sa.String(64), nullable=False),
        sa.Column("origin", sa.String(64), nullable=False),
        sa.Column("job_id", UUID, sa.ForeignKey("jobs.id", ondelete="SET NULL")),
        _created_at(),
        sa.UniqueConstraint("source_id", "target_id", "relation", name="uq_investigation_edge"),
    )
    guards.create_index(
        "ix_investigation_edges_investigation_id", "investigation_edges", ["investigation_id"]
    )
    guards.create_table(
        "investigation_scans",
        sa.Column("id", UUID, primary_key=True),
        _investigation_fk(),
        sa.Column("node_id", UUID, sa.ForeignKey("investigation_nodes.id", ondelete="SET NULL")),
        sa.Column("job_id", UUID, sa.ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scanner", sa.String(64), nullable=False),
        sa.Column("interaction", sa.String(16), nullable=False),
        sa.Column("requested_by", sa.String(128), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True)),
        sa.Column("nodes_added", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("edges_added", sa.Integer(), nullable=False, server_default="0"),
        _created_at(),
    )
    guards.create_index(
        "ix_investigation_scans_investigation_id", "investigation_scans", ["investigation_id"]
    )
    guards.create_index("ix_investigation_scans_job_id", "investigation_scans", ["job_id"])


def downgrade() -> None:
    for index, table in (
        ("ix_investigation_scans_job_id", "investigation_scans"),
        ("ix_investigation_scans_investigation_id", "investigation_scans"),
        ("ix_investigation_edges_investigation_id", "investigation_edges"),
        ("ix_investigation_nodes_investigation_id", "investigation_nodes"),
    ):
        guards.drop_index(index, table)
    for table in (
        "investigation_scans",
        "investigation_edges",
        "investigation_nodes",
        "investigations",
    ):
        if guards.has_table(table):
            guards.op.drop_table(table)
