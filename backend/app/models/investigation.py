"""Investigation graphs (experimental): nodes, relations and the scans that grew them.

An investigation is a case workspace. Its nodes are assets (an address, a domain, a
hash...) and the entities a scan discovered about them (an AS, a certificate, an
issuer...). Its edges are named relations between two nodes. A scan is one analyzer run
launched from one node; when it finishes, what it found is written back as nodes and
edges, and the scan remembers that it has been ingested so it is never applied twice.

The store is PostgreSQL rather than a graph database: the rest of the instance already
keeps its rights, audit trail and encryption here, and a case graph is small enough for
relational tables and a breadth-first walk.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    func,
    true,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models.job import Tlp

# A node value is an observable or an entity name. 512 keeps the unique index well
# inside the btree size limit, and no observable this instance accepts is longer.
MAX_VALUE = 512
MAX_RELATION = 64


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(
        String(1024), default="", server_default="", nullable=False
    )
    # Every scan launched from this investigation carries this level, so it decides
    # which providers may be asked, exactly as on the scan page.
    tlp: Mapped[Tlp] = mapped_column(
        Enum(Tlp, name="tlp"), default=Tlp.AMBER, server_default="AMBER", nullable=False
    )
    # Same visibility rule as a job: CLEAR and GREEN are shared with everyone who
    # reads jobs; from AMBER up only the creator's groups, the creator and admins.
    visible_to_group_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list, server_default="{}", nullable=False
    )
    # People the creator shared the case with by name, on top of the rule above.
    shared_user_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list, server_default="{}", nullable=False
    )
    # A case can hold several graphs. A sub-graph is an investigation of its own whose
    # level and visibility are copied from the case and follow it.
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class InvestigationNode(Base):
    __tablename__ = "investigation_nodes"
    __table_args__ = (
        UniqueConstraint("investigation_id", "kind", "value_key", name="uq_investigation_node"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # observable types (ip, domain, url, hash, phone, crypto, generic) and the entity
    # kinds a scan discovers (asn, certificate, issuer, country...).
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(MAX_VALUE), nullable=False)
    # Lower-cased, stripped: what two nodes are compared on. A domain found twice is one node.
    value_key: Mapped[str] = mapped_column(String(MAX_VALUE), nullable=False)
    # "manual", or "scan:<analyzer>" when the node came from a scan's result.
    origin: Mapped[str] = mapped_column(String(64), nullable=False)
    # The canvas position the analyst left the node at. Null means "not placed yet".
    pos_x: Mapped[float | None] = mapped_column(Float)
    pos_y: Mapped[float | None] = mapped_column(Float)
    # Scalar facts the scan read from the provider's summary (a country, a headline...).
    data: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default="{}", nullable=False
    )
    # What the analyst wrote on the node: a colour flag, a note and free properties.
    # Kept apart from `data` so a later scan never overwrites them.
    flag: Mapped[str | None] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    props: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default="{}", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class InvestigationEdge(Base):
    __tablename__ = "investigation_edges"
    __table_args__ = (
        UniqueConstraint("source_id", "target_id", "relation", name="uq_investigation_edge"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    source_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigation_nodes.id", ondelete="CASCADE"), nullable=False
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigation_nodes.id", ondelete="CASCADE"), nullable=False
    )
    relation: Mapped[str] = mapped_column(String(MAX_RELATION), nullable=False)
    # "manual", or the analyzer that established the relation.
    origin: Mapped[str] = mapped_column(String(64), nullable=False)
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("jobs.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class InvestigationScan(Base):
    __tablename__ = "investigation_scans"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    node_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigation_nodes.id", ondelete="SET NULL")
    )
    # Null for a graph enricher, which runs without a job (see `app.enrichers`): its
    # state, error and result are then the three columns below.
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("jobs.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str | None] = mapped_column(String(16))
    error: Mapped[str | None] = mapped_column(String(512))
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Set when a flow launched the scan; the flow then ingests it, not a page refresh.
    flow_run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigation_flow_runs.id", ondelete="CASCADE"), index=True
    )
    step_id: Mapped[str | None] = mapped_column(String(32))
    scanner: Mapped[str] = mapped_column(String(64), nullable=False)
    # passive, active or local: what the scanner does to the outside world. Stored so the
    # history still says so after the administrator changes the rule.
    interaction: Mapped[str] = mapped_column(String(16), nullable=False)
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    nodes_added: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    edges_added: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class InvestigationNote(Base):
    """An analysis written in the case: a title and a Markdown body."""

    __tablename__ = "investigation_notes"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    body: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    updated_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class InvestigationFlow(Base):
    """A saved chain of scanners: each step runs on what its parent step found."""

    __tablename__ = "investigation_flows"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(
        String(512), default="", server_default="", nullable=False
    )
    input_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    # [{"id", "scanner", "parent"}]; parent null means "runs on the selected node".
    steps: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, default=list, server_default="[]", nullable=False
    )
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class InvestigationFlowRun(Base):
    __tablename__ = "investigation_flow_runs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    flow_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("investigation_flows.id", ondelete="SET NULL")
    )
    flow_name: Mapped[str] = mapped_column(String(120), nullable=False)
    # The steps as they were when the run started: editing the flow does not change it.
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    # RUNNING, DONE, STOPPED or FAILED.
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    scans_launched: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )
    scans_refused: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False
    )
    message: Mapped[str | None] = mapped_column(String(256))
    requested_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    requested_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # Heartbeat: a run that stops moving is closed instead of staying RUNNING forever.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class InvestigationTask(Base):
    """Something left to do in a case. Belongs to the case, not to one of its graphs."""

    __tablename__ = "investigation_tasks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    done: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    done_by: Mapped[str | None] = mapped_column(String(128))
    done_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class InvestigationKind(Base):
    """A node kind the team added to the built-in ones: its look and its usual fields."""

    __tablename__ = "investigation_kinds"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    label: Mapped[str] = mapped_column(String(64), nullable=False)
    icon: Mapped[str] = mapped_column(String(32), nullable=False)
    colour: Mapped[str] = mapped_column(String(16), nullable=False)
    fields: Mapped[list[str]] = mapped_column(
        JSONB, default=list, server_default="[]", nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class InvestigationTemplate(Base):
    """An enricher declared as one HTTP request and a mapping of its answer."""

    __tablename__ = "investigation_templates"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(48), nullable=False, unique=True)
    enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=true(), nullable=False
    )
    spec: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    # name -> sealed value (ciphertext, wrapped_key, key_version). Never sent back.
    secrets: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default="{}", nullable=False
    )
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
