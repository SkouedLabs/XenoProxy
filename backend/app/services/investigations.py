"""Investigations (experimental): case graphs grown by right-click scans.

This module is the whole feature behind the API: the on/off switch, visibility, nodes
and relations, which scanners a node offers, launching a scan, writing a finished scan's
result back. Reading the graph is in `investigation_read`.

A node offers two families of scanners. An analyzer runs as an ordinary job: queued like
any other, shown in the Jobs list, under the same TLP, credential and quota rules. A
graph enricher (`app.enrichers`) only relates things and has no verdict to give, so it
runs without a job. Either way an `InvestigationScan` row ties the run to its node, and
`investigation_ingest` turns a finished one into nodes and edges exactly once.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import ColumnElement, Select, false, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import enrichers
from app.core.errors import ForbiddenError, NotFoundError, ValidationFailedError
from app.core.logging import get_logger
from app.models.investigation import (
    MAX_RELATION,
    MAX_VALUE,
    Investigation,
    InvestigationEdge,
    InvestigationNode,
    InvestigationScan,
)
from app.models.job import (
    Job,
    JobOrigin,
    JobStatus,
    ObservableType,
    PluginKind,
    Tlp,
)
from app.models.user import User
from app.plugins import load_all
from app.plugins.base.registry import get_plugin, iter_plugins
from app.repositories import plugin_configs
from app.services import app_settings, orchestrator
from app.services import investigation_graph as extractor
from app.services import investigation_library as library
from app.services import investigation_scanners as scanners
from app.services import tlp as tlp_policy
from app.services.investigation_scanners import Role
from app.services.observables import classify
from app.services.settings_sections import InvestigationSettings

logger = get_logger(__name__)

SECTION = "investigations"
TERMINAL = {JobStatus.SUCCESS, JobStatus.PARTIAL_FAILURE, JobStatus.FAILED, JobStatus.KILLED}
_KIND_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
# Node kinds a scan can start from: the observable types an analyzer accepts.
_SCANNABLE_KINDS = {t.value for t in ObservableType} - {ObservableType.FILE.value}
# Kinds of their own on a graph that an analyzer still receives as a generic observable.
_GENERIC_KINDS = {"email", "asn"}
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@(?=.{1,253}$)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
_ASN_RE = re.compile(r"^as\d{1,10}\b")
_USERNAME_RE = re.compile(r"^@[a-z0-9_.-]{1,64}$")


# --------------------------------------------------------------------------
# Switch and visibility
# --------------------------------------------------------------------------


async def settings(session: AsyncSession) -> InvestigationSettings:
    value = await app_settings.load(session, SECTION)
    assert isinstance(value, InvestigationSettings)
    return value


async def availability(session: AsyncSession) -> dict[str, bool]:
    """What the front end needs to show or hide the menu. Readable while disabled."""
    cfg = await settings(session)
    return {
        "enabled": cfg.enabled,
        "passive": cfg.enabled and cfg.passive_scans,
        "active": cfg.enabled and cfg.active_scans,
    }


async def ensure_enabled(session: AsyncSession) -> InvestigationSettings:
    cfg = await settings(session)
    if not cfg.enabled:
        # Same answer as a route that does not exist: the feature is invisible when off.
        raise NotFoundError("Investigations are not enabled on this instance.")
    return cfg


def _visible(user: User) -> Select[Investigation]:
    """The investigations this user may open: their own and those shared with them.

    The TLP level decides which sources may be asked, never who reads the case. An
    administrator gets no exception, except for a case whose owner's account is gone:
    nobody else could open, share or delete it.
    """
    conditions: list[ColumnElement[bool]] = [false()]
    if user.id is not None:
        conditions.append(Investigation.created_by_id == user.id)
        conditions.append(Investigation.shared_user_ids.contains([user.id]))
    if user.group_ids:
        conditions.append(Investigation.visible_to_group_ids.overlap(user.group_ids))
    if user.is_admin:
        conditions.append(Investigation.created_by_id.is_(None))
    return select(Investigation).where(or_(*conditions))


def is_owner(row: Investigation, user: User) -> bool:
    """Whether this user decides who sees the case, and may delete it."""
    if row.created_by_id is None:
        return user.is_admin
    return row.created_by_id == user.id


def ensure_owner(row: Investigation, user: User) -> None:
    if not is_owner(row, user):
        raise ForbiddenError("Only the owner of the investigation can do this.")


async def get(
    session: AsyncSession, investigation_id: uuid.UUID, user: User, *, lock: bool = False
) -> Investigation:
    query = _visible(user).where(Investigation.id == investigation_id)
    if lock:
        query = query.with_for_update()
    found = (await session.execute(query)).scalar_one_or_none()
    if found is None:
        raise NotFoundError("The investigation does not exist.")
    return found


async def list_for(session: AsyncSession, user: User) -> list[dict[str, Any]]:
    everything = (
        (await session.execute(_visible(user).order_by(Investigation.updated_at.desc())))
        .scalars()
        .all()
    )
    rows = [row for row in everything if row.parent_id is None]
    if not rows:
        return []
    graphs = Counter(row.parent_id for row in everything if row.parent_id is not None)
    ids = [row.id for row in rows]
    nodes = dict(
        (
            await session.execute(
                select(InvestigationNode.investigation_id, func.count())
                .where(InvestigationNode.investigation_id.in_(ids))
                .group_by(InvestigationNode.investigation_id)
            )
        ).all()
    )
    edges = dict(
        (
            await session.execute(
                select(InvestigationEdge.investigation_id, func.count())
                .where(InvestigationEdge.investigation_id.in_(ids))
                .group_by(InvestigationEdge.investigation_id)
            )
        ).all()
    )
    return [
        {
            **describe(row, user),
            "node_count": int(nodes.get(row.id, 0)),
            "edge_count": int(edges.get(row.id, 0)),
            "graph_count": 1 + graphs.get(row.id, 0),
        }
        for row in rows
    ]


def describe(row: Investigation, user: User) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "parent_id": str(row.parent_id) if row.parent_id else None,
        "title": row.title,
        "description": row.description,
        "tlp": row.tlp.value,
        "created_by": row.created_by,
        "is_owner": is_owner(row, user),
        "shared_with": len(row.shared_user_ids) + len(row.visible_to_group_ids),
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }


async def create(
    session: AsyncSession,
    user: User,
    *,
    title: str,
    description: str,
    tlp: Tlp,
) -> Investigation:
    row = Investigation(
        title=title.strip(),
        description=description.strip(),
        tlp=tlp,
        created_by_id=user.id,
        created_by=user.username,
    )
    session.add(row)
    await session.flush()
    return row


async def create_subgraph(
    session: AsyncSession, parent: Investigation, user: User, title: str
) -> Investigation:
    """Another graph in the same case, with the case's level and visibility."""
    root = await case_of(session, parent)
    row = Investigation(
        title=title.strip(),
        description="",
        tlp=root.tlp,
        visible_to_group_ids=list(root.visible_to_group_ids),
        shared_user_ids=list(root.shared_user_ids),
        parent_id=root.id,
        # The case's owner, so the person who opened the case always sees all of it.
        created_by_id=root.created_by_id,
        created_by=user.username,
    )
    session.add(row)
    _touch(root)
    await session.flush()
    return row


async def case_of(session: AsyncSession, row: Investigation) -> Investigation:
    """The case a graph belongs to: itself, unless it is a sub-graph."""
    if row.parent_id is None:
        return row
    parent = await session.get(Investigation, row.parent_id)
    assert parent is not None  # the foreign key cascades
    return parent


async def graphs_of(session: AsyncSession, row: Investigation) -> list[Investigation]:
    """Every graph of the case, the first one included and first."""
    root = await case_of(session, row)
    children = (
        await session.execute(
            select(Investigation)
            .where(Investigation.parent_id == root.id)
            .order_by(Investigation.created_at)
        )
    ).scalars()
    return [root, *children]


async def update(
    session: AsyncSession,
    row: Investigation,
    *,
    title: str | None = None,
    description: str | None = None,
) -> Investigation:
    if title is not None:
        row.title = title.strip()
    if description is not None:
        row.description = description.strip()
    row.updated_at = datetime.now(UTC)
    await session.flush()
    return row


async def delete(session: AsyncSession, row: Investigation) -> None:
    # Nodes, edges and scan records cascade. The jobs stay: they are in the Jobs list.
    await session.delete(row)
    await session.flush()


def _touch(row: Investigation) -> None:
    row.updated_at = datetime.now(UTC)


# --------------------------------------------------------------------------
# Nodes and relations
# --------------------------------------------------------------------------


async def _count_nodes(session: AsyncSession, investigation_id: uuid.UUID) -> int:
    return int(
        (
            await session.execute(
                select(func.count()).where(InvestigationNode.investigation_id == investigation_id)
            )
        ).scalar_one()
    )


async def _find_node(
    session: AsyncSession, investigation_id: uuid.UUID, kind: str, value_key: str
) -> InvestigationNode | None:
    return (
        await session.execute(
            select(InvestigationNode).where(
                InvestigationNode.investigation_id == investigation_id,
                InvestigationNode.kind == kind,
                InvestigationNode.value_key == value_key,
            )
        )
    ).scalar_one_or_none()


def normalise_node(raw: str, kind: str | None) -> tuple[str, str, str]:
    """(kind, value, value_key) for what the analyst typed.

    Without a kind the value is classified like a scan target, so `1.2.3.4`, a domain, a
    URL, a hash, a phone number or an address each land as the right node. An explicit
    kind is for entities no scan target covers (a person, an organisation, a note).
    """
    text = raw.strip()
    if not text:
        raise ValidationFailedError("A node needs a value.")
    if kind:
        kind = kind.strip().lower()
        if not _KIND_RE.match(kind):
            raise ValidationFailedError(
                "A node kind is lower-case letters, digits and underscores."
            )
        value = text
    else:
        kind, value = detect(text)
    if len(value) > MAX_VALUE:
        raise ValidationFailedError(f"A node value is at most {MAX_VALUE} characters.")
    return kind, value, extractor.key_of(value)


def detect(text: str) -> tuple[str, str]:
    """The node an untyped value becomes: graph-only kinds first, then observables."""
    lowered = text.lower()
    if _EMAIL_RE.match(lowered):
        return "email", lowered
    if _ASN_RE.match(lowered) and " " not in lowered:
        return "asn", text.upper()
    if _USERNAME_RE.match(lowered):
        return "username", text[1:]
    if "/" in text:
        try:
            return "prefix", str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    observable = classify(text)
    return observable.type.value, observable.value


async def add_node(
    session: AsyncSession,
    row: Investigation,
    *,
    raw: str,
    kind: str | None = None,
    x: float | None = None,
    y: float | None = None,
) -> tuple[InvestigationNode, bool]:
    cfg = await ensure_enabled(session)
    kind, value, key = normalise_node(raw, kind)
    existing = await _find_node(session, row.id, kind, key)
    if existing is not None:
        return existing, False
    if await _count_nodes(session, row.id) >= cfg.max_nodes:
        raise ValidationFailedError(f"An investigation holds at most {cfg.max_nodes} nodes.")
    node = InvestigationNode(
        investigation_id=row.id,
        kind=kind,
        value=value,
        value_key=key,
        origin="manual",
        pos_x=x,
        pos_y=y,
        data={},
    )
    session.add(node)
    _touch(row)
    await session.flush()
    return node, True


async def get_node(
    session: AsyncSession, row: Investigation, node_id: uuid.UUID
) -> InvestigationNode:
    node = (
        await session.execute(
            select(InvestigationNode).where(
                InvestigationNode.id == node_id, InvestigationNode.investigation_id == row.id
            )
        )
    ).scalar_one_or_none()
    if node is None:
        raise NotFoundError("The node does not exist.")
    return node


async def get_nodes(
    session: AsyncSession, row: Investigation, node_ids: list[uuid.UUID]
) -> list[InvestigationNode]:
    """The nodes of this graph among these ids; ids of another graph are ignored."""
    return list(
        (
            await session.execute(
                select(InvestigationNode)
                .where(
                    InvestigationNode.investigation_id == row.id,
                    InvestigationNode.id.in_(node_ids),
                )
                .order_by(InvestigationNode.created_at)
            )
        ).scalars()
    )


async def move_node(
    session: AsyncSession, row: Investigation, node: InvestigationNode, x: float, y: float
) -> None:
    node.pos_x, node.pos_y = x, y
    _touch(row)
    await session.flush()


async def delete_node(session: AsyncSession, row: Investigation, node: InvestigationNode) -> None:
    await session.delete(node)
    _touch(row)
    await session.flush()


async def add_edge(
    session: AsyncSession,
    row: Investigation,
    *,
    source_id: uuid.UUID,
    target_id: uuid.UUID,
    relation: str,
) -> tuple[InvestigationEdge, bool]:
    await ensure_enabled(session)
    relation = relation.strip().lower().replace(" ", "_")
    if not relation or len(relation) > MAX_RELATION:
        raise ValidationFailedError(f"A relation is 1 to {MAX_RELATION} characters.")
    if source_id == target_id:
        raise ValidationFailedError("A node cannot be related to itself.")
    await get_node(session, row, source_id)
    await get_node(session, row, target_id)
    existing = (
        await session.execute(
            select(InvestigationEdge).where(
                InvestigationEdge.source_id == source_id,
                InvestigationEdge.target_id == target_id,
                InvestigationEdge.relation == relation,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False
    edge = InvestigationEdge(
        investigation_id=row.id,
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        origin="manual",
    )
    session.add(edge)
    _touch(row)
    await session.flush()
    return edge, True


async def delete_edge(session: AsyncSession, row: Investigation, edge_id: uuid.UUID) -> None:
    edge = (
        await session.execute(
            select(InvestigationEdge).where(
                InvestigationEdge.id == edge_id, InvestigationEdge.investigation_id == row.id
            )
        )
    ).scalar_one_or_none()
    if edge is None:
        raise NotFoundError("The relation does not exist.")
    await session.delete(edge)
    _touch(row)
    await session.flush()


# --------------------------------------------------------------------------
# Scanners
# --------------------------------------------------------------------------


def kind_of(node: InvestigationNode) -> str:
    """The node's kind, reading an address or AS number stored as a generic value."""
    if node.kind == ObservableType.GENERIC.value:
        lowered = node.value.lower()
        if _EMAIL_RE.match(lowered):
            return "email"
        if _ASN_RE.match(lowered):
            return "asn"
    return node.kind


def scan_type(node: InvestigationNode) -> ObservableType | None:
    """The observable type an analyzer would receive, None for a plain entity."""
    if node.kind in _SCANNABLE_KINDS:
        return ObservableType(node.kind)
    return ObservableType.GENERIC if node.kind in _GENERIC_KINDS else None


def scan_value(node: InvestigationNode) -> str:
    """The value to scan. An AS found by a scan reads `AS16276 OVH`: keep the number."""
    if kind_of(node) == "asn":
        found = _ASN_RE.match(node.value.lower())
        if found:
            return found.group(0).upper()
    return node.value


def _enricher_entries(
    row: Investigation,
    node: InvestigationNode,
    cfg: InvestigationSettings,
    declared: Iterable[enrichers.Enricher],
) -> list[dict[str, Any]]:
    out = []
    kind = kind_of(node)
    enrichers.load()
    for item in [*enrichers.supporting(kind), *(d for d in declared if kind in d.kinds)]:
        reason = _enricher_refusal(item, row, cfg)
        out.append(
            {
                "name": item.name,
                "label": item.label,
                "description": item.description,
                "interaction": item.interaction.value,
                "family": "enricher",
                "conditional": False,
                "available": reason is None,
                "reason": reason,
            }
        )
    return out


def _enricher_refusal(
    item: enrichers.Enricher, row: Investigation, cfg: InvestigationSettings
) -> str | None:
    if not tlp_policy.allows(row.tlp, item.max_tlp):
        return tlp_policy.refusal_reason(row.tlp, item.max_tlp)
    missing = item.missing(cfg)
    if missing:
        return missing
    return scanners.allowed(item.interaction, passive=cfg.passive_scans, active=cfg.active_scans)


async def scanners_for(
    session: AsyncSession, row: Investigation, node: InvestigationNode
) -> list[dict[str, Any]]:
    """Every graph scanner that supports this node, with whether it can run now and why not."""
    cfg = await ensure_enabled(session)
    declared = await library.declared(session)
    out = _enricher_entries(row, node, cfg, declared.values())
    observable_type = scan_type(node)
    if observable_type is None:
        return _ordered(out)
    load_all()
    runnable, skipped = await orchestrator.candidate_plugins(
        session,
        plugin_type=PluginKind.ANALYZER,
        observable_type=observable_type,
        job_tlp=row.tlp,
    )
    reasons = {entry.name: entry.reason for entry in skipped}
    configs = await plugin_configs.list_all(session)
    for cls in iter_plugins(PluginKind.ANALYZER):
        if scanners.role_of(cls) is not Role.SCANNER or not cls.supports(observable_type):
            continue
        options = dict(getattr(configs.get(cls.name), "options", None) or {})
        interaction = (
            scanners.interaction_of(cls, options)
            if cfg.active_scans
            else scanners.base_interaction(cls)
        )
        reason = None
        if cls.name not in runnable:
            reason = reasons.get(cls.name, "cannot run")
        else:
            reason = scanners.allowed(
                interaction, passive=cfg.passive_scans, active=cfg.active_scans
            )
        out.append(
            {
                "name": cls.name,
                "label": cls.label,
                "description": cls.description,
                "interaction": interaction.value,
                "family": "analyzer",
                "conditional": cls.name in scanners.CONDITIONAL_ACTIVE,
                "available": reason is None,
                "reason": reason,
            }
        )
    return _ordered(out)


def _ordered(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(items, key=lambda i: (not i["available"], i["interaction"], i["label"].lower()))


async def scanners_for_many(
    session: AsyncSession, row: Investigation, node_ids: list[uuid.UUID]
) -> list[dict[str, Any]]:
    """Scanners for a selection, each with how many of its nodes it can run on."""
    merged: dict[str, dict[str, Any]] = {}
    per_kind: dict[str, list[dict[str, Any]]] = {}
    for node in await get_nodes(session, row, node_ids):
        # What a node offers depends on its kind only, so one lookup serves them all.
        kind = kind_of(node)
        if kind not in per_kind:
            per_kind[kind] = await scanners_for(session, row, node)
        for item in per_kind[kind]:
            entry = merged.setdefault(item["name"], {**item, "nodes": 0})
            entry["nodes"] += 1
    return _ordered(list(merged.values()))


async def launch_scan(
    session: AsyncSession,
    row: Investigation,
    node: InvestigationNode,
    user: User,
    *,
    scanner: str,
    flow_run_id: uuid.UUID | None = None,
    step_id: str | None = None,
) -> tuple[InvestigationScan, bool]:
    """Create the run of one scanner on this node. Returns (scan, already_running).

    The caller commits, then hands `task_of(scan)` to the queue.
    """
    cfg = await ensure_enabled(session)
    item = await library.find(session, scanner)
    if item is not None:
        return await _launch_enricher(
            session, row, node, user, item, cfg, flow_run_id=flow_run_id, step_id=step_id
        )
    observable_type = scan_type(node)
    if observable_type is None:
        raise ValidationFailedError(f"'{scanner}' does not support a {node.kind} node.")
    load_all()
    cls = get_plugin(scanner)
    if cls.plugin_type is not PluginKind.ANALYZER or scanners.role_of(cls) is not Role.SCANNER:
        raise ValidationFailedError(f"'{scanner}' is not a graph scanner.")
    if not cls.supports(observable_type):
        raise ValidationFailedError(f"'{scanner}' does not support a {node.kind} node.")

    options = {}
    config = (await plugin_configs.list_all(session)).get(scanner)
    if config is not None:
        options = dict(config.options or {})
    interaction = (
        scanners.interaction_of(cls, options)
        if cfg.active_scans
        else scanners.base_interaction(cls)
    )
    refusal = scanners.allowed(interaction, passive=cfg.passive_scans, active=cfg.active_scans)
    if refusal:
        raise ValidationFailedError(refusal)

    # One scan at a time per node and scanner: a second click returns the first.
    running = (
        (
            await session.execute(
                select(InvestigationScan)
                .join(Job, Job.id == InvestigationScan.job_id)
                .where(
                    InvestigationScan.node_id == node.id,
                    InvestigationScan.scanner == scanner,
                    InvestigationScan.ingested_at.is_(None),
                    Job.status.not_in(list(TERMINAL)),
                )
            )
        )
        .scalars()
        .first()
    )
    if running is not None:
        return running, True

    request = await orchestrator.resolve_selection(
        session,
        raw_observable=scan_value(node),
        analyzers=[scanner],
        connectors=[],
        pivots=[],
        tlp=row.tlp,
        tags=["investigation"],
        runtime_configuration=scanners.runtime_overrides(scanner, active=cfg.active_scans),
    )
    if not request.selection.analyzers:
        reason = next((s.reason for s in request.skipped if s.name == scanner), "cannot run")
        raise ValidationFailedError(f"'{scanner}' cannot run: {reason}")
    job = await orchestrator.create_job(
        session, request, requested_by=user, requested_by_name=user.username, origin=JobOrigin.UI
    )
    if tlp_policy.restricts_visibility(row.tlp):
        # The job follows the case: the submitter's other groups do not learn about it.
        job.visible_to_group_ids = list(row.visible_to_group_ids)
    scan = InvestigationScan(
        investigation_id=row.id,
        node_id=node.id,
        job_id=job.id,
        scanner=scanner,
        interaction=interaction.value,
        requested_by=user.username,
        flow_run_id=flow_run_id,
        step_id=step_id,
    )
    session.add(scan)
    _touch(row)
    await session.flush()
    return scan, False


async def _launch_enricher(
    session: AsyncSession,
    row: Investigation,
    node: InvestigationNode,
    user: User,
    item: enrichers.Enricher,
    cfg: InvestigationSettings,
    *,
    flow_run_id: uuid.UUID | None,
    step_id: str | None,
) -> tuple[InvestigationScan, bool]:
    if kind_of(node) not in item.kinds:
        raise ValidationFailedError(f"'{item.name}' does not support a {node.kind} node.")
    refusal = _enricher_refusal(item, row, cfg)
    if refusal:
        raise ValidationFailedError(refusal)
    running = (
        (
            await session.execute(
                select(InvestigationScan).where(
                    InvestigationScan.node_id == node.id,
                    InvestigationScan.scanner == item.name,
                    InvestigationScan.ingested_at.is_(None),
                    InvestigationScan.status.in_(
                        [JobStatus.PENDING.value, JobStatus.RUNNING.value]
                    ),
                )
            )
        )
        .scalars()
        .first()
    )
    if running is not None:
        return running, True
    scan = InvestigationScan(
        investigation_id=row.id,
        node_id=node.id,
        job_id=None,
        status=JobStatus.PENDING.value,
        scanner=item.name,
        interaction=item.interaction.value,
        requested_by=user.username,
        flow_run_id=flow_run_id,
        step_id=step_id,
    )
    session.add(scan)
    _touch(row)
    await session.flush()
    return scan, False


def task_of(scan: InvestigationScan) -> tuple[str, str]:
    """The worker task that runs this scan, and its argument."""
    if scan.job_id is not None:
        return "run_job", str(scan.job_id)
    return "run_enricher", str(scan.id)


async def run_enricher(factory: async_sessionmaker[AsyncSession], scan_id: uuid.UUID) -> None:
    """Worker side of an enricher: read the node, run outside any transaction, store."""
    async with factory() as session:
        scan = await session.get(InvestigationScan, scan_id, with_for_update=True)
        if scan is None or scan.status != JobStatus.PENDING.value:
            return
        row = await session.get(Investigation, scan.investigation_id)
        node = await session.get(InvestigationNode, scan.node_id) if scan.node_id else None
        item = await library.find(session, scan.scanner)
        refusal: str | None = None
        cfg = await app_settings.reload(session, SECTION)
        if row is None or node is None or item is None:
            refusal = "The node or the enricher no longer exists."
        elif not cfg.enabled:
            refusal = "Investigations are disabled."
        else:
            # The switches may have changed while the task waited in the queue.
            refusal = _enricher_refusal(item, row, cfg)
        if refusal:
            scan.status, scan.error = JobStatus.FAILED.value, refusal
            await session.commit()
            return
        assert row is not None and node is not None and item is not None
        kind, value, tlp = kind_of(node), scan_value(node), row.tlp
        config, data = item.config(cfg), dict(node.data or {})
        scan.status = JobStatus.RUNNING.value
        await session.commit()

    result: dict[str, Any] | None = None
    error: str | None = None
    try:
        result = await enrichers.execute(
            item, kind=kind, value=value, tlp=tlp, config=config, data=data
        )
    except enrichers.EnricherError as exc:
        error = str(exc)[:512]
    except Exception as exc:
        logger.exception("enricher_crashed", enricher=item.name)
        error = f"Unexpected answer ({type(exc).__name__})."

    async with factory() as session:
        scan = await session.get(InvestigationScan, scan_id)
        if scan is None:
            return  # the investigation was deleted meanwhile
        scan.status = (JobStatus.FAILED if error else JobStatus.SUCCESS).value
        scan.error, scan.result = error, result
        await session.commit()
