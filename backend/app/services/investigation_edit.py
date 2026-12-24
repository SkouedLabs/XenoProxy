"""Editing an investigation graph by hand: nodes, relations, bulk changes, merging."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError, ValidationFailedError
from app.models.investigation import (
    MAX_RELATION,
    Investigation,
    InvestigationEdge,
    InvestigationNode,
    InvestigationScan,
)
from app.services.investigations import _find_node, _touch, get_nodes, normalise_node

FLAGS = ("red", "orange", "yellow", "green", "blue", "purple")
MAX_PROPS = 40


def _props(raw: dict[str, Any]) -> dict[str, str]:
    cleaned = {str(k).strip()[:64]: str(v)[:1024] for k, v in raw.items() if str(k).strip()}
    if len(cleaned) > MAX_PROPS:
        raise ValidationFailedError(f"A node holds at most {MAX_PROPS} properties.")
    return cleaned


def _flag(value: str | None) -> str | None:
    if value in (None, ""):
        return None
    if value not in FLAGS:
        raise ValidationFailedError(f"A flag is one of: {', '.join(FLAGS)}.")
    return value


async def edit_node(
    session: AsyncSession, row: Investigation, node: InvestigationNode, changes: dict[str, Any]
) -> InvestigationNode:
    """Apply the fields present in `changes`: value, kind, flag, note, props, x, y."""
    if changes.get("value") is not None or changes.get("kind") is not None:
        kind, value, key = normalise_node(
            changes.get("value") or node.value, changes.get("kind") or node.kind
        )
        other = await _find_node(session, row.id, kind, key)
        if other is not None and other.id != node.id:
            raise ValidationFailedError(
                "This graph already has that node. Select both and merge them instead."
            )
        node.kind, node.value, node.value_key = kind, value, key
    if "flag" in changes:
        node.flag = _flag(changes["flag"])
    if changes.get("note") is not None:
        node.note = changes["note"]
    if changes.get("props") is not None:
        node.props = _props(changes["props"])
    if changes.get("x") is not None:
        node.pos_x = changes["x"]
    if changes.get("y") is not None:
        node.pos_y = changes["y"]
    _touch(row)
    await session.flush()
    return node


async def edit_edge(
    session: AsyncSession, row: Investigation, edge_id: uuid.UUID, relation: str, reverse: bool
) -> InvestigationEdge:
    edge = (
        await session.execute(
            select(InvestigationEdge).where(
                InvestigationEdge.id == edge_id, InvestigationEdge.investigation_id == row.id
            )
        )
    ).scalar_one_or_none()
    if edge is None:
        raise NotFoundError("The relation does not exist.")
    relation = relation.strip().lower().replace(" ", "_")
    if not relation or len(relation) > MAX_RELATION:
        raise ValidationFailedError(f"A relation is 1 to {MAX_RELATION} characters.")
    source, target = edge.source_id, edge.target_id
    if reverse:
        source, target = target, source
    clash = (
        await session.execute(
            select(InvestigationEdge.id).where(
                InvestigationEdge.source_id == source,
                InvestigationEdge.target_id == target,
                InvestigationEdge.relation == relation,
                InvestigationEdge.id != edge.id,
            )
        )
    ).first()
    if clash is not None:
        raise ValidationFailedError("These two nodes already have this relation.")
    edge.source_id, edge.target_id, edge.relation = source, target, relation
    _touch(row)
    await session.flush()
    return edge


async def move_many(
    session: AsyncSession, row: Investigation, positions: dict[uuid.UUID, tuple[float, float]]
) -> int:
    nodes = await get_nodes(session, row, list(positions))
    for node in nodes:
        node.pos_x, node.pos_y = positions[node.id]
    _touch(row)
    await session.flush()
    return len(nodes)


async def flag_many(
    session: AsyncSession, row: Investigation, node_ids: list[uuid.UUID], flag: str | None
) -> int:
    value = _flag(flag)
    nodes = await get_nodes(session, row, node_ids)
    for node in nodes:
        node.flag = value
    _touch(row)
    await session.flush()
    return len(nodes)


async def delete_many(session: AsyncSession, row: Investigation, node_ids: list[uuid.UUID]) -> int:
    ids = [node.id for node in await get_nodes(session, row, node_ids)]
    if ids:
        await session.execute(delete(InvestigationNode).where(InvestigationNode.id.in_(ids)))
    _touch(row)
    await session.flush()
    return len(ids)


async def merge(
    session: AsyncSession, row: Investigation, keep_id: uuid.UUID, node_ids: list[uuid.UUID]
) -> InvestigationNode:
    """Fold nodes into one: their relations, scans, facts, notes and properties move to it."""
    nodes = {n.id: n for n in await get_nodes(session, row, [keep_id, *node_ids])}
    keep = nodes.pop(keep_id, None)
    if keep is None or not nodes:
        raise ValidationFailedError("Choose at least two nodes of this graph to merge.")
    gone = set(nodes)

    edges = list(
        (
            await session.execute(
                select(InvestigationEdge)
                .where(
                    InvestigationEdge.investigation_id == row.id,
                    or_(
                        InvestigationEdge.source_id.in_(gone | {keep_id}),
                        InvestigationEdge.target_id.in_(gone | {keep_id}),
                    ),
                )
                .order_by(InvestigationEdge.created_at)
            )
        ).scalars()
    )
    moved = [e for e in edges if e.source_id in gone or e.target_id in gone]
    taken = {(e.source_id, e.target_id, e.relation) for e in edges if e not in moved}
    for edge in moved:
        source = keep_id if edge.source_id in gone else edge.source_id
        target = keep_id if edge.target_id in gone else edge.target_id
        key = (source, target, edge.relation)
        if source == target or key in taken:
            await session.delete(edge)
            continue
        taken.add(key)
        edge.source_id, edge.target_id = source, target
    await session.flush()

    await session.execute(
        update(InvestigationScan)
        .where(InvestigationScan.node_id.in_(gone))
        .values(node_id=keep_id)
        .execution_options(synchronize_session=False)
    )
    for node in nodes.values():
        findings = {
            **((node.data or {}).get("findings") or {}),
            **((keep.data or {}).get("findings") or {}),
        }
        keep.data = {**(node.data or {}), **(keep.data or {})}
        if findings:
            keep.data = {**keep.data, "findings": findings}
        # The other names are kept: a merge usually means "these are the same thing".
        aliases = [a for a in (keep.props or {}).get("aliases", "").split(", ") if a]
        inherited = [a for a in (node.props or {}).get("aliases", "").split(", ") if a]
        aliases += [a for a in (node.value, *inherited) if a not in aliases]
        keep.props = {
            **(node.props or {}),
            **(keep.props or {}),
            "aliases": ", ".join(aliases)[:1024],
        }
        if node.note:
            keep.note = f"{keep.note}\n\n{node.note}".strip()
        keep.flag = keep.flag or node.flag
    await session.flush()
    await session.execute(
        delete(InvestigationNode)
        .where(InvestigationNode.id.in_(gone))
        .execution_options(synchronize_session=False)
    )
    for node in nodes.values():
        session.expunge(node)
    _touch(row)
    await session.flush()
    return keep
