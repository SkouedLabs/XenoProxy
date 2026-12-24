"""Reading a graph: the whole of it, a search across cases, a path between two nodes."""

from __future__ import annotations

import hashlib
import uuid
from collections import deque
from typing import Any

from sqlalchemy import func, literal, or_, select
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.core.errors import ValidationFailedError
from app.models.investigation import (
    Investigation,
    InvestigationEdge,
    InvestigationFlowRun,
    InvestigationNode,
    InvestigationScan,
)
from app.models.job import Job, JobStatus
from app.models.user import User
from app.services import investigation_graph as extractor
from app.services import investigations


def node_view(node: InvestigationNode) -> dict[str, Any]:
    return {
        "id": str(node.id),
        "kind": node.kind,
        "value": node.value,
        "origin": node.origin,
        "x": node.pos_x,
        "y": node.pos_y,
        "data": node.data or {},
        "flag": node.flag,
        "note": node.note or "",
        "props": node.props or {},
        "created_at": node.created_at,
    }


async def version(session: AsyncSession, row: Investigation) -> str:
    """A mark that changes whenever `graph` would answer something else.

    Every write touches the investigation; a scan or a flow run also moves on its own.
    """
    edited = (
        await session.execute(
            select(func.max(Investigation.updated_at), func.count()).where(
                or_(
                    Investigation.id == (row.parent_id or row.id),
                    Investigation.parent_id == (row.parent_id or row.id),
                )
            )
        )
    ).one()
    scans = (
        await session.execute(
            select(
                func.count(),
                func.string_agg(
                    func.concat(InvestigationScan.id, InvestigationScan.status, Job.status),
                    aggregate_order_by(literal(","), InvestigationScan.id),
                ).filter(InvestigationScan.ingested_at.is_(None)),
            )
            .outerjoin(Job, Job.id == InvestigationScan.job_id)
            .where(InvestigationScan.investigation_id == row.id)
        )
    ).one()
    runs = (
        await session.execute(
            select(func.count(), func.max(InvestigationFlowRun.updated_at)).where(
                InvestigationFlowRun.investigation_id == row.id
            )
        )
    ).one()
    mark = repr((*edited, *scans, *runs))
    return hashlib.sha256(mark.encode()).hexdigest()[:20]


async def graph(session: AsyncSession, row: Investigation, user: User) -> dict[str, Any]:
    nodes = (
        (
            await session.execute(
                select(InvestigationNode)
                .where(InvestigationNode.investigation_id == row.id)
                .order_by(InvestigationNode.created_at)
            )
        )
        .scalars()
        .all()
    )
    edges = (
        (
            await session.execute(
                select(InvestigationEdge)
                .where(InvestigationEdge.investigation_id == row.id)
                .order_by(InvestigationEdge.created_at)
            )
        )
        .scalars()
        .all()
    )
    scans = (
        await session.execute(
            select(InvestigationScan, Job.status)
            .options(defer(InvestigationScan.result))
            .outerjoin(Job, Job.id == InvestigationScan.job_id)
            .where(InvestigationScan.investigation_id == row.id)
            .order_by(InvestigationScan.created_at.desc())
            .limit(500)
        )
    ).all()
    runs = (
        await session.execute(
            select(InvestigationFlowRun)
            .where(InvestigationFlowRun.investigation_id == row.id)
            .order_by(InvestigationFlowRun.created_at.desc())
            .limit(20)
        )
    ).scalars()
    return {
        "investigation": investigations.describe(row, user),
        "graphs": [
            {"id": str(g.id), "title": g.title, "main": g.parent_id is None}
            for g in await investigations.graphs_of(session, row)
        ],
        "flow_runs": [
            {
                "id": str(run.id),
                "name": run.flow_name,
                "status": run.status,
                "scans_launched": run.scans_launched,
                "scans_refused": run.scans_refused,
                "message": run.message,
                "created_at": run.created_at,
            }
            for run in runs
        ],
        "nodes": [node_view(n) for n in nodes],
        "edges": [
            {
                "id": str(e.id),
                "source": str(e.source_id),
                "target": str(e.target_id),
                "relation": e.relation,
                "origin": e.origin,
                "job_id": str(e.job_id) if e.job_id else None,
            }
            for e in edges
        ],
        "scans": [
            {
                "id": str(s.id),
                "node_id": str(s.node_id) if s.node_id else None,
                "job_id": str(s.job_id) if s.job_id else None,
                "scanner": s.scanner,
                "interaction": s.interaction,
                "status": status.value if status else (s.status or JobStatus.FAILED.value),
                "error": s.error,
                "flow_run_id": str(s.flow_run_id) if s.flow_run_id else None,
                "requested_by": s.requested_by,
                "finished": s.ingested_at is not None,
                "nodes_added": s.nodes_added,
                "edges_added": s.edges_added,
                "created_at": s.created_at,
            }
            for s, status in scans
        ],
    }


async def search(
    session: AsyncSession, user: User, query: str, limit: int = 50
) -> list[dict[str, Any]]:
    """Nodes whose value contains the text, across the investigations this user can open."""
    needle = extractor.key_of(query)
    if len(needle) < 2:
        raise ValidationFailedError("Search at least 2 characters.")
    escaped = needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    visible = investigations._visible(user).subquery()
    rows = (
        await session.execute(
            select(InvestigationNode, visible.c.id, visible.c.title)
            .join(visible, visible.c.id == InvestigationNode.investigation_id)
            .where(InvestigationNode.value_key.like(f"%{escaped}%", escape="\\"))
            .order_by(InvestigationNode.created_at.desc())
            .limit(limit)
        )
    ).all()
    return [
        {
            "investigation_id": str(inv_id),
            "investigation_title": title,
            "node_id": str(node.id),
            "kind": node.kind,
            "value": node.value,
        }
        for node, inv_id, title in rows
    ]


async def shortest_path(
    session: AsyncSession, row: Investigation, source_id: uuid.UUID, target_id: uuid.UUID
) -> dict[str, Any]:
    """Fewest relations between two nodes, relations read in either direction."""
    await investigations.get_node(session, row, source_id)
    await investigations.get_node(session, row, target_id)
    edges = (
        (
            await session.execute(
                select(InvestigationEdge).where(InvestigationEdge.investigation_id == row.id)
            )
        )
        .scalars()
        .all()
    )
    adjacency: dict[uuid.UUID, list[tuple[uuid.UUID, InvestigationEdge]]] = {}
    for edge in edges:
        adjacency.setdefault(edge.source_id, []).append((edge.target_id, edge))
        adjacency.setdefault(edge.target_id, []).append((edge.source_id, edge))

    came_from: dict[uuid.UUID, tuple[uuid.UUID, InvestigationEdge] | None] = {source_id: None}
    queue: deque[uuid.UUID] = deque([source_id])
    while queue and target_id not in came_from:
        current = queue.popleft()
        for neighbour, edge in adjacency.get(current, []):
            if neighbour not in came_from:
                came_from[neighbour] = (current, edge)
                queue.append(neighbour)
    if target_id not in came_from:
        return {"found": False, "nodes": [], "edges": []}

    node_ids: list[str] = [str(target_id)]
    edge_ids: list[str] = []
    cursor = target_id
    while (step := came_from[cursor]) is not None:
        cursor, edge = step
        node_ids.append(str(cursor))
        edge_ids.append(str(edge.id))
    node_ids.reverse()
    edge_ids.reverse()
    return {"found": True, "nodes": node_ids, "edges": edge_ids}
