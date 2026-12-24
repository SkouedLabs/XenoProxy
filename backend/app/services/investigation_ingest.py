"""Writing a finished scan into its graph, exactly once."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, or_, select, tuple_
from sqlalchemy import update as update_rows
from sqlalchemy.ext.asyncio import AsyncSession

from app.enrichers.base import graph_from
from app.models.investigation import (
    MAX_RELATION,
    MAX_VALUE,
    Investigation,
    InvestigationEdge,
    InvestigationFlowRun,
    InvestigationNode,
    InvestigationScan,
)
from app.models.job import Job, JobStatus
from app.services import investigation_graph as extractor
from app.services import investigations

# An enricher stops itself after four minutes; a row still open long after that lost
# its worker (a restart) and is closed instead of spinning in the interface.
STALE_AFTER = timedelta(minutes=20)


async def sync(session: AsyncSession, row: Investigation) -> int:
    """Write every finished, not yet ingested scan into the graph. Returns scans applied.

    The scans of a flow still running are left to the flow, which needs to know what each
    one found to start the next step.
    """
    await _close_stale(session, row)
    running_flows = select(InvestigationFlowRun.id).where(
        InvestigationFlowRun.investigation_id == row.id, InvestigationFlowRun.status == "RUNNING"
    )
    pending = await finished_scans(
        session,
        row,
        or_(
            InvestigationScan.flow_run_id.is_(None),
            InvestigationScan.flow_run_id.not_in(running_flows),
        ),
    )
    for scan, job in pending:
        await ingest(session, row, scan, job)
    return len(pending)


async def finished_scans(
    session: AsyncSession, row: Investigation, condition: ColumnElement[bool]
) -> list[tuple[InvestigationScan, Job | None]]:
    rows = await session.execute(
        select(InvestigationScan, Job)
        .outerjoin(Job, Job.id == InvestigationScan.job_id)
        .where(
            InvestigationScan.investigation_id == row.id,
            InvestigationScan.ingested_at.is_(None),
            condition,
            or_(
                Job.status.in_(list(investigations.TERMINAL)),
                and_(
                    InvestigationScan.job_id.is_(None),
                    InvestigationScan.status.in_(
                        [status.value for status in investigations.TERMINAL]
                    ),
                ),
            ),
        )
        .order_by(InvestigationScan.created_at)
    )
    return [(scan, job) for scan, job in rows.all()]


async def ingest(
    session: AsyncSession, row: Investigation, scan: InvestigationScan, job: Job | None
) -> list[InvestigationNode]:
    """Write one finished scan into the graph, once. Returns the nodes it reported."""
    cfg = await investigations.settings(session)
    scan.nodes_added, scan.edges_added, touched = await _ingest(
        session, row, scan, job, cfg.max_nodes
    )
    scan.ingested_at = datetime.now(UTC)
    # Everything it held is in the graph now; the row stays as the history of the run.
    scan.result = None
    investigations._touch(row)
    await session.flush()
    return touched


async def _close_stale(session: AsyncSession, row: Investigation) -> None:
    limit = datetime.now(UTC) - STALE_AFTER
    await session.execute(
        update_rows(InvestigationScan)
        .where(
            InvestigationScan.investigation_id == row.id,
            InvestigationScan.job_id.is_(None),
            InvestigationScan.status.in_([JobStatus.PENDING.value, JobStatus.RUNNING.value]),
            InvestigationScan.created_at < limit,
        )
        .values(status=JobStatus.FAILED.value, error="The worker stopped before the end.")
    )
    await session.execute(
        update_rows(InvestigationFlowRun)
        .where(
            InvestigationFlowRun.investigation_id == row.id,
            InvestigationFlowRun.status == "RUNNING",
            InvestigationFlowRun.updated_at < limit,
        )
        .values(status="FAILED", message="The worker stopped before the end.")
    )


def _split_id(graph_id: str) -> tuple[str, str]:
    kind, _, key = graph_id.partition(":")
    return kind, key


async def _ingest(
    session: AsyncSession,
    row: Investigation,
    scan: InvestigationScan,
    job: Job | None,
    max_nodes: int,
) -> tuple[int, int, list[InvestigationNode]]:
    started = datetime.now(UTC)
    if scan.node_id is None:
        return 0, 0, []  # the node was deleted while the scan ran
    origin_node = (
        await session.execute(select(InvestigationNode).where(InvestigationNode.id == scan.node_id))
    ).scalar_one_or_none()
    if origin_node is None:
        return 0, 0, []

    if job is not None:
        graph = extractor.extract(job)
    elif scan.result:
        graph = graph_from(scan.result)
    else:
        _merge_data(origin_node, {"findings": {scan.scanner: _failure(scan.error)}}, scan.scanner)
        return 0, 0, []
    total = await investigations._count_nodes(session, row.id)
    mapping: dict[str, InvestigationNode] = {}
    if graph.root:
        mapping[graph.root] = origin_node

    # One query for the nodes and one for the relations, whatever the size of the result.
    wanted: dict[str, tuple[str, str]] = {}
    for graph_id in graph.nodes:
        kind, key = _split_id(graph_id)
        wanted[graph_id] = (kind[:32], extractor.key_of(key)[:MAX_VALUE])
    present: dict[tuple[str, str], InvestigationNode] = {
        (node.kind, node.value_key): node
        for node in (
            await session.execute(
                select(InvestigationNode).where(
                    InvestigationNode.investigation_id == row.id,
                    tuple_(InvestigationNode.kind, InvestigationNode.value_key).in_(
                        list(set(wanted.values()))
                    ),
                )
            )
        ).scalars()
    }
    added_nodes = 0
    for graph_id, item in graph.nodes.items():
        if graph_id == graph.root:
            _merge_data(origin_node, item["data"], scan.scanner)
            continue
        kind, key = wanted[graph_id]
        existing = present.get((kind, key))
        if existing is None:
            if total >= max_nodes:
                continue
            existing = InvestigationNode(
                id=uuid.uuid4(),
                investigation_id=row.id,
                kind=kind,
                value=str(item["label"])[:MAX_VALUE],
                value_key=key,
                origin=f"scan:{scan.scanner}",
                data={},
                # The order of the result is the order of the graph: without it, nodes
                # written in one statement would share a timestamp.
                created_at=started + timedelta(microseconds=added_nodes),
            )
            session.add(existing)
            present[(kind, key)] = existing
            total += 1
            added_nodes += 1
        _merge_data(existing, item["data"], None)
        mapping[graph_id] = existing
    await session.flush()

    known: set[tuple[uuid.UUID, uuid.UUID, str]] = {
        (source, target, relation)
        for source, target, relation in (
            await session.execute(
                select(
                    InvestigationEdge.source_id,
                    InvestigationEdge.target_id,
                    InvestigationEdge.relation,
                ).where(
                    InvestigationEdge.investigation_id == row.id,
                    InvestigationEdge.source_id.in_({node.id for node in mapping.values()}),
                )
            )
        ).all()
    }
    added_edges = 0
    for edge in graph.edges.values():
        source, target = mapping.get(edge["source"]), mapping.get(edge["target"])
        if source is None or target is None or source.id == target.id:
            continue
        relation = str(edge["relation"])[:MAX_RELATION]
        if (source.id, target.id, relation) in known:
            continue
        known.add((source.id, target.id, relation))
        session.add(
            InvestigationEdge(
                investigation_id=row.id,
                source_id=source.id,
                target_id=target.id,
                relation=relation,
                origin=str(edge.get("plugin") or scan.scanner)[:64],
                job_id=job.id if job else None,
                created_at=started + timedelta(microseconds=added_edges),
            )
        )
        added_edges += 1
    await session.flush()
    touched = {node.id: node for node in mapping.values() if node.id != origin_node.id}
    return added_nodes, added_edges, list(touched.values())


def _failure(error: str | None) -> dict[str, Any]:
    return {"status": JobStatus.FAILED.value, "verdict": "unknown", "error": error, "tags": []}


def _merge_data(node: InvestigationNode, incoming: dict[str, Any], scanner: str | None) -> None:
    """Fold a scan's facts into the node. `findings` is kept per scanner, never overwritten."""
    merged = dict(node.data or {})
    for key, value in incoming.items():
        if key == "findings" and isinstance(value, dict):
            findings = dict(merged.get("findings") or {})
            findings.update(value)
            merged["findings"] = findings
        else:
            merged[key] = value
    node.data = merged  # reassigned so the JSONB change is tracked
