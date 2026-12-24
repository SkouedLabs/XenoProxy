"""The case at a glance: figures over all its graphs, recent activity, and its tasks."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError, ValidationFailedError
from app.models.investigation import (
    Investigation,
    InvestigationEdge,
    InvestigationFlowRun,
    InvestigationNode,
    InvestigationNote,
    InvestigationScan,
    InvestigationTask,
)
from app.models.job import Job, JobStatus
from app.models.user import User
from app.services import investigations

MAX_TASKS = 200
RECENT = 40


def task_view(task: InvestigationTask) -> dict[str, Any]:
    return {
        "id": str(task.id),
        "title": task.title,
        "done": task.done,
        "created_by": task.created_by,
        "created_at": task.created_at,
        "done_by": task.done_by,
        "done_at": task.done_at,
    }


async def overview(session: AsyncSession, row: Investigation) -> dict[str, Any]:
    case = await investigations.case_of(session, row)
    ids = [graph.id for graph in await investigations.graphs_of(session, row)]

    kinds = (
        await session.execute(
            select(InvestigationNode.kind, func.count())
            .where(InvestigationNode.investigation_id.in_(ids))
            .group_by(InvestigationNode.kind)
            .order_by(func.count().desc(), InvestigationNode.kind)
        )
    ).all()
    flags = (
        await session.execute(
            select(InvestigationNode.flag, func.count())
            .where(InvestigationNode.investigation_id.in_(ids), InvestigationNode.flag.is_not(None))
            .group_by(InvestigationNode.flag)
        )
    ).all()
    relations = (
        await session.execute(
            select(func.count()).where(InvestigationEdge.investigation_id.in_(ids))
        )
    ).scalar_one()

    ends = union_all(
        select(InvestigationEdge.source_id.label("node_id")).where(
            InvestigationEdge.investigation_id.in_(ids)
        ),
        select(InvestigationEdge.target_id).where(InvestigationEdge.investigation_id.in_(ids)),
    ).subquery()
    degree = select(ends.c.node_id, func.count().label("links")).group_by(ends.c.node_id).subquery()
    central = (
        await session.execute(
            select(InvestigationNode, degree.c.links)
            .join(degree, degree.c.node_id == InvestigationNode.id)
            .order_by(degree.c.links.desc(), InvestigationNode.value)
            .limit(8)
        )
    ).all()

    scans: dict[str, int] = {}
    for own, job, count in (
        await session.execute(
            select(InvestigationScan.status, Job.status, func.count())
            .outerjoin(Job, Job.id == InvestigationScan.job_id)
            .where(InvestigationScan.investigation_id.in_(ids))
            .group_by(InvestigationScan.status, Job.status)
        )
    ).all():
        status = job.value if job else (own or JobStatus.FAILED.value)
        scans[status] = scans.get(status, 0) + count
    tasks = (
        await session.execute(
            select(InvestigationTask)
            .where(InvestigationTask.investigation_id == case.id)
            .order_by(InvestigationTask.done, InvestigationTask.created_at)
        )
    ).scalars()
    notes = (
        await session.execute(
            select(func.count()).where(InvestigationNote.investigation_id == case.id)
        )
    ).scalar_one()
    return {
        "graphs": len(ids),
        "nodes": sum(count for _, count in kinds),
        "relations": relations,
        "notes": notes,
        "kinds": [{"kind": kind, "count": count} for kind, count in kinds],
        "flags": [{"flag": flag, "count": count} for flag, count in flags],
        "scans": scans,
        "central": [
            {
                "id": str(node.id),
                "graph_id": str(node.investigation_id),
                "kind": node.kind,
                "value": node.value,
                "links": links,
            }
            for node, links in central
        ],
        "tasks": [task_view(task) for task in tasks],
        "activity": await _activity(session, case.id, ids),
    }


async def _activity(
    session: AsyncSession, case_id: uuid.UUID, ids: list[uuid.UUID]
) -> list[dict[str, Any]]:
    """The latest events, read from the rows that record them: nothing is logged twice."""
    events: list[dict[str, Any]] = []

    def add(kind: str, at: datetime | None, who: str | None, text: str, more: str = "") -> None:
        if at is not None:
            events.append({"type": kind, "at": at, "by": who, "text": text, "detail": more})

    for scan, value in (
        await session.execute(
            select(InvestigationScan, InvestigationNode.value)
            .outerjoin(InvestigationNode, InvestigationNode.id == InvestigationScan.node_id)
            .where(
                InvestigationScan.investigation_id.in_(ids),
                # The scans of a flow are told by its own line.
                InvestigationScan.flow_run_id.is_(None),
            )
            .order_by(InvestigationScan.created_at.desc())
            .limit(RECENT)
        )
    ).all():
        found = scan.error or f"+{scan.nodes_added} node(s), +{scan.edges_added} relation(s)"
        add(
            "scan",
            scan.created_at,
            scan.requested_by,
            f"{scan.scanner} on {value or 'a deleted node'}",
            found if scan.ingested_at else "running",
        )
    for run in (
        await session.execute(
            select(InvestigationFlowRun)
            .where(InvestigationFlowRun.investigation_id.in_(ids))
            .order_by(InvestigationFlowRun.created_at.desc())
            .limit(RECENT)
        )
    ).scalars():
        add(
            "flow",
            run.created_at,
            run.requested_by,
            run.flow_name,
            f"{run.status.lower()}, {run.scans_launched} scan(s)",
        )
    for note in (
        await session.execute(
            select(InvestigationNote).where(InvestigationNote.investigation_id == case_id)
        )
    ).scalars():
        add("note", note.updated_at, note.updated_by, note.title)
    for task in (
        await session.execute(
            select(InvestigationTask).where(InvestigationTask.investigation_id == case_id)
        )
    ).scalars():
        add("task", task.created_at, task.created_by, task.title, "added")
        add("task", task.done_at, task.done_by, task.title, "done")
    for node in (
        await session.execute(
            select(InvestigationNode)
            .where(
                InvestigationNode.investigation_id.in_(ids),
                InvestigationNode.origin.not_like("scan:%"),
            )
            .order_by(InvestigationNode.created_at.desc())
            .limit(RECENT)
        )
    ).scalars():
        add("node", node.created_at, None, node.value, node.kind)
    events.sort(key=lambda event: event["at"], reverse=True)
    return events[:RECENT]


# --------------------------------------------------------------------------
# Tasks
# --------------------------------------------------------------------------


async def add_task(
    session: AsyncSession, row: Investigation, user: User, title: str
) -> InvestigationTask:
    case = await investigations.case_of(session, row)
    if not title.strip():
        raise ValidationFailedError("A task needs a title.")
    count = (
        await session.execute(
            select(func.count()).where(InvestigationTask.investigation_id == case.id)
        )
    ).scalar_one()
    if count >= MAX_TASKS:
        raise ValidationFailedError(f"A case holds at most {MAX_TASKS} tasks.")
    task = InvestigationTask(
        investigation_id=case.id,
        title=title.strip(),
        done=False,
        created_by=user.username,
        created_at=datetime.now(UTC),
    )
    session.add(task)
    await session.flush()
    return task


async def _task(session: AsyncSession, row: Investigation, task_id: uuid.UUID) -> InvestigationTask:
    case = await investigations.case_of(session, row)
    task = await session.get(InvestigationTask, task_id)
    if task is None or task.investigation_id != case.id:
        raise NotFoundError("Task not found.")
    return task


async def change_task(
    session: AsyncSession,
    row: Investigation,
    user: User,
    task_id: uuid.UUID,
    *,
    title: str | None,
    done: bool | None,
) -> InvestigationTask:
    task = await _task(session, row, task_id)
    if title is not None and title.strip():
        task.title = title.strip()
    if done is not None and done != task.done:
        task.done = done
        task.done_by = user.username if done else None
        task.done_at = datetime.now(UTC) if done else None
    await session.flush()
    return task


async def delete_task(session: AsyncSession, row: Investigation, task_id: uuid.UUID) -> None:
    await session.delete(await _task(session, row, task_id))
    await session.flush()
