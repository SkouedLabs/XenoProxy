"""Investigations (experimental): case graphs grown by right-click scans.

Everything except `/availability` answers 404 while the feature is off in Settings, so
the feature is invisible rather than forbidden. Reading needs `jobs:read` and changing
a graph or launching a scan needs `jobs:write`, the same rights as the scan page.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import Field, FiniteFloat
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DbSession, client_ip, require
from app.core.errors import ValidationFailedError
from app.models.investigation import InvestigationScan
from app.models.job import Tlp
from app.models.user import User
from app.schemas.common import StrictModel
from app.services import (
    audit,
    dispatch,
    investigation_edit,
    investigation_ingest,
    investigation_read,
    investigations,
)

router = APIRouter(prefix="/investigations", tags=["investigations"])

Reader = Annotated[User, Depends(require("jobs:read"))]
Writer = Annotated[User, Depends(require("jobs:write"))]


class InvestigationCreate(StrictModel):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=1024)
    tlp: Tlp = Tlp.AMBER


class InvestigationPatch(StrictModel):
    title: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=1024)


class NodeCreate(StrictModel):
    value: str = Field(min_length=1, max_length=512)
    # Left out: the value is classified (ip, domain, url, hash...). Given: a free entity.
    kind: str | None = Field(default=None, max_length=32)
    x: FiniteFloat | None = None
    y: FiniteFloat | None = None


class NodePatch(StrictModel):
    """Only the fields sent are changed; a null or empty flag clears it."""

    value: str | None = Field(default=None, min_length=1, max_length=512)
    kind: str | None = Field(default=None, min_length=1, max_length=32)
    flag: str | None = Field(default=None, max_length=16)
    note: str | None = Field(default=None, max_length=8000)
    props: dict[str, str] | None = Field(default=None, max_length=40)
    x: FiniteFloat | None = None
    y: FiniteFloat | None = None


class Position(StrictModel):
    id: uuid.UUID
    x: FiniteFloat
    y: FiniteFloat


class Positions(StrictModel):
    positions: list[Position] = Field(max_length=5000)


class Selection(StrictModel):
    node_ids: list[uuid.UUID] = Field(min_length=1, max_length=5000)


class FlagSelection(Selection):
    flag: str | None = Field(default=None, max_length=16)


class MergeSelection(Selection):
    keep_id: uuid.UUID


class EdgePatch(StrictModel):
    relation: str = Field(min_length=1, max_length=64)
    reverse: bool = False


class EdgeCreate(StrictModel):
    source_id: uuid.UUID
    target_id: uuid.UUID
    relation: str = Field(min_length=1, max_length=64)


class ScanCreate(StrictModel):
    scanner: str = Field(min_length=1, max_length=64)


class BulkScanCreate(ScanCreate):
    # Each node is a query to a provider: a selection is bounded like a flow run.
    node_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)


@router.get("/availability", summary="Whether investigations are on, and which scan kinds")
async def availability(session: DbSession, _user: Reader) -> dict[str, bool]:
    return await investigations.availability(session)


@router.get("/search", summary="Find a node by value across investigations")
async def search(
    session: DbSession,
    _user: Reader,
    q: Annotated[str, Query(min_length=2, max_length=200)],
) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    return await investigation_read.search(session, _user, q)


@router.get("", summary="Investigations this user can open")
async def list_investigations(session: DbSession, user: Reader) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    return await investigations.list_for(session, user)


@router.post("", status_code=status.HTTP_201_CREATED, summary="Open an investigation")
async def create_investigation(
    payload: InvestigationCreate, request: Request, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.create(
        session, user, title=payload.title, description=payload.description, tlp=payload.tlp
    )
    await audit.record(
        session,
        action="investigation.create",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
        details={"tlp": row.tlp.value},
    )
    return investigations.describe(row, user)


@router.get("/{investigation_id}", summary="One investigation")
async def get_investigation(
    investigation_id: uuid.UUID, session: DbSession, user: Reader
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    return investigations.describe(await investigations.get(session, investigation_id, user), user)


@router.patch("/{investigation_id}", summary="Rename an investigation")
async def patch_investigation(
    investigation_id: uuid.UUID, payload: InvestigationPatch, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    await investigations.update(session, row, title=payload.title, description=payload.description)
    return investigations.describe(row, user)


@router.delete("/{investigation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_investigation(
    investigation_id: uuid.UUID, request: Request, session: DbSession, user: Writer
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    # Someone working on the case may drop one of its graphs, never the case itself.
    if row.parent_id is None:
        investigations.ensure_owner(row, user)
    await audit.record(
        session,
        action="investigation.delete",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
    )
    await investigations.delete(session, row)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{investigation_id}/graph", summary="Nodes, relations and scans")
async def get_graph(
    investigation_id: uuid.UUID,
    session: DbSession,
    user: Reader,
    since: Annotated[str | None, Query(max_length=64)] = None,
) -> dict[str, Any]:
    """With `since` set to the `version` last received, an unchanged graph answers so in a
    few bytes: an open page polls this every few seconds."""
    await investigations.ensure_enabled(session)
    # The row is locked so two open tabs polling at once never ingest the same scan twice.
    row = await investigations.get(session, investigation_id, user, lock=True)
    await investigation_ingest.sync(session, row)
    version = await investigation_read.version(session, row)
    if since == version:
        return {"version": version, "unchanged": True}
    return {"version": version, **await investigation_read.graph(session, row, user)}


@router.post(
    "/{investigation_id}/nodes",
    status_code=status.HTTP_201_CREATED,
    summary="Add a node by hand",
)
async def add_node(
    investigation_id: uuid.UUID, payload: NodeCreate, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    node, created = await investigations.add_node(
        session, row, raw=payload.value, kind=payload.kind, x=payload.x, y=payload.y
    )
    return {**investigation_read.node_view(node), "created": created}


@router.patch("/{investigation_id}/nodes/{node_id}", summary="Edit or move a node")
async def patch_node(
    investigation_id: uuid.UUID,
    node_id: uuid.UUID,
    payload: NodePatch,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    node = await investigations.get_node(session, row, node_id)
    await investigation_edit.edit_node(session, row, node, payload.model_dump(exclude_unset=True))
    return investigation_read.node_view(node)


@router.post("/{investigation_id}/nodes/positions", summary="Move several nodes")
async def move_nodes(
    investigation_id: uuid.UUID, payload: Positions, session: DbSession, user: Writer
) -> dict[str, int]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    moved = {item.id: (item.x, item.y) for item in payload.positions}
    return {"nodes": await investigation_edit.move_many(session, row, moved)}


@router.post("/{investigation_id}/nodes/flag", summary="Flag several nodes")
async def flag_nodes(
    investigation_id: uuid.UUID, payload: FlagSelection, session: DbSession, user: Writer
) -> dict[str, int]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    count = await investigation_edit.flag_many(session, row, payload.node_ids, payload.flag)
    return {"nodes": count}


@router.post("/{investigation_id}/nodes/delete", summary="Delete several nodes")
async def delete_nodes(
    investigation_id: uuid.UUID, payload: Selection, session: DbSession, user: Writer
) -> dict[str, int]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return {"nodes": await investigation_edit.delete_many(session, row, payload.node_ids)}


@router.post("/{investigation_id}/nodes/merge", summary="Merge several nodes into one")
async def merge_nodes(
    investigation_id: uuid.UUID, payload: MergeSelection, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    # Locked: a poll writing a scan's result must not meet a half-merged graph.
    row = await investigations.get(session, investigation_id, user, lock=True)
    node = await investigation_edit.merge(session, row, payload.keep_id, payload.node_ids)
    return investigation_read.node_view(node)


@router.delete("/{investigation_id}/nodes/{node_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_node(
    investigation_id: uuid.UUID, node_id: uuid.UUID, session: DbSession, user: Writer
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    node = await investigations.get_node(session, row, node_id)
    await investigations.delete_node(session, row, node)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{investigation_id}/edges",
    status_code=status.HTTP_201_CREATED,
    summary="Relate two nodes by hand",
)
async def add_edge(
    investigation_id: uuid.UUID, payload: EdgeCreate, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    edge, created = await investigations.add_edge(
        session,
        row,
        source_id=payload.source_id,
        target_id=payload.target_id,
        relation=payload.relation,
    )
    return {
        "id": str(edge.id),
        "source": str(edge.source_id),
        "target": str(edge.target_id),
        "relation": edge.relation,
        "origin": edge.origin,
        "job_id": None,
        "created": created,
    }


@router.patch("/{investigation_id}/edges/{edge_id}", summary="Rename or reverse a relation")
async def patch_edge(
    investigation_id: uuid.UUID,
    edge_id: uuid.UUID,
    payload: EdgePatch,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    edge = await investigation_edit.edit_edge(
        session, row, edge_id, payload.relation, payload.reverse
    )
    return {
        "id": str(edge.id),
        "source": str(edge.source_id),
        "target": str(edge.target_id),
        "relation": edge.relation,
        "origin": edge.origin,
        "job_id": str(edge.job_id) if edge.job_id else None,
    }


@router.delete("/{investigation_id}/edges/{edge_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_edge(
    investigation_id: uuid.UUID, edge_id: uuid.UUID, session: DbSession, user: Writer
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    await investigations.delete_edge(session, row, edge_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{investigation_id}/nodes/{node_id}/scanners",
    summary="Scanners the right-click menu offers for a node",
)
async def node_scanners(
    investigation_id: uuid.UUID, node_id: uuid.UUID, session: DbSession, user: Reader
) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    node = await investigations.get_node(session, row, node_id)
    return await investigations.scanners_for(session, row, node)


@router.post(
    "/{investigation_id}/nodes/{node_id}/scans",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Run one scanner on a node",
)
async def launch_scan(
    investigation_id: uuid.UUID,
    node_id: uuid.UUID,
    payload: ScanCreate,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    node = await investigations.get_node(session, row, node_id)
    scan, already = await investigations.launch_scan(
        session, row, node, user, scanner=payload.scanner
    )
    if not already:
        await _record_scan(session, request, user, row.id, scan, [node.value])
        await session.commit()
        await dispatch.run_scans(session, request.app.state.queue, [scan])
    return {
        "scan_id": str(scan.id),
        "job_id": str(scan.job_id) if scan.job_id else None,
        "scanner": scan.scanner,
        "interaction": scan.interaction,
        "already_running": already,
    }


async def _record_scan(
    session: AsyncSession,
    request: Request,
    user: User,
    investigation_id: uuid.UUID,
    scan: InvestigationScan,
    values: list[str],
) -> None:
    await audit.record(
        session,
        action="investigation.scan",
        actor=user.username,
        actor_id=user.id,
        target=str(investigation_id),
        ip_address=client_ip(request),
        details={
            "scanner": scan.scanner,
            "interaction": scan.interaction,
            "nodes": values,
            "job_id": str(scan.job_id) if scan.job_id else None,
        },
    )


@router.post("/{investigation_id}/scanners", summary="Scanners that fit a selection of nodes")
async def selection_scanners(
    investigation_id: uuid.UUID, payload: Selection, session: DbSession, user: Reader
) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return await investigations.scanners_for_many(session, row, payload.node_ids)


@router.post(
    "/{investigation_id}/scans",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Run one scanner on several nodes",
)
async def launch_scans(
    investigation_id: uuid.UUID,
    payload: BulkScanCreate,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    """Nodes the scanner does not support are left out and counted, not an error."""
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    started: list[InvestigationScan] = []
    values: list[str] = []
    refused: list[str] = []
    for node in await investigations.get_nodes(session, row, payload.node_ids):
        try:
            scan, already = await investigations.launch_scan(
                session, row, node, user, scanner=payload.scanner
            )
        except ValidationFailedError as exc:
            refused.append(str(exc))
            continue
        if not already:
            started.append(scan)
            values.append(node.value)
    if not started and refused:
        raise ValidationFailedError(refused[0])
    if started:
        await _record_scan(session, request, user, row.id, started[0], values)
    await session.commit()
    await dispatch.run_scans(session, request.app.state.queue, started)
    return {"launched": len(started), "refused": len(refused)}


@router.get("/{investigation_id}/path", summary="Shortest chain of relations between two nodes")
async def shortest_path(
    investigation_id: uuid.UUID,
    session: DbSession,
    user: Reader,
    source: uuid.UUID,
    target: uuid.UUID,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return await investigation_read.shortest_path(session, row, source, target)
