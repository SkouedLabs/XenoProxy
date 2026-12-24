"""Investigations (experimental), around the graph: sub-graphs, analyses, sharing,
import, questions to the model, and flows.

Same rules as `investigations.py`: 404 while the feature is off, `jobs:read` to read,
`jobs:write` to change anything or make a scan leave.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import Field, FiniteFloat, StringConstraints

from app.api.deps import DbSession, client_ip, require
from app.core.errors import RateLimitedError
from app.core.rate_limit import limiter
from app.models.user import User
from app.schemas.common import StrictModel
from app.services import (
    audit,
    dispatch,
    investigation_case,
    investigation_flows,
    investigation_import,
    investigation_library,
    investigation_overview,
    investigation_report,
    investigations,
)
from app.services.export import HTML_CSP

router = APIRouter(prefix="/investigations", tags=["investigations"])
flows_router = APIRouter(prefix="/investigation-flows", tags=["investigations"])

Reader = Annotated[User, Depends(require("jobs:read"))]
Writer = Annotated[User, Depends(require("jobs:write"))]
Exporter = Annotated[User, Depends(require("jobs:export"))]

# Building a report reads the whole case.
REPORTS_PER_MINUTE = 10


# Indentation and leading separators mean something here.
Verbatim = Annotated[str, StringConstraints(strip_whitespace=False)]


class GraphCreate(StrictModel):
    title: str = Field(min_length=1, max_length=160)


class NoteWrite(StrictModel):
    title: str = Field(min_length=1, max_length=160)
    body: Verbatim = Field(default="", max_length=200_000)


class ShareCreate(StrictModel):
    username: str = Field(min_length=1, max_length=128)


class GroupShareCreate(StrictModel):
    group_id: uuid.UUID


class PastTurn(StrictModel):
    question: str = Field(min_length=1, max_length=2000)
    answer: str = Field(max_length=8000)


class Question(StrictModel):
    question: str = Field(min_length=1, max_length=2000)
    node_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    history: list[PastTurn] = Field(default_factory=list, max_length=6)


class ImportPreview(StrictModel):
    format: Literal["txt", "csv", "json"]
    content: Verbatim = Field(min_length=1, max_length=1_500_000)


class ImportEntity(StrictModel):
    ref: str = Field(max_length=128)
    value: str = Field(min_length=1, max_length=2048)
    kind: str | None = Field(default=None, max_length=32)
    note: str = Field(default="", max_length=8000)
    flag: str | None = Field(default=None, max_length=16)
    props: dict[str, str] = Field(default_factory=dict, max_length=40)
    x: FiniteFloat | None = None
    y: FiniteFloat | None = None


class ImportRelation(StrictModel):
    source: str = Field(max_length=128)
    target: str = Field(max_length=128)
    relation: str = Field(max_length=256)


class ImportExecute(StrictModel):
    entities: list[ImportEntity] = Field(min_length=1, max_length=investigation_import.MAX_ENTITIES)
    relations: list[ImportRelation] = Field(
        default_factory=list, max_length=investigation_import.MAX_RELATIONS
    )


class FlowStep(StrictModel):
    id: str = Field(min_length=1, max_length=32)
    scanner: str = Field(min_length=1, max_length=64)
    parent: str | None = Field(default=None, max_length=32)


class FlowWrite(StrictModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=512)
    input_kind: str = Field(min_length=1, max_length=32)
    steps: list[FlowStep] = Field(min_length=1, max_length=investigation_flows.MAX_STEPS)


class TaskCreate(StrictModel):
    title: str = Field(min_length=1, max_length=240)


class TaskPatch(StrictModel):
    title: str | None = Field(default=None, min_length=1, max_length=240)
    done: bool | None = None


class FlowStart(StrictModel):
    flow_id: uuid.UUID
    node_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)


# --------------------------------------------------------------------------
# Sub-graphs, analyses, sharing
# --------------------------------------------------------------------------


@router.post(
    "/{investigation_id}/graphs",
    status_code=status.HTTP_201_CREATED,
    summary="Add another graph to the case",
)
async def create_graph(
    investigation_id: uuid.UUID, payload: GraphCreate, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return investigations.describe(
        await investigations.create_subgraph(session, row, user, payload.title), user
    )


@router.get("/{investigation_id}/notes", summary="Analyses of the case")
async def list_notes(
    investigation_id: uuid.UUID, session: DbSession, user: Reader
) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return [investigation_case.note_view(n) for n in await investigation_case.notes(session, row)]


@router.post(
    "/{investigation_id}/notes", status_code=status.HTTP_201_CREATED, summary="Write an analysis"
)
async def create_note(
    investigation_id: uuid.UUID, payload: NoteWrite, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    note = await investigation_case.save_note(
        session, row, user, note_id=None, title=payload.title, body=payload.body
    )
    return investigation_case.note_view(note)


@router.put("/{investigation_id}/notes/{note_id}", summary="Rewrite an analysis")
async def update_note(
    investigation_id: uuid.UUID,
    note_id: uuid.UUID,
    payload: NoteWrite,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    note = await investigation_case.save_note(
        session, row, user, note_id=note_id, title=payload.title, body=payload.body
    )
    return investigation_case.note_view(note)


@router.delete("/{investigation_id}/notes/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_note(
    investigation_id: uuid.UUID, note_id: uuid.UUID, session: DbSession, user: Writer
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    await investigation_case.delete_note(session, row, note_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{investigation_id}/members", summary="Owner, accounts and groups with access")
async def list_members(
    investigation_id: uuid.UUID, session: DbSession, user: Reader
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return await investigation_case.members(session, row)


@router.post("/{investigation_id}/members", summary="Share the case with one account")
async def add_member(
    investigation_id: uuid.UUID,
    payload: ShareCreate,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    person = await investigation_case.share(session, row, user, payload.username)
    await audit.record(
        session,
        action="investigation.share",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
        details={"with": person.username},
    )
    return await investigation_case.members(session, row)


@router.delete("/{investigation_id}/members/{user_id}", summary="Stop sharing with one account")
async def remove_member(
    investigation_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    await investigation_case.unshare(session, row, user, user_id)
    await audit.record(
        session,
        action="investigation.unshare",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
        details={"user_id": str(user_id)},
    )
    return await investigation_case.members(session, row)


@router.get("/sharing/groups", summary="Groups the caller may share a case with")
async def list_shareable_groups(session: DbSession, user: Reader) -> list[dict[str, str]]:
    await investigations.ensure_enabled(session)
    return await investigation_case.shareable_groups(session, user)


@router.post("/{investigation_id}/groups", summary="Share the case with a group")
async def add_group(
    investigation_id: uuid.UUID,
    payload: GroupShareCreate,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    group = await investigation_case.share_group(session, row, user, payload.group_id)
    await audit.record(
        session,
        action="investigation.share",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
        details={"with_group": group.name},
    )
    return await investigation_case.members(session, row)


@router.delete("/{investigation_id}/groups/{group_id}", summary="Stop sharing with a group")
async def remove_group(
    investigation_id: uuid.UUID,
    group_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    await investigation_case.unshare_group(session, row, user, group_id)
    await audit.record(
        session,
        action="investigation.unshare",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
        details={"group_id": str(group_id)},
    )
    return await investigation_case.members(session, row)


@router.post("/{investigation_id}/ask", summary="Ask the configured model about the graph")
async def ask(
    investigation_id: uuid.UUID, payload: Question, session: DbSession, user: Writer
) -> dict[str, str]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    answer = await investigation_case.ask(
        session,
        row,
        user,
        question=payload.question,
        node_ids=payload.node_ids,
        history=[(turn.question, turn.answer) for turn in payload.history],
    )
    return {"answer": answer}


# --------------------------------------------------------------------------
# Import
# --------------------------------------------------------------------------


@router.post("/{investigation_id}/import/preview", summary="Read a file without writing anything")
async def preview_import(
    investigation_id: uuid.UUID, payload: ImportPreview, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return await investigation_import.preview(
        session, row, file_format=payload.format, content=payload.content
    )


@router.post("/{investigation_id}/import", summary="Write the entities the analyst kept")
async def execute_import(
    investigation_id: uuid.UUID,
    payload: ImportExecute,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, int]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user, lock=True)
    done = await investigation_import.execute(
        session,
        row,
        entities=[item.model_dump() for item in payload.entities],
        relations=[item.model_dump() for item in payload.relations],
    )
    await audit.record(
        session,
        action="investigation.import",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
        details=dict(done),
    )
    return done


# --------------------------------------------------------------------------
# Flows
# --------------------------------------------------------------------------


@router.post(
    "/{investigation_id}/flow-runs",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Run a flow on nodes",
)
async def start_flow(
    investigation_id: uuid.UUID,
    payload: FlowStart,
    request: Request,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    flow = await investigation_flows.get(session, payload.flow_id)
    run, scans = await investigation_flows.start(session, row, user, flow, payload.node_ids)
    await audit.record(
        session,
        action="investigation.flow",
        actor=user.username,
        actor_id=user.id,
        target=str(row.id),
        ip_address=client_ip(request),
        details={"flow": flow.name, "run_id": str(run.id), "scans": len(scans)},
    )
    answer = {"id": str(run.id), "scans_launched": len(scans), "scans_refused": run.scans_refused}
    await session.commit()
    await dispatch.run_scans(session, request.app.state.queue, scans, flow_run=run)
    return answer


@router.post("/{investigation_id}/flow-preview", summary="What a flow would do, sending nothing")
async def preview_flow(
    investigation_id: uuid.UUID, payload: FlowStart, session: DbSession, user: Reader
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    flow = await investigation_flows.get(session, payload.flow_id)
    return await investigation_flows.preview(session, row, flow, payload.node_ids)


@router.get(
    "/{investigation_id}/report",
    summary="The whole case as one HTML file",
    response_class=Response,
    responses={200: {"content": {"text/html": {}}}},
)
async def get_report(
    investigation_id: uuid.UUID, request: Request, session: DbSession, user: Exporter
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    if limiter.consume(("investigation-report", str(user.id)), REPORTS_PER_MINUTE, 60) is not None:
        raise RateLimitedError("Too many reports; retry in a minute.")
    case = await investigations.case_of(session, row)
    content = await investigation_report.render(session, row, user)
    await audit.record(
        session,
        action="investigation.export",
        actor=user.username,
        actor_id=user.id,
        target=str(case.id),
        ip_address=client_ip(request),
        details={"format": "html"},
    )
    return Response(
        content=content,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="xenoproxy-investigation-{case.id}.html"',
            "Content-Security-Policy": HTML_CSP,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/{investigation_id}/overview", summary="Figures, activity and tasks of the case")
async def get_overview(
    investigation_id: uuid.UUID, session: DbSession, user: Reader
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    return await investigation_overview.overview(session, row)


@router.post("/{investigation_id}/tasks", status_code=status.HTTP_201_CREATED, summary="Add a task")
async def create_task(
    investigation_id: uuid.UUID, payload: TaskCreate, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    task = await investigation_overview.add_task(session, row, user, payload.title)
    return investigation_overview.task_view(task)


@router.patch("/{investigation_id}/tasks/{task_id}", summary="Rename, close or reopen a task")
async def update_task(
    investigation_id: uuid.UUID,
    task_id: uuid.UUID,
    payload: TaskPatch,
    session: DbSession,
    user: Writer,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    task = await investigation_overview.change_task(
        session, row, user, task_id, title=payload.title, done=payload.done
    )
    return investigation_overview.task_view(task)


@router.delete("/{investigation_id}/tasks/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_task(
    investigation_id: uuid.UUID, task_id: uuid.UUID, session: DbSession, user: Writer
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user)
    await investigation_overview.delete_task(session, row, task_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{investigation_id}/flow-runs/{run_id}/stop",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Start no further step of a flow run",
)
async def stop_flow(
    investigation_id: uuid.UUID, run_id: uuid.UUID, session: DbSession, user: Writer
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigations.get(session, investigation_id, user, lock=True)
    await investigation_flows.stop(session, row, run_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@flows_router.get("", summary="Saved flows")
async def list_flows(session: DbSession, _user: Reader) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    return [investigation_flows.describe(f) for f in await investigation_flows.list_all(session)]


@flows_router.get("/scanners", summary="Scanners a flow step can use")
async def flow_scanners(session: DbSession, _user: Reader) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    return investigation_flows.catalogue((await investigation_library.declared(session)).values())


@flows_router.post("", status_code=status.HTTP_201_CREATED, summary="Save a new flow")
async def create_flow(payload: FlowWrite, session: DbSession, user: Writer) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    return investigation_flows.describe(
        await investigation_flows.save(session, user, None, **payload.model_dump())
    )


@flows_router.put("/{flow_id}", summary="Change a flow")
async def update_flow(
    flow_id: uuid.UUID, payload: FlowWrite, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    flow = await investigation_flows.get(session, flow_id)
    return investigation_flows.describe(
        await investigation_flows.save(session, user, flow, **payload.model_dump())
    )


@flows_router.delete("/{flow_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_flow(flow_id: uuid.UUID, session: DbSession, user: Writer) -> Response:
    await investigations.ensure_enabled(session)
    flow = await investigation_flows.get(session, flow_id)
    investigation_flows.ensure_owner(flow, user)
    await session.delete(flow)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
