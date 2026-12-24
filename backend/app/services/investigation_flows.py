"""Flows: a saved chain of scanners, run on nodes by the worker.

A flow is a tree of steps. A step without a parent runs on the nodes the analyst chose;
any other step runs on what its parent step just found, on the nodes its scanner
supports. The worker advances a run: it ingests the scans that finished, starts the next
steps on their results, and comes back a few seconds later until nothing is left.

A flow has no right of its own. Each scan goes through `investigations.launch_scan` as
the person who started the run, so TLP, the active and passive switches and disabled
plugins refuse it exactly as they would refuse a click.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import enrichers
from app.api.deps import PERMISSIONS
from app.core.errors import (
    AppError,
    ForbiddenError,
    NotFoundError,
    ValidationFailedError,
)
from app.core.logging import get_logger
from app.models.investigation import (
    Investigation,
    InvestigationFlow,
    InvestigationFlowRun,
    InvestigationNode,
    InvestigationScan,
)
from app.models.job import ObservableType, PluginKind
from app.models.user import User
from app.plugins import load_all
from app.plugins.base.registry import iter_plugins
from app.services import investigation_default_flows as defaults
from app.services import investigation_ingest, investigations
from app.services import investigation_library as library
from app.services import investigation_scanners as scanners
from app.services.investigation_scanners import Role

logger = get_logger(__name__)

MAX_STEPS = 20
# Fan-out bound: a domain has 40 addresses, each with three steps, and so on.
MAX_SCANS_PER_RUN = 100
POLL_SECONDS = 3

RUNNING, DONE, STOPPED, FAILED = "RUNNING", "DONE", "STOPPED", "FAILED"


def catalogue(declared: Iterable[enrichers.Enricher] = ()) -> list[dict[str, Any]]:
    """Every scanner a flow step can use, with the node kinds it accepts."""
    load_all()
    declared = list(declared)
    out = [
        {
            "name": item.name,
            "label": item.label,
            "description": item.description,
            "interaction": item.interaction.value,
            "family": "enricher",
            "kinds": sorted(item.kinds),
        }
        for item in [*enrichers.load().values(), *declared]
    ]
    for cls in iter_plugins(PluginKind.ANALYZER):
        if scanners.role_of(cls) is not Role.SCANNER:
            continue
        kinds = {kind.value for kind in ObservableType if cls.supports(kind)} - {"file"}
        if "generic" in kinds:
            kinds |= {"email", "asn"}
        out.append(
            {
                "name": cls.name,
                "label": cls.label,
                "description": cls.description,
                "interaction": scanners.base_interaction(cls).value,
                "family": "analyzer",
                "kinds": sorted(kinds),
            }
        )
    return sorted(out, key=lambda item: item["label"].lower())


def _kinds(declared: Iterable[enrichers.Enricher] = ()) -> dict[str, set[str]]:
    return {item["name"]: set(item["kinds"]) for item in catalogue(declared)}


def check_steps(
    input_kind: str,
    steps: list[dict[str, Any]],
    declared: Iterable[enrichers.Enricher] = (),
) -> list[dict[str, Any]]:
    """Refuse a flow that could not run: unknown scanner, broken tree, wrong input."""
    if not steps:
        raise ValidationFailedError("A flow needs at least one step.")
    if len(steps) > MAX_STEPS:
        raise ValidationFailedError(f"A flow holds at most {MAX_STEPS} steps.")
    known = _kinds(declared)
    seen: set[str] = set()
    cleaned = []
    for step in steps:
        step_id, scanner, parent = str(step["id"]), str(step["scanner"]), step.get("parent")
        if step_id in seen:
            raise ValidationFailedError("Two steps have the same identifier.")
        if scanner not in known:
            raise ValidationFailedError(f"'{scanner}' is not a graph scanner.")
        # A parent must come earlier in the list, which also rules out a cycle.
        if parent and parent not in seen:
            raise ValidationFailedError("A step must come after the step it follows.")
        if not parent and input_kind not in known[scanner]:
            raise ValidationFailedError(f"'{scanner}' does not accept a {input_kind} node.")
        seen.add(step_id)
        cleaned.append({"id": step_id, "scanner": scanner, "parent": parent or None})
    return cleaned


def describe(flow: InvestigationFlow) -> dict[str, Any]:
    return {
        "id": str(flow.id),
        "name": flow.name,
        "description": flow.description,
        "input_kind": flow.input_kind,
        "steps": flow.steps,
        "created_by": flow.created_by,
        "updated_at": flow.updated_at,
        "built_in": defaults.is_built_in(flow),
    }


async def list_all(session: AsyncSession) -> list[InvestigationFlow]:
    """Flows are shared by everyone who can use investigations; they hold no case data."""
    saved = (
        await session.execute(
            select(InvestigationFlow).order_by(func.lower(InvestigationFlow.name))
        )
    ).scalars()
    return [*defaults.list_all(), *saved]


async def get(session: AsyncSession, flow_id: uuid.UUID) -> InvestigationFlow:
    flow = defaults.get(flow_id) or await session.get(InvestigationFlow, flow_id)
    if flow is None:
        raise NotFoundError("The flow does not exist.")
    return flow


async def save(
    session: AsyncSession,
    user: User,
    flow: InvestigationFlow | None,
    *,
    name: str,
    description: str,
    input_kind: str,
    steps: list[dict[str, Any]],
) -> InvestigationFlow:
    cleaned = check_steps(input_kind, steps, (await library.declared(session)).values())
    if flow is None:
        flow = InvestigationFlow(created_by_id=user.id, created_by=user.username)
        session.add(flow)
    else:
        ensure_owner(flow, user)
    flow.name, flow.description = name.strip(), description.strip()
    flow.input_kind, flow.steps = input_kind, cleaned
    flow.updated_at = datetime.now(UTC)
    await session.flush()
    return flow


def ensure_owner(flow: InvestigationFlow, user: User) -> None:
    if defaults.is_built_in(flow):
        raise ForbiddenError("This flow comes with XenoProxy. Copy it to make your own.")
    if not user.is_admin and flow.created_by_id != user.id:
        raise ForbiddenError("Only its author or an administrator can change this flow.")


# --------------------------------------------------------------------------
# Running
# --------------------------------------------------------------------------


async def start(
    session: AsyncSession,
    row: Investigation,
    user: User,
    flow: InvestigationFlow,
    node_ids: list[uuid.UUID],
) -> tuple[InvestigationFlowRun, list[InvestigationScan]]:
    nodes = [
        node
        for node in await investigations.get_nodes(session, row, node_ids)
        if investigations.kind_of(node) == flow.input_kind
    ]
    if not nodes:
        raise ValidationFailedError(f"This flow starts from a {flow.input_kind} node.")
    run = InvestigationFlowRun(
        investigation_id=row.id,
        flow_id=None if defaults.is_built_in(flow) else flow.id,
        flow_name=flow.name,
        steps=flow.steps,
        status=RUNNING,
        scans_launched=0,
        scans_refused=0,
        requested_by_id=user.id,
        requested_by=user.username,
        updated_at=datetime.now(UTC),
    )
    session.add(run)
    await session.flush()
    first = [step for step in run.steps if not step.get("parent")]
    launched = await _launch(session, row, run, user, first, nodes)
    if not launched:
        raise ValidationFailedError(run.message or "No step of this flow can run on the selection.")
    return run, launched


async def preview(
    session: AsyncSession, row: Investigation, flow: InvestigationFlow, node_ids: list[uuid.UUID]
) -> dict[str, Any]:
    """What starting this flow would do, step by step, without sending anything."""
    nodes = [
        node
        for node in await investigations.get_nodes(session, row, node_ids)
        if investigations.kind_of(node) == flow.input_kind
    ]
    listed = {c["name"]: c for c in catalogue((await library.declared(session)).values())}
    offers: dict[str, dict[str, dict[str, Any]]] = {}
    steps = []
    for step in flow.steps:
        scanner = step["scanner"]
        entry = listed.get(scanner)
        kinds = entry["kinds"] if entry else []
        kind = flow.input_kind if not step.get("parent") else next(iter(kinds), "")
        if kind and kind not in offers:
            # Whether a scanner may run depends on the kind and the case, not on the value.
            sample = InvestigationNode(kind=kind, value="", data={})
            offers[kind] = {
                item["name"]: item
                for item in await investigations.scanners_for(session, row, sample)
            }
        offer = offers.get(kind, {}).get(scanner)
        steps.append(
            {
                "id": step["id"],
                "parent": step.get("parent"),
                "scanner": scanner,
                "label": entry["label"] if entry else scanner,
                "interaction": offer["interaction"] if offer else None,
                "kinds": kinds,
                "available": bool(offer and offer["available"]),
                "reason": offer["reason"] if offer else "This scanner no longer exists.",
            }
        )
    return {"input_kind": flow.input_kind, "nodes": len(nodes), "steps": steps}


async def _launch(
    session: AsyncSession,
    row: Investigation,
    run: InvestigationFlowRun,
    user: User,
    steps: list[dict[str, Any]],
    nodes: list[InvestigationNode],
) -> list[InvestigationScan]:
    """Start these steps on these nodes, once per (node, scanner) and within the bound."""
    if not steps or not nodes:
        return []
    done = {
        (node_id, scanner)
        for node_id, scanner in (
            await session.execute(
                select(InvestigationScan.node_id, InvestigationScan.scanner).where(
                    InvestigationScan.flow_run_id == run.id
                )
            )
        ).all()
    }
    known = _kinds((await library.declared(session)).values())
    launched: list[InvestigationScan] = []
    for step in steps:
        for node in nodes:
            scanner = step["scanner"]
            if investigations.kind_of(node) not in known.get(scanner, set()):
                continue
            if (node.id, scanner) in done:
                continue
            if run.scans_launched >= MAX_SCANS_PER_RUN:
                run.message = f"Stopped at {MAX_SCANS_PER_RUN} scans, the limit for one run."
                return launched
            done.add((node.id, scanner))
            try:
                async with session.begin_nested():
                    scan, already = await investigations.launch_scan(
                        session,
                        row,
                        node,
                        user,
                        scanner=scanner,
                        flow_run_id=run.id,
                        step_id=step["id"],
                    )
            except AppError as exc:
                run.scans_refused += 1
                run.message = f"{scanner}: {exc}"[:256]
                continue
            if already:
                continue  # someone else's click is running it; its result still lands
            run.scans_launched += 1
            launched.append(scan)
    return launched


async def advance(
    factory: async_sessionmaker[AsyncSession], run_id: uuid.UUID
) -> tuple[bool, list[tuple[str, str]]]:
    """One pass over a run. Returns (come back later, tasks to queue)."""
    async with factory() as session:
        investigation_id = (
            await session.execute(
                select(InvestigationFlowRun.investigation_id).where(
                    InvestigationFlowRun.id == run_id
                )
            )
        ).scalar_one_or_none()
        if investigation_id is None:
            return False, []
        # The investigation first, then the run: the order the graph route uses.
        row = (
            await session.execute(
                select(Investigation).where(Investigation.id == investigation_id).with_for_update()
            )
        ).scalar_one_or_none()
        if row is not None:
            await investigation_ingest._close_stale(session, row)
        run = await session.get(InvestigationFlowRun, run_id, with_for_update=True)
        if row is None or run is None or run.status != RUNNING:
            return False, []

        user = await session.get(User, run.requested_by_id) if run.requested_by_id else None
        allowed = (
            user is not None
            and user.is_active
            and "jobs:write" in PERMISSIONS.get(user.role, frozenset())
        )
        launched: list[InvestigationScan] = []
        for scan, job in await investigation_ingest.finished_scans(
            session, row, InvestigationScan.flow_run_id == run.id
        ):
            touched = await investigation_ingest.ingest(session, row, scan, job)
            following = [step for step in run.steps if step.get("parent") == scan.step_id]
            if allowed and user is not None:
                launched += await _launch(session, row, run, user, following, touched)

        waiting = (
            await session.execute(
                select(func.count()).where(
                    InvestigationScan.flow_run_id == run.id, InvestigationScan.ingested_at.is_(None)
                )
            )
        ).scalar_one()
        if not allowed:
            run.status, run.message = STOPPED, "The account that started it can no longer scan."
        elif not waiting:
            run.status = DONE
        run.updated_at = datetime.now(UTC)
        tasks = [investigations.task_of(scan) for scan in launched]
        again = run.status == RUNNING
        await session.commit()
        return again, tasks


async def stop(session: AsyncSession, row: Investigation, run_id: uuid.UUID) -> None:
    """Start nothing more. Scans already under way finish and are still written."""
    run = await session.get(InvestigationFlowRun, run_id)
    if run is None or run.investigation_id != row.id:
        raise NotFoundError("The flow run does not exist.")
    if run.status == RUNNING:
        run.status = STOPPED
        await session.flush()
