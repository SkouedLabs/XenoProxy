"""Investigations (experimental): the scanner catalogue, declared enrichers, node kinds.

Reading needs `jobs:read`. A declared enricher makes the server send requests and may
hold a key, so only an administrator (`plugins:manage`) writes or tries one.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import Field

from app import enrichers
from app.api.deps import DbSession, client_ip, require
from app.core.errors import ValidationFailedError
from app.enrichers.template import TemplateSpec
from app.models.user import User
from app.schemas.common import StrictModel
from app.services import (
    audit,
    investigation_flows,
    investigation_library,
    investigation_scanners,
    investigations,
)
from app.services.investigation_scanners import Interaction

router = APIRouter(prefix="/investigation-library", tags=["investigations"])

Reader = Annotated[User, Depends(require("jobs:read"))]
Writer = Annotated[User, Depends(require("jobs:write"))]
Admin = Annotated[User, Depends(require("plugins:manage"))]

Secrets = Annotated[dict[str, Annotated[str, Field(max_length=2048)]], Field(max_length=10)]


class TemplateWrite(StrictModel):
    spec: TemplateSpec
    enabled: bool = True
    secrets: Secrets = Field(default_factory=dict)


class TemplateTest(StrictModel):
    spec: TemplateSpec
    secrets: Secrets = Field(default_factory=dict)
    # The saved template whose stored secrets fill the ones left empty.
    template_id: uuid.UUID | None = None
    kind: str = Field(min_length=1, max_length=32)
    value: str = Field(min_length=1, max_length=512)


class KindWrite(StrictModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")
    label: str = Field(min_length=1, max_length=64)
    icon: str = Field(pattern=r"^[a-z][a-z0-9-]{0,31}$")
    colour: str = Field(max_length=7)
    fields: list[Annotated[str, Field(max_length=64)]] = Field(default_factory=list, max_length=30)


@router.get("/scanners", summary="Every graph scanner, and what it still needs")
async def scanners(session: DbSession, _user: Reader) -> list[dict[str, Any]]:
    cfg = await investigations.ensure_enabled(session)
    declared = await investigation_library.declared(session)
    known = {**enrichers.load(), **declared}
    out = []
    for entry in investigation_flows.catalogue(declared.values()):
        item = known.get(entry["name"]) if entry["family"] == "enricher" else None
        reason = (item.missing(cfg) if item else None) or investigation_scanners.allowed(
            Interaction(entry["interaction"]), passive=cfg.passive_scans, active=cfg.active_scans
        )
        out.append({**entry, "declared": entry["name"] in declared, "reason": reason})
    return out


@router.get("/templates", summary="Declared enrichers")
async def list_templates(session: DbSession, _user: Admin) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    return [
        investigation_library.describe(row)
        for row in await investigation_library.list_templates(session)
    ]


async def _record(session: Any, request: Request, user: User, action: str, name: str) -> None:
    await audit.record(
        session,
        action=action,
        actor=user.username,
        actor_id=user.id,
        target=name,
        ip_address=client_ip(request),
        details={},
    )


@router.post("/templates", status_code=status.HTTP_201_CREATED, summary="Declare an enricher")
async def create_template(
    payload: TemplateWrite, request: Request, session: DbSession, user: Admin
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigation_library.save_template(
        session, user, None, spec=payload.spec, enabled=payload.enabled, secrets=payload.secrets
    )
    await _record(session, request, user, "investigation.template.create", row.name)
    return investigation_library.describe(row)


@router.put("/templates/{template_id}", summary="Change a declared enricher")
async def update_template(
    template_id: uuid.UUID,
    payload: TemplateWrite,
    request: Request,
    session: DbSession,
    user: Admin,
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    row = await investigation_library.get_template(session, template_id)
    row = await investigation_library.save_template(
        session, user, row, spec=payload.spec, enabled=payload.enabled, secrets=payload.secrets
    )
    await _record(session, request, user, "investigation.template.update", row.name)
    return investigation_library.describe(row)


@router.delete("/templates/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_template(
    template_id: uuid.UUID, request: Request, session: DbSession, user: Admin
) -> Response:
    await investigations.ensure_enabled(session)
    row = await investigation_library.get_template(session, template_id)
    await _record(session, request, user, "investigation.template.delete", row.name)
    await session.delete(row)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/templates/test", summary="Run a declaration once, saving nothing")
async def test_template(
    payload: TemplateTest, request: Request, session: DbSession, user: Admin
) -> dict[str, Any]:
    cfg = await investigations.ensure_enabled(session)
    refusal = investigation_scanners.allowed(
        Interaction(payload.spec.interaction), passive=cfg.passive_scans, active=cfg.active_scans
    )
    if refusal:
        raise ValidationFailedError(refusal)
    stored = (
        await investigation_library.get_template(session, payload.template_id)
        if payload.template_id
        else None
    )
    await _record(session, request, user, "investigation.template.test", payload.spec.name)
    return await investigation_library.try_template(
        payload.spec, payload.secrets, stored, kind=payload.kind, value=payload.value
    )


@router.get("/kinds", summary="Custom node kinds")
async def list_kinds(session: DbSession, _user: Reader) -> list[dict[str, Any]]:
    await investigations.ensure_enabled(session)
    return [
        investigation_library.kind_view(row) for row in await investigation_library.kinds(session)
    ]


@router.post("/kinds", status_code=status.HTTP_201_CREATED, summary="Add a node kind")
async def create_kind(payload: KindWrite, session: DbSession, user: Writer) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    return investigation_library.kind_view(
        await investigation_library.save_kind(session, user, None, **payload.model_dump())
    )


@router.put("/kinds/{kind_id}", summary="Change a node kind")
async def update_kind(
    kind_id: uuid.UUID, payload: KindWrite, session: DbSession, user: Writer
) -> dict[str, Any]:
    await investigations.ensure_enabled(session)
    return investigation_library.kind_view(
        await investigation_library.save_kind(session, user, kind_id, **payload.model_dump())
    )


@router.delete("/kinds/{kind_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_kind(kind_id: uuid.UUID, session: DbSession, _user: Writer) -> Response:
    await investigations.ensure_enabled(session)
    await investigation_library.delete_kind(session, kind_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
