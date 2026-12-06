"""Administration of the Xeno-Score reference lists (Tranco, NSRL): see them, import, clear.

Nothing is downloaded. The administrator puts the vendor file in the import folder on
the server, then imports it by name. The import reads the file in full, so it can take
minutes for the NSRL archive; the request returns when it is done.
"""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from app.api.deps import DbSession, client_ip, require
from app.core.errors import NotFoundError, ValidationFailedError
from app.models.user import User
from app.services import audit, external_lists

router = APIRouter(prefix="/admin/xeno-score/lists", tags=["admin"])

ListsAdmin = Annotated[User, Depends(require("settings:manage"))]


class ImportRequest(BaseModel):
    file: str = Field(min_length=1, max_length=128)
    top_n: int | None = Field(default=None, ge=1, le=external_lists.MAX_TOP_N)


def _spec(list_id: str) -> external_lists.ListSpec:
    spec = external_lists.spec_for(list_id)
    if spec is None:
        raise NotFoundError(f"Unknown reference list '{list_id}'.")
    return spec


@router.get("", response_model=dict, summary="Reference lists and the files waiting to import")
async def get_lists(_user: ListsAdmin) -> dict[str, Any]:
    return external_lists.status()


@router.post(
    "/{list_id}/import",
    response_model=dict,
    summary="Import a file from the import folder into a reference list",
)
async def import_list(
    list_id: str, body: ImportRequest, request: Request, session: DbSession, user: ListsAdmin
) -> dict[str, Any]:
    _spec(list_id)
    try:
        source = external_lists.resolve_import_file(body.file)
    except FileNotFoundError as exc:
        raise NotFoundError(f"No file named '{exc.args[0]}' in the import folder.") from exc
    except ValueError as exc:
        raise ValidationFailedError(str(exc)) from exc
    try:
        result = await asyncio.to_thread(external_lists.import_file, list_id, source, body.top_n)
    except (ValueError, OSError) as exc:
        raise ValidationFailedError(f"The import failed: {exc}") from exc
    await audit.record(
        session,
        action="xeno_score.list_import",
        actor=user.username,
        actor_id=user.id,
        target=list_id,
        ip_address=client_ip(request),
        details={"file": body.file, "entries": result["entries"], "top_n": result["top_n"]},
    )
    return {**result, **external_lists.status()}


@router.delete("/{list_id}", response_model=dict, summary="Clear a reference list")
async def clear_list(
    list_id: str, request: Request, session: DbSession, user: ListsAdmin
) -> dict[str, Any]:
    _spec(list_id)
    external_lists.clear(list_id)
    await audit.record(
        session,
        action="xeno_score.list_clear",
        actor=user.username,
        actor_id=user.id,
        target=list_id,
        ip_address=client_ip(request),
        details={},
    )
    return external_lists.status()
