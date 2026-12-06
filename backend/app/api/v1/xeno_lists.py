"""Administration of the Xeno-Score reference lists (Tranco, NSRL): see them, import, clear.

Nothing is downloaded. The administrator puts the vendor file in the import folder on
the server, then imports it by name. The import reads the file in full, so it can take
minutes for the NSRL archive: it runs in the background and the status endpoint reports
its progress.
"""

from __future__ import annotations

import asyncio
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.api.deps import DbSession, client_ip, require
from app.core.errors import NotFoundError, ValidationFailedError
from app.core.logging import get_logger
from app.models.user import User
from app.services import audit, external_lists

logger = get_logger(__name__)
# Strong references to the running imports, so the event loop cannot drop them.
_tasks: set[asyncio.Task[None]] = set()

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


@router.get(
    "/match",
    response_model=dict,
    summary="Whether an observable is on a reference list (for the score preview)",
)
async def match_list(
    _user: ListsAdmin,
    list_id: Annotated[str, Query(max_length=32)],
    value: Annotated[str, Query(max_length=2048)],
    kind: Annotated[str, Query(max_length=16)],
) -> dict[str, Any]:
    _spec(list_id)
    return {"matched": external_lists.match(list_id, value, kind)}


@router.post(
    "/{list_id}/import",
    response_model=dict,
    status_code=202,
    summary="Import a file from the import folder into a reference list (in the background)",
)
async def import_list(
    list_id: str, body: ImportRequest, request: Request, session: DbSession, user: ListsAdmin
) -> JSONResponse:
    """Start the import and return at once: the NSRL archive can take minutes.

    Progress is read from the status endpoint (`importing`, `last_error`, then `loaded`).
    """
    _spec(list_id)
    try:
        source = external_lists.resolve_import_file(body.file)
    except FileNotFoundError as exc:
        raise NotFoundError(f"No file named '{exc.args[0]}' in the import folder.") from exc
    except ValueError as exc:
        raise ValidationFailedError(str(exc)) from exc
    if not external_lists.begin_import(list_id):
        return JSONResponse(
            status_code=409,
            content={"detail": f"An import of '{list_id}' is already running."},
        )
    task = asyncio.create_task(_run_import(list_id, source, body.top_n))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    await audit.record(
        session,
        action="xeno_score.list_import",
        actor=user.username,
        actor_id=user.id,
        target=list_id,
        ip_address=client_ip(request),
        details={"file": body.file, "top_n": body.top_n},
    )
    await session.commit()
    return JSONResponse(
        status_code=202,
        content={"list": list_id, "started": True, **external_lists.status()},
    )


async def _run_import(list_id: str, source: Any, top_n: int | None) -> None:
    try:
        await asyncio.to_thread(external_lists.import_file, list_id, source, top_n)
    except (ValueError, OSError) as exc:
        logger.warning("xeno_list_import_failed", list=list_id, error=str(exc))
        external_lists.finish_import(list_id, f"The import failed: {exc}")
    except Exception:  # an unexpected failure must not stay "importing" forever
        logger.exception("xeno_list_import_crashed", list=list_id)
        external_lists.finish_import(
            list_id, "The import stopped unexpectedly; see the server log."
        )
    else:
        external_lists.finish_import(list_id)


@router.delete("/{list_id}", response_model=dict, summary="Clear a reference list")
async def clear_list(
    list_id: str, request: Request, session: DbSession, user: ListsAdmin
) -> dict[str, Any]:
    _spec(list_id)
    if external_lists.is_importing(list_id):
        raise ValidationFailedError(f"An import of '{list_id}' is running; clear it afterwards.")
    await asyncio.to_thread(external_lists.clear, list_id)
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
