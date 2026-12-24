"""Administration of the RefExposer watch list.

An administrator picks, among the referentials the RefExposer token can read, the
ones Xeno looks at, and the verdict a match in each one gives (an allow-list says
Clean, a blocklist says Malicious). The choice is kept in the analyzer's options, so
it travels with the rest of its configuration and its audit trail.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import Field

from app.api.deps import DbSession, client_ip, require
from app.core.errors import NotFoundError, ValidationFailedError
from app.models.user import User
from app.plugins import load_all
from app.plugins.analyzer.refexposer import RefExposerAnalyzer, parse_watchlist
from app.plugins.base.plugin import PluginConfigurationError, PluginQuotaError
from app.plugins.connector.refexposer_export import (
    DEFAULT_REFERENTIAL_ID,
    RefExposerExportConnector,
)
from app.repositories import plugin_configs
from app.schemas.common import StrictModel
from app.services import audit, plugin_runtime

router = APIRouter(prefix="/admin/refexposer", tags=["admin"])

RefExposerAdmin = Annotated[User, Depends(require("analyzers:manage"))]

VerdictName = Literal["unknown", "clean", "suspicious", "malicious"]


class WatchedReferential(StrictModel):
    id: str = Field(min_length=1, max_length=128)
    name: str = Field(default="", max_length=200)
    verdict: VerdictName = "unknown"
    # Only honoured with the clean verdict: a match then lifts a malicious job verdict.
    whitelist: bool = False
    # Added to the job tags and to the analyzer node of the detection graph on a match.
    tag: str = Field(default="", max_length=80)
    tag_columns: list[Annotated[str, Field(min_length=1, max_length=128)]] = Field(
        default_factory=list, max_length=5
    )


class WatchlistWrite(StrictModel):
    items: list[WatchedReferential] = Field(default_factory=list, max_length=200)


async def _export_target(session: DbSession) -> str:
    """Identifier of the referential the export connector writes to."""
    config = await plugin_configs.get(session, RefExposerExportConnector.name)
    value = (config.options or {}).get("referential_id") if config else None
    return str(value or DEFAULT_REFERENTIAL_ID).strip()


async def _overview(session: DbSession) -> dict[str, Any]:
    load_all()
    built = await plugin_runtime.build(session, RefExposerAnalyzer.name, require_enabled=False)
    if built is None:
        raise NotFoundError("RefExposer has no stored configuration yet.")
    watchlist = parse_watchlist((built.config.options or {}).get("watchlist"))
    watched = {entry["id"].lower() for entry in watchlist}

    available: list[dict[str, Any]] = []
    error: str | None = None
    plugin = built.plugin
    assert isinstance(plugin, RefExposerAnalyzer)
    try:
        available = await plugin.list_referentials()
    except PluginConfigurationError as exc:
        error = str(exc)
    except PluginQuotaError as exc:
        error = str(exc)
    except Exception:
        error = "RefExposer could not be reached."
    export_target = (await _export_target(session)).lower()
    # The referential Xeno writes to is never offered: watching it would make the analyzer
    # find the verdicts the connector pushed and call them a match.
    available = [entry for entry in available if entry["id"].lower() != export_target]
    for entry in available:
        entry["watched"] = entry["id"].lower() in watched

    present = {entry["id"].lower() for entry in available}
    return {
        "enabled": built.config.enabled,
        "base_url": str((built.config.options or {}).get("base_url") or ""),
        "watchlist": [
            {**entry, "available": entry["id"].lower() in present if error is None else None}
            for entry in watchlist
        ],
        "available": available,
        "error": error,
    }


@router.get("", response_model=dict, summary="Watched referentials and the ones available")
async def get_overview(session: DbSession, _user: RefExposerAdmin) -> dict[str, Any]:
    return await _overview(session)


@router.get(
    "/referentials/{ref_id}/columns", response_model=dict, summary="Columns of a referential"
)
async def get_columns(ref_id: str, session: DbSession, _user: RefExposerAdmin) -> dict[str, Any]:
    load_all()
    built = await plugin_runtime.build(session, RefExposerAnalyzer.name, require_enabled=False)
    if built is None:
        raise NotFoundError("RefExposer has no stored configuration yet.")
    plugin = built.plugin
    assert isinstance(plugin, RefExposerAnalyzer)
    try:
        columns = await plugin.list_columns(ref_id)
    except (PluginConfigurationError, PluginQuotaError) as exc:
        raise ValidationFailedError(str(exc)) from exc
    except Exception as exc:
        raise ValidationFailedError("RefExposer could not be reached.") from exc
    return {"id": ref_id, "columns": columns}


@router.put("/watchlist", response_model=dict, summary="Replace the watch list")
async def put_watchlist(
    payload: WatchlistWrite, request: Request, session: DbSession, user: RefExposerAdmin
) -> dict[str, Any]:
    load_all()
    config = await plugin_configs.get(session, RefExposerAnalyzer.name)
    if config is None:
        raise NotFoundError("RefExposer has no stored configuration yet.")
    seen: set[str] = set()
    for item in payload.items:
        key = item.id.strip().lower()
        if not key or key in seen:
            raise ValidationFailedError(f"The referential '{item.id}' appears twice or is empty.")
        seen.add(key)
    export_target = (await _export_target(session)).lower()
    if export_target in seen:
        raise ValidationFailedError(
            f"The referential '{export_target}' receives the exported verdicts "
            "and cannot be watched."
        )
    entries = parse_watchlist([item.model_dump() for item in payload.items])
    # A new dict: the JSON column only notices a replaced value.
    config.options = {**(config.options or {}), "watchlist": entries}
    config.updated_by = user.username
    await audit.record(
        session,
        action="refexposer.watchlist",
        actor=user.username,
        actor_id=user.id,
        target=RefExposerAnalyzer.name,
        ip_address=client_ip(request),
        details={
            "watched": [
                f"{entry['id']}={entry['verdict']}"
                + (" whitelist" if entry["whitelist"] else "")
                + (f" tag:{entry['tag']}" if entry["tag"] else "")
                + (f" tags:{','.join(entry['tag_columns'])}" if entry["tag_columns"] else "")
                for entry in entries
            ]
        },
    )
    await session.flush()
    return await _overview(session)
