"""Which plugins are not working, for the admin page and the sidebar badge."""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.deps import DbSession, require
from app.api.v1.catalog import build_plugin_views
from app.models.user import User
from app.schemas.plugin_alerts import PluginAlertOut, PluginAlertsOut
from app.services import plugin_alerts

router = APIRouter(prefix="/admin/plugin-alerts", tags=["admin"])

PluginAdmin = Annotated[User, Depends(require("analyzers:manage"))]


@router.get(
    "",
    response_model=PluginAlertsOut,
    summary="Plugins that are not working: credentials, quota or repeated failures",
)
async def read_plugin_alerts(
    session: DbSession,
    _user: PluginAdmin,
    days: Annotated[
        int,
        Query(
            ge=1,
            le=plugin_alerts.MAX_DAYS,
            description="How far back the analyses are read (default: 7 days)",
        ),
    ] = plugin_alerts.DEFAULT_DAYS,
) -> PluginAlertsOut:
    """A source is listed while its latest run in the window failed; a later success clears it."""
    views = await build_plugin_views(session, include_hints=False)
    found = await plugin_alerts.alerts(session, views, days)
    return PluginAlertsOut(
        days=days,
        total=len(found),
        critical=sum(1 for item in found if item.severity == "critical"),
        items=[PluginAlertOut(**asdict(item)) for item in found],
    )
