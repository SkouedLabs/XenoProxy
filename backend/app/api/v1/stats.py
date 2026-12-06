"""Usage statistics of the whole instance, for the admin page and for scripts.

The same route serves both: an administrator's session cookie or an API key of an
administrator. The period is `since` / `until` (ISO 8601); by default the last 24 hours.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.api.deps import DbSession, require
from app.models.user import User
from app.schemas.usage import UsageOut
from app.services import usage

router = APIRouter(prefix="/admin/usage", tags=["admin"])

StatsReader = Annotated[User, Depends(require("stats:read"))]


@router.get(
    "",
    response_model=UsageOut,
    summary="Usage of the instance: jobs by type, origin, user and verdict, providers and cache",
)
async def read_usage(
    session: DbSession,
    _user: StatsReader,
    since: Annotated[
        datetime | None, Query(description="Start, ISO 8601 (default: 24 hours ago)")
    ] = None,
    until: Annotated[datetime | None, Query(description="End, exclusive (default: now)")] = None,
) -> UsageOut:
    period = usage.resolve_period(since, until)
    report = await usage.usage(session, period)
    return UsageOut(
        period={
            "since": period.since.isoformat(),
            "until": period.until.isoformat(),
            "granularity": period.granularity,
        },
        totals=report.totals,
        by_type=report.by_type,
        by_origin=report.by_origin,
        by_verdict=report.by_verdict,
        by_user=report.by_user,
        providers=report.providers,
        timeline=report.timeline,
    )
