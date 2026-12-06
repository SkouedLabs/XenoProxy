"""Usage statistics of the whole instance: submissions, providers and the cache.

Everything is counted from the job and report tables for one half-open period
`[since, until)`. The cache ratio uses analyzer reports only, the same rule as the
dashboard: connector and pivot reports are never served from cache, so counting
them would dilute the figure.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Integer, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ValidationFailedError
from app.models.job import Job, PluginKind, PluginReport, ReportStatus

MAX_SPAN = timedelta(days=366)
HOURLY_UP_TO = timedelta(hours=48)
USER_LIMIT = 200
PROVIDER_LIMIT = 200


@dataclass(frozen=True)
class Period:
    since: datetime
    until: datetime

    @property
    def granularity(self) -> str:
        return "hour" if self.until - self.since <= HOURLY_UP_TO else "day"


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def resolve_period(
    since: datetime | None, until: datetime | None, now: datetime | None = None
) -> Period:
    """The requested period, defaulting to the last 24 hours and bounded to a year."""
    end = _as_utc(until) if until else (now or datetime.now(UTC))
    start = _as_utc(since) if since else end - timedelta(hours=24)
    if end <= start:
        raise ValidationFailedError("'until' must be after 'since'.")
    if end - start > MAX_SPAN:
        raise ValidationFailedError("A period cannot exceed 366 days.")
    return Period(since=start, until=end)


def share(part: int, whole: int) -> float:
    """A ratio rounded to three decimals, zero when there is nothing to divide."""
    return round(part / whole, 3) if whole else 0.0


def _bucket_starts(period: Period) -> list[datetime]:
    """Every bucket start in the period, so empty hours and days still appear."""
    step = timedelta(hours=1) if period.granularity == "hour" else timedelta(days=1)
    floor = period.since.replace(minute=0, second=0, microsecond=0)
    if period.granularity == "day":
        floor = floor.replace(hour=0)
    starts: list[datetime] = []
    cursor = floor
    while cursor < period.until:
        starts.append(cursor)
        cursor += step
    return starts


@dataclass
class UsageReport:
    period: Period
    totals: dict[str, Any] = field(default_factory=dict)
    by_type: list[dict[str, Any]] = field(default_factory=list)
    by_origin: list[dict[str, Any]] = field(default_factory=list)
    by_verdict: list[dict[str, Any]] = field(default_factory=list)
    by_user: list[dict[str, Any]] = field(default_factory=list)
    providers: list[dict[str, Any]] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)


VERDICT_KEYS = ("malicious", "suspicious", "clean", "unknown")


def _key(value: Any) -> str:
    return str(getattr(value, "value", value))


async def usage(session: AsyncSession, period: Period) -> UsageReport:
    jobs = (Job.created_at >= period.since, Job.created_at < period.until)
    reports = (
        PluginReport.created_at >= period.since,
        PluginReport.created_at < period.until,
    )
    is_file = case((Job.file_name.isnot(None), 1), else_=0)

    total_jobs, files = (
        await session.execute(select(func.count(), func.sum(is_file)).where(*jobs))
    ).one()
    total_jobs, files = int(total_jobs), int(files or 0)

    async def grouped(column: Any) -> list[tuple[Any, int]]:
        rows = await session.execute(
            select(column, func.count()).where(*jobs).group_by(column).order_by(func.count().desc())
        )
        return [(row[0], int(row[1])) for row in rows.all()]

    def rows_to(entries: list[tuple[Any, int]]) -> list[dict[str, Any]]:
        return [
            {"key": _key(key), "count": count, "share": share(count, total_jobs)}
            for key, count in entries
        ]

    by_type = await grouped(Job.observable_type)
    by_origin = await grouped(Job.origin)
    by_verdict = await grouped(Job.verdict)

    user_rows = await session.execute(
        select(
            Job.requested_by_id,
            Job.requested_by_name,
            func.count(),
            func.sum(is_file),
        )
        .where(*jobs)
        .group_by(Job.requested_by_id, Job.requested_by_name)
        .order_by(func.count().desc())
        .limit(USER_LIMIT)
    )
    by_user = [
        {
            "user_id": str(row[0]) if isinstance(row[0], uuid.UUID) else None,
            "name": row[1],
            "jobs": int(row[2]),
            "files": int(row[3] or 0),
            "share": share(int(row[2]), total_jobs),
        }
        for row in user_rows.all()
    ]

    analyzer = PluginReport.plugin_type == PluginKind.ANALYZER
    provider_rows = await session.execute(
        select(
            PluginReport.plugin_name,
            PluginReport.plugin_type,
            func.count(),
            func.sum(case((PluginReport.from_cache.is_(True), 1), else_=0)),
            func.sum(case((PluginReport.status == ReportStatus.FAILED, 1), else_=0)),
        )
        .where(*reports)
        .group_by(PluginReport.plugin_name, PluginReport.plugin_type)
        .order_by(func.count().desc())
        .limit(PROVIDER_LIMIT)
    )
    providers = [
        {
            "plugin": row[0],
            "plugin_type": _key(row[1]),
            "runs": int(row[2]),
            "cache_hits": int(row[3] or 0),
            "cache_ratio": share(int(row[3] or 0), int(row[2])),
            "failures": int(row[4] or 0),
        }
        for row in provider_rows.all()
    ]

    analyzer_runs, analyzer_hits = (
        await session.execute(
            select(
                func.count(),
                func.sum(case((PluginReport.from_cache.is_(True), 1), else_=0)).cast(Integer),
            ).where(*reports, analyzer)
        )
    ).one()
    analyzer_runs, analyzer_hits = int(analyzer_runs), int(analyzer_hits or 0)

    bucket = func.date_trunc(period.granularity, Job.created_at)
    timeline_rows = await session.execute(
        select(bucket, Job.verdict, func.count()).where(*jobs).group_by(bucket, Job.verdict)
    )
    per_bucket: dict[datetime, dict[str, int]] = {}
    for start, verdict, count in timeline_rows.all():
        verdicts = per_bucket.setdefault(_as_utc(start), dict.fromkeys(VERDICT_KEYS, 0))
        verdicts[_key(verdict) if verdict is not None else "unknown"] = int(count)
    timeline = []
    for start in _bucket_starts(period):
        verdicts = per_bucket.get(start, dict.fromkeys(VERDICT_KEYS, 0))
        timeline.append(
            {
                "bucket": start.isoformat(),
                "jobs": sum(verdicts.values()),
                "verdicts": dict(verdicts),
            }
        )

    return UsageReport(
        period=period,
        totals={
            "jobs": total_jobs,
            "files": files,
            "observables": total_jobs - files,
            "analyzer_runs": analyzer_runs,
            "cache_hits": analyzer_hits,
            "cache_ratio": share(analyzer_hits, analyzer_runs),
        },
        by_type=rows_to(by_type),
        by_origin=rows_to(by_origin),
        by_verdict=rows_to(by_verdict),
        by_user=by_user,
        providers=providers,
        timeline=timeline,
    )
