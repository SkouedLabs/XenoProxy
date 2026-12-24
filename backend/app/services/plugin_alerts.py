"""Plugin alerts: which sources are not working, read from real analyses.

An alert is raised from what happened to the analysts' own jobs, not from a probe
that somebody has to run: a source whose latest run inside the window failed, and
that has not succeeded since, is broken *now*. A later success clears the alert on
its own, so nothing has to be acknowledged.

Two more situations come from the stored configuration: an enabled source that
lacks a required credential, and a manual health probe that came back unhealthy.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.job import PluginReport, ReportStatus
from app.schemas.admin import PluginOut

DEFAULT_DAYS = 7
MAX_DAYS = 90
# Failed reports read to find the latest error of each source.
ERROR_SCAN_LIMIT = 2000
ERROR_LENGTH = 300

KINDS = ("missing_credentials", "credentials", "quota", "failing", "health_probe")
SEVERITY = {
    "missing_credentials": "critical",
    "credentials": "critical",
    "quota": "warning",
    "failing": "warning",
    "health_probe": "warning",
}

# A quota message often mentions the key too ("quota exceeded for this API key"), so
# the quota patterns are tried first.
_QUOTA = re.compile(
    r"\b429\b|quota|rate[\s_-]?limit|too many requests|limit exceeded|daily limit",
    re.IGNORECASE,
)
_CREDENTIALS = re.compile(
    r"\b(?:401|403)\b|unauthori[sz]ed|forbidden|access denied|authenticat"
    r"|invalid[\w\s-]{0,20}(?:key|token|credential)|api[\s_-]?key|missing credential",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Alert:
    plugin: str
    label: str
    plugin_type: str
    kind: str
    severity: str
    message: str
    failures: int = 0
    runs: int = 0
    jobs: int = 0
    last_seen: datetime | None = None
    last_error: str | None = None
    last_job_id: uuid.UUID | None = None


def classify(error: str | None) -> str:
    """What a failed run says about the source: quota, credentials, or something else."""
    text = error or ""
    if _QUOTA.search(text):
        return "quota"
    if _CREDENTIALS.search(text):
        return "credentials"
    return "failing"


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _clip(text: str | None) -> str | None:
    if not text:
        return None
    flat = " ".join(text.split())
    return flat if len(flat) <= ERROR_LENGTH else flat[: ERROR_LENGTH - 1] + "…"


_MESSAGES = {
    "credentials": "The provider refuses the credentials: check or renew the key.",
    "quota": "The provider quota or rate limit is reached.",
    "failing": "The source fails when analysts run it.",
}


async def _run_failures(
    session: AsyncSession, names: set[str], since: datetime
) -> dict[str, dict[str, Any]]:
    """For each source still failing, the counts and the latest error inside the window."""
    failed = PluginReport.status == ReportStatus.FAILED
    succeeded = PluginReport.status == ReportStatus.SUCCESS
    rows = await session.execute(
        select(
            PluginReport.plugin_name,
            func.count().filter(failed),
            func.count().filter(succeeded),
            func.count(func.distinct(PluginReport.job_id)).filter(failed),
            func.max(PluginReport.created_at).filter(failed),
            func.max(PluginReport.created_at).filter(succeeded),
        )
        .where(
            PluginReport.created_at >= since,
            PluginReport.status.in_([ReportStatus.FAILED, ReportStatus.SUCCESS]),
            # A report served from the cache never reached the provider: it proves nothing.
            PluginReport.from_cache.isnot(True),
        )
        .group_by(PluginReport.plugin_name)
    )

    broken: dict[str, dict[str, Any]] = {}
    for name, failures, successes, jobs, failed_at, succeeded_at in rows.all():
        if name not in names or not failures:
            continue
        last_failure, last_success = _utc(failed_at), _utc(succeeded_at)
        if last_success is not None and last_failure is not None and last_success >= last_failure:
            continue  # it worked after the last failure: nothing to do
        broken[name] = {
            "failures": int(failures),
            "runs": int(failures) + int(successes),
            "jobs": int(jobs),
            "last_seen": last_failure,
        }
    if not broken:
        return broken

    latest = await session.execute(
        select(PluginReport.plugin_name, PluginReport.errors, PluginReport.job_id)
        .where(
            PluginReport.created_at >= since,
            PluginReport.status == ReportStatus.FAILED,
            PluginReport.plugin_name.in_(broken),
            PluginReport.from_cache.isnot(True),
        )
        .order_by(PluginReport.created_at.desc())
        .limit(ERROR_SCAN_LIMIT)
    )
    seen: set[str] = set()
    for name, error, job_id in latest.all():
        if name in seen:
            continue
        seen.add(name)
        broken[name]["error"] = _clip(error)
        broken[name]["job_id"] = job_id
    return broken


async def alerts(
    session: AsyncSession, plugins: list[PluginOut], days: int = DEFAULT_DAYS
) -> list[Alert]:
    """Every source that needs attention, the most serious first.

    Only enabled sources are considered: a source nobody switched on is not broken,
    it is simply not used.
    """
    days = max(1, min(days, MAX_DAYS))
    since = datetime.now(UTC) - timedelta(days=days)
    enabled = {plugin.name: plugin for plugin in plugins if plugin.enabled}
    failures = await _run_failures(session, set(enabled), since)

    found: list[Alert] = []
    for name, plugin in enabled.items():
        base: dict[str, Any] = {
            "plugin": name,
            "label": plugin.label,
            "plugin_type": plugin.plugin_type,
        }
        if plugin.missing_secrets:
            found.append(
                Alert(
                    **base,
                    kind="missing_credentials",
                    severity=SEVERITY["missing_credentials"],
                    message="Enabled without: " + ", ".join(plugin.missing_secrets) + ".",
                )
            )
        run = failures.get(name)
        if run:
            kind = classify(run.get("error"))
            found.append(
                Alert(
                    **base,
                    kind=kind,
                    severity=SEVERITY[kind],
                    message=_MESSAGES[kind],
                    failures=run["failures"],
                    runs=run["runs"],
                    jobs=run["jobs"],
                    last_seen=run["last_seen"],
                    last_error=run.get("error"),
                    last_job_id=run.get("job_id"),
                )
            )
        elif plugin.health_ok is False:
            found.append(
                Alert(
                    **base,
                    kind="health_probe",
                    severity=SEVERITY["health_probe"],
                    message="The last health probe failed.",
                    last_seen=_utc(plugin.health_checked_at),
                    last_error=_clip(plugin.health_detail),
                )
            )

    rank = {"critical": 0, "warning": 1}
    found.sort(
        key=lambda item: (
            rank[item.severity],
            -(item.last_seen.timestamp() if item.last_seen else 0),
            item.label.lower(),
        )
    )
    return found
