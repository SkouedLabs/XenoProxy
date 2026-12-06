"""Usage statistics payloads, shared by the admin page and the API."""

from __future__ import annotations

from pydantic import BaseModel


class PeriodOut(BaseModel):
    since: str
    until: str
    granularity: str


class Totals(BaseModel):
    jobs: int
    files: int
    observables: int
    analyzer_runs: int
    cache_hits: int
    cache_ratio: float


class Share(BaseModel):
    key: str
    count: int
    share: float


class UserUsage(BaseModel):
    user_id: str | None
    name: str
    jobs: int
    files: int
    share: float


class ProviderUsage(BaseModel):
    plugin: str
    plugin_type: str
    runs: int
    cache_hits: int
    cache_ratio: float
    failures: int


class TimelinePoint(BaseModel):
    bucket: str
    jobs: int
    verdicts: dict[str, int]


class UsageOut(BaseModel):
    """What the instance did over one period. Counts only: no observable, no file name."""

    period: PeriodOut
    totals: Totals
    by_type: list[Share]
    by_origin: list[Share]
    by_verdict: list[Share]
    by_user: list[UserUsage]
    providers: list[ProviderUsage]
    timeline: list[TimelinePoint]
