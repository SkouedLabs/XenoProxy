"""Usage statistics: period resolution, bucket filling and who may read them."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.api.deps import PERMISSIONS
from app.core.errors import ValidationFailedError
from app.models.user import Role
from app.services import usage

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def test_the_default_period_is_the_last_24_hours() -> None:
    period = usage.resolve_period(None, None, NOW)
    assert period.until == NOW
    assert period.since == NOW - timedelta(hours=24)


def test_a_naive_bound_is_read_as_utc() -> None:
    period = usage.resolve_period(datetime(2026, 12, 5, 12, 0), datetime(2026, 12, 6, 12, 0))
    assert period.since == datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    assert period.until == datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def test_an_inverted_period_is_refused() -> None:
    with pytest.raises(ValidationFailedError):
        usage.resolve_period(NOW, NOW - timedelta(hours=1))


def test_an_empty_period_is_refused() -> None:
    with pytest.raises(ValidationFailedError):
        usage.resolve_period(NOW, NOW)


def test_a_period_longer_than_a_year_is_refused() -> None:
    with pytest.raises(ValidationFailedError):
        usage.resolve_period(NOW - timedelta(days=400), NOW)


def test_up_to_48_hours_is_bucketed_by_hour() -> None:
    period = usage.resolve_period(NOW - timedelta(hours=48), NOW)
    assert period.granularity == "hour"


def test_longer_periods_are_bucketed_by_day() -> None:
    period = usage.resolve_period(NOW - timedelta(days=7), NOW)
    assert period.granularity == "day"


def test_empty_buckets_are_kept_so_the_timeline_has_no_gaps() -> None:
    period = usage.Period(since=NOW - timedelta(hours=3), until=NOW)
    starts = usage._bucket_starts(period)
    assert len(starts) == 3
    assert starts[0] == (NOW - timedelta(hours=3)).replace(minute=0, second=0, microsecond=0)


def test_daily_buckets_start_at_midnight() -> None:
    period = usage.Period(since=NOW - timedelta(days=3), until=NOW)
    starts = usage._bucket_starts(period)
    assert all(start.hour == 0 for start in starts)
    assert len(starts) == 4


def test_a_share_is_rounded_and_safe_on_zero() -> None:
    assert usage.share(1, 3) == 0.333
    assert usage.share(0, 0) == 0.0


def test_usage_statistics_are_for_administrators_only() -> None:
    assert "stats:read" in PERMISSIONS[Role.ADMIN]
    assert "stats:read" not in PERMISSIONS[Role.ANALYST]
