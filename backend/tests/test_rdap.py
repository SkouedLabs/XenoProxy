"""RDAP analyzer: the recently-registered rule and its options, on mocks only."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import respx

from app.models.job import ReportStatus, Verdict
from app.plugins.analyzer.dns_records import RdapAnalyzer
from app.services.observables import classify

_DOMAIN = "https://rdap.org/domain/fresh.example.xyz"


def _record(days_old: int) -> dict:
    registered = datetime.now(UTC) - timedelta(days=days_old)
    return {
        "handle": "D1",
        "events": [{"eventAction": "registration", "eventDate": registered.isoformat()}],
        "status": ["active"],
    }


@respx.mock
async def test_a_domain_registered_recently_is_suspicious_by_default() -> None:
    respx.get(_DOMAIN).mock(return_value=httpx.Response(200, json=_record(3)))
    result = await RdapAnalyzer().execute(classify("fresh.example.xyz"))
    assert result.status is ReportStatus.SUCCESS
    assert result.summary.verdict is Verdict.SUSPICIOUS
    assert "recently-registered" in result.summary.tags


@respx.mock
async def test_an_old_domain_is_unknown() -> None:
    respx.get(_DOMAIN).mock(return_value=httpx.Response(200, json=_record(400)))
    result = await RdapAnalyzer().execute(classify("fresh.example.xyz"))
    assert result.summary.verdict is Verdict.UNKNOWN
    assert "recently-registered" not in result.summary.tags


@respx.mock
async def test_the_window_and_the_verdict_are_options() -> None:
    respx.get(_DOMAIN).mock(return_value=httpx.Response(200, json=_record(90)))
    strict = RdapAnalyzer(options={"recent_days": 120, "recent_verdict": "malicious"})
    result = await strict.execute(classify("fresh.example.xyz"))
    assert result.summary.verdict is Verdict.MALICIOUS
    assert result.raw_output["_queried"] == "fresh.example.xyz"
    assert result.summary.extra["recent_days"] == 120
    default = await RdapAnalyzer(options={"recent_days": 30}).execute(classify("fresh.example.xyz"))
    assert default.summary.verdict is Verdict.UNKNOWN


@respx.mock
async def test_a_bad_window_falls_back_to_thirty_days() -> None:
    respx.get(_DOMAIN).mock(return_value=httpx.Response(200, json=_record(10)))
    result = await RdapAnalyzer(options={"recent_days": "lots"}).execute(
        classify("fresh.example.xyz")
    )
    assert result.summary.verdict is Verdict.SUSPICIOUS
