"""RefExposer override (whitelist): lifts a malicious job verdict to clean only. Mocks only."""

from __future__ import annotations

import uuid

import httpx
import respx

from app.models.job import PluginKind, ReportStatus, Verdict
from app.plugins.analyzer.refexposer import RefExposerAnalyzer, parse_watchlist
from app.services.observables import classify
from app.services.verdict import aggregate_verdict

_HOST = "https://192.0.2.20"
_TOKEN = "rfx_test_token_0123456789"
_IP = "203.0.113.9"


def _analyzer(**options: object) -> RefExposerAnalyzer:
    return RefExposerAnalyzer(options={"base_url": _HOST, **options}, secrets={"api_token": _TOKEN})


def _entry(ident: str) -> dict:
    return {
        "id": ident,
        "name": ident,
        "category": "assets",
        "total": 1,
        "columns": ["ip"],
        "rows": [{"ip": _IP}],
    }


def _watch(ident: str, verdict: str, whitelist: bool) -> list[dict]:
    return [{"id": ident, "name": ident, "verdict": verdict, "whitelist": whitelist}]


class _Report:
    def __init__(self, verdict: str, *, whitelisted: bool = False) -> None:
        self.id = uuid.uuid4()
        self.status = ReportStatus.SUCCESS
        self.summary_data = {"verdict": verdict, "extra": {"whitelisted": whitelisted}}
        self.from_cache = False
        self.plugin_name = "source"
        self.plugin_type = PluginKind.ANALYZER
        self.spawned_job_ids: list[uuid.UUID] = []


# -- the watch list ------------------------------------------------------------


def test_the_override_is_kept_only_on_the_clean_verdict() -> None:
    cleaned = parse_watchlist(
        [
            {"id": "allow", "verdict": "clean", "whitelist": True},
            {"id": "block", "verdict": "malicious", "whitelist": True},
            {"id": "plain", "verdict": "clean", "whitelist": "yes"},
        ]
    )
    flags = {entry["id"]: entry["whitelist"] for entry in cleaned}
    assert flags == {"allow": True, "block": False, "plain": False}


# -- the analyzer --------------------------------------------------------------


@respx.mock
async def test_a_whitelisted_match_is_flagged_in_the_summary() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(200, json={"results": [_entry("allow")]})
    )
    result = await _analyzer(watchlist=_watch("allow", "clean", True)).execute(classify(_IP))
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.CLEAN.value
    assert summary["extra"]["whitelisted"] is True
    assert summary["extra"]["referentials"][0]["whitelist"] is True


@respx.mock
async def test_a_plain_clean_match_is_not_flagged() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(200, json={"results": [_entry("allow")]})
    )
    result = await _analyzer(watchlist=_watch("allow", "clean", False)).execute(classify(_IP))
    assert result.summary.as_dict()["extra"]["whitelisted"] is False


# -- the job verdict -----------------------------------------------------------


def test_a_whitelist_lifts_malicious_to_clean() -> None:
    reports = [_Report("malicious"), _Report("clean", whitelisted=True)]
    assert aggregate_verdict(reports) is Verdict.CLEAN  # type: ignore[arg-type]


def test_a_whitelist_does_not_lift_suspicious() -> None:
    reports = [_Report("suspicious"), _Report("clean", whitelisted=True)]
    assert aggregate_verdict(reports) is Verdict.SUSPICIOUS  # type: ignore[arg-type]


def test_without_a_whitelist_malicious_still_wins() -> None:
    reports = [_Report("malicious"), _Report("clean")]
    assert aggregate_verdict(reports) is Verdict.MALICIOUS  # type: ignore[arg-type]
