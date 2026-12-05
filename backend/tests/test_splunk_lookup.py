"""Splunk lookup analyzer: parsing, escaping of the search, verdicts, errors. Mocks only."""

from __future__ import annotations

import httpx
import respx

from app.models.job import ReportStatus, Verdict
from app.plugins.analyzer.splunk_lookup import SplunkLookupAnalyzer, build_search, parse_lookups
from app.services.observables import classify

_BASE = "https://192.0.2.40:8089"
_JOBS = f"{_BASE}/servicesNS/nobody/search/search/jobs"
_TOKEN = "splunk_test_token_0123456789"
_IP = "203.0.113.9"


def _analyzer(lookups: str) -> SplunkLookupAnalyzer:
    return SplunkLookupAnalyzer(
        options={"lookups": lookups},
        secrets={"base_url": _BASE, "api_token": _TOKEN},
    )


def _responder(answers: dict[str, httpx.Response]):
    """Answer each search by the lookup name it reads, so several lookups get their own reply."""

    def handler(request: httpx.Request) -> httpx.Response:
        spl = request.read().decode()
        for name, response in answers.items():
            if f"inputlookup+{name}" in spl or f"inputlookup {name}" in spl:
                return response
        return httpx.Response(200, json={"results": []})

    return handler


# -- parsing and the search ----------------------------------------------------


def test_only_well_formed_lookup_entries_are_kept() -> None:
    entries = parse_lookups(
        "threat_ips:ip:malicious, corp:ip:clean, bad line, x:y:nope, "
        "bad name!:ip:malicious, ok:1bad:malicious"
    )
    assert entries == [
        {"name": "threat_ips", "field": "ip", "verdict": "malicious"},
        {"name": "corp", "field": "ip", "verdict": "clean"},
    ]


def test_the_value_is_escaped_and_matched_exactly() -> None:
    spl = build_search("threat_ips", "ip", 'a" | delete \\ *', 5)
    assert spl == '| inputlookup threat_ips | where ip="a\\" | delete \\\\ *" | head 5'
    assert "| search" not in spl


# -- verdicts ------------------------------------------------------------------


@respx.mock
async def test_a_threat_list_hit_is_malicious() -> None:
    respx.post(_JOBS).mock(
        side_effect=_responder(
            {"threat_ips": httpx.Response(200, json={"results": [{"ip": _IP, "feed": "x"}]})}
        )
    )
    result = await _analyzer("threat_ips:ip:malicious").execute(classify(_IP))
    assert result.status is ReportStatus.SUCCESS
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    assert summary["headline"].startswith("Found in 1 lookup: threat_ips")
    hit = summary["extra"]["hits"][0]
    assert hit["columns"] == ["ip", "feed"]
    assert hit["rows"] == [[_IP, "x"]]


@respx.mock
async def test_the_most_severe_hit_across_lookups_wins() -> None:
    respx.post(_JOBS).mock(
        side_effect=_responder(
            {
                "corp_allow": httpx.Response(200, json={"results": [{"ip": _IP}]}),
                "threat_ips": httpx.Response(200, json={"results": [{"ip": _IP}]}),
            }
        )
    )
    result = await _analyzer("corp_allow:ip:clean,threat_ips:ip:malicious").execute(classify(_IP))
    assert result.summary.as_dict()["verdict"] == Verdict.MALICIOUS.value


@respx.mock
async def test_an_inventory_hit_is_context_and_stays_unknown() -> None:
    respx.post(_JOBS).mock(
        side_effect=_responder(
            {"corp_assets": httpx.Response(200, json={"results": [{"ip": _IP, "owner": "vpn"}]})}
        )
    )
    result = await _analyzer("corp_assets:ip:unknown").execute(classify(_IP))
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value


@respx.mock
async def test_an_allow_list_hit_is_clean() -> None:
    respx.post(_JOBS).mock(
        side_effect=_responder({"allow_ips": httpx.Response(200, json={"results": [{"ip": _IP}]})})
    )
    result = await _analyzer("allow_ips:ip:clean").execute(classify(_IP))
    assert result.summary.as_dict()["verdict"] == Verdict.CLEAN.value


@respx.mock
async def test_no_row_is_not_found() -> None:
    respx.post(_JOBS).mock(
        side_effect=_responder({"threat_ips": httpx.Response(200, json={"results": []})})
    )
    result = await _analyzer("threat_ips:ip:malicious").execute(classify(_IP))
    assert result.status is ReportStatus.SUCCESS
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value
    assert result.raw_output == {"found": False}


# -- errors --------------------------------------------------------------------


@respx.mock
async def test_one_failing_lookup_does_not_hide_the_others() -> None:
    respx.post(_JOBS).mock(
        side_effect=_responder(
            {
                "missing_table": httpx.Response(400, json={"messages": []}),
                "threat_ips": httpx.Response(200, json={"results": [{"ip": _IP}]}),
            }
        )
    )
    result = await _analyzer("missing_table:ip:clean,threat_ips:ip:malicious").execute(
        classify(_IP)
    )
    assert result.status is ReportStatus.SUCCESS
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    assert summary["extra"]["errors"] == ["missing_table: HTTP 400"]


@respx.mock
async def test_every_lookup_failing_is_a_failure() -> None:
    respx.post(_JOBS).mock(return_value=httpx.Response(400, json={"messages": []}))
    result = await _analyzer("a:ip:clean").execute(classify(_IP))
    assert result.status is ReportStatus.FAILED


@respx.mock
async def test_rejected_token_is_an_error_and_never_leaks() -> None:
    respx.post(_JOBS).mock(return_value=httpx.Response(401))
    result = await _analyzer("threat_ips:ip:malicious").execute(classify(_IP))
    assert result.status is not ReportStatus.SUCCESS
    assert _TOKEN not in repr(result.error) + repr(result.summary)


async def test_no_lookup_configured_is_a_configuration_error() -> None:
    result = await _analyzer("").execute(classify(_IP))
    assert result.status is not ReportStatus.SUCCESS


@respx.mock
async def test_the_token_is_sent_as_a_bearer_credential() -> None:
    route = respx.post(_JOBS).mock(return_value=httpx.Response(200, json={"results": []}))
    await _analyzer("threat_ips:ip:malicious").execute(classify(_IP))
    assert route.calls[0].request.headers["authorization"] == f"Bearer {_TOKEN}"
