"""RefExposer analyzer: hits, filtering, error handling and token hygiene, on mocks only."""

from __future__ import annotations

import httpx
import respx

from app.models.job import ReportStatus, Verdict
from app.plugins.analyzer.refexposer import RefExposerAnalyzer
from app.services.observables import classify

_HOST = "https://192.0.2.20"
_TOKEN = "rfx_test_token_0123456789"


def _entry(ident: str, name: str, *, rows: int = 1, error: str | None = None) -> dict:
    return {
        "id": ident,
        "name": name,
        "category": "assets",
        "key": "ip",
        "total": rows,
        "total_capped": False,
        "columns": ["ip", "owner"],
        "rows": [{"ip": "203.0.113.9", "owner": f"team-{n}"} for n in range(rows)],
        "elapsed_ms": 3,
        "error": error,
    }


def _analyzer(**options: object) -> RefExposerAnalyzer:
    return RefExposerAnalyzer(
        options={"base_url": _HOST, **options}, secrets={"api_token": _TOKEN}
    )


@respx.mock
async def test_a_hit_is_context_and_stays_unknown() -> None:
    route = respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(
            200, json={"results": [_entry("r1", "Servers"), _entry("r2", "VPN")]}
        )
    )
    result = await _analyzer().execute(classify("203.0.113.9"))
    assert result.status is ReportStatus.SUCCESS
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.UNKNOWN.value
    assert summary["headline"].startswith("Found in 2 referentials")
    refs = summary["extra"]["referentials"]
    assert [r["id"] for r in refs] == ["r1", "r2"]
    assert refs[0]["rows"] == [["203.0.113.9", "team-0"]]
    assert refs[0]["url"] == f"{_HOST}/r/r1"
    assert route.calls[0].request.headers["authorization"] == f"Bearer {_TOKEN}"


@respx.mock
async def test_hit_verdict_option_is_applied() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(200, json={"results": [_entry("r1", "Allow-list")]})
    )
    result = await _analyzer(hit_verdict="clean").execute(classify("203.0.113.9"))
    assert result.summary.as_dict()["verdict"] == Verdict.CLEAN.value


@respx.mock
async def test_only_the_chosen_referentials_are_kept() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(
            200, json={"results": [_entry("r1", "Servers"), _entry("r2", "VPN")]}
        )
    )
    result = await _analyzer(referentials="r2").execute(classify("203.0.113.9"))
    refs = result.summary.as_dict()["extra"]["referentials"]
    assert [r["id"] for r in refs] == ["r2"]


@respx.mock
async def test_empty_and_failed_referentials_are_not_hits() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(
            200,
            json={"results": [_entry("r1", "Servers", rows=0), _entry("r2", "VPN", error="boom")]},
        )
    )
    result = await _analyzer().execute(classify("203.0.113.9"))
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value
    assert not result.summary.as_dict()["extra"].get("referentials")


@respx.mock
async def test_rejected_token_is_an_error_and_never_leaks() -> None:
    respx.get(f"{_HOST}/api/search").mock(return_value=httpx.Response(401))
    result = await _analyzer().execute(classify("203.0.113.9"))
    assert result.status is not ReportStatus.SUCCESS
    assert _TOKEN not in repr(result.error) + repr(result.summary)


@respx.mock
async def test_quota_response_is_reported() -> None:
    respx.get(f"{_HOST}/api/search").mock(return_value=httpx.Response(429))
    result = await _analyzer().execute(classify("203.0.113.9"))
    assert result.status is not ReportStatus.SUCCESS


async def test_missing_base_url_is_a_configuration_error() -> None:
    result = await RefExposerAnalyzer(secrets={"api_token": _TOKEN}).execute(
        classify("203.0.113.9")
    )
    assert result.status is not ReportStatus.SUCCESS
    assert "base URL" in (result.error or "")
