"""OpenCTI lookup analyzer: score-to-verdict mapping, confidence, loop guard, errors. Mocks only."""

from __future__ import annotations

import httpx
import respx

from app.models.job import ReportStatus, Verdict
from app.plugins.analyzer.opencti_lookup import OpenCtiLookupAnalyzer
from app.services.observables import classify

_BASE = "https://192.0.2.30"
_TOKEN = "octi_test_token_0123456789"
_IP = "203.0.113.9"


def _node(
    score: int | None = 50,
    confidence: int | None = 60,
    labels: list[str] | None = None,
    ident: str = "obs-1",
) -> dict:
    return {
        "id": ident,
        "entity_type": "IPv4-Addr",
        "observable_value": _IP,
        "x_opencti_score": score,
        "confidence": confidence,
        "created_at": "2026-11-01T10:00:00Z",
        "objectLabel": [{"value": value} for value in (labels or ["botnet"])],
        "createdBy": {"name": "Some feed"},
    }


def _edges(*nodes: dict) -> dict:
    return {"data": {"stixCyberObservables": {"edges": [{"node": n} for n in nodes]}}}


def _analyzer(**options: object) -> OpenCtiLookupAnalyzer:
    return OpenCtiLookupAnalyzer(
        options={**options},
        secrets={"base_url": _BASE, "api_token": _TOKEN},
    )


@respx.mock
async def test_a_high_score_is_malicious_and_keeps_the_confidence() -> None:
    respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(200, json=_edges(_node(score=85, confidence=60)))
    )
    result = await _analyzer().execute(classify(_IP))
    assert result.status is ReportStatus.SUCCESS
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    assert summary["score"] == 85
    assert "Confidence 60/100" in summary["headline"]
    match = summary["extra"]["matches"][0]
    assert match["score"] == 85
    assert match["confidence"] == 60
    assert match["created_by"] == "Some feed"
    assert match["url"] == f"{_BASE}/dashboard/observations/observables/obs-1"


@respx.mock
async def test_a_middling_score_is_suspicious() -> None:
    respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(200, json=_edges(_node(score=50)))
    )
    result = await _analyzer().execute(classify(_IP))
    assert result.summary.as_dict()["verdict"] == Verdict.SUSPICIOUS.value


@respx.mock
async def test_a_low_score_is_clean_by_default_and_unknown_when_asked() -> None:
    respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(200, json=_edges(_node(score=5)))
    )
    clean = await _analyzer().execute(classify(_IP))
    assert clean.summary.as_dict()["verdict"] == Verdict.CLEAN.value

    unknown = await _analyzer(low_score_verdict="unknown").execute(classify(_IP))
    assert unknown.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value


@respx.mock
async def test_the_best_score_of_several_records_decides() -> None:
    respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(
            200,
            json=_edges(
                _node(score=10, ident="a"),
                _node(score=90, ident="b"),
                _node(score=None, ident="c"),
            ),
        )
    )
    result = await _analyzer().execute(classify(_IP))
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    assert [m["id"] for m in summary["extra"]["matches"]] == ["a", "b", "c"]


@respx.mock
async def test_a_record_without_score_is_unknown_not_clean() -> None:
    respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(200, json=_edges(_node(score=None, confidence=None)))
    )
    result = await _analyzer().execute(classify(_IP))
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.UNKNOWN.value
    assert summary["score"] is None


@respx.mock
async def test_records_written_by_the_xenoproxy_export_are_skipped() -> None:
    respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(
            200,
            json=_edges(_node(score=90, labels=["xenoproxy", "xenoproxy-verdict-malicious"])),
        )
    )
    result = await _analyzer().execute(classify(_IP))
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value
    assert result.raw_output == {"found": False}


@respx.mock
async def test_no_record_is_not_found() -> None:
    respx.post(f"{_BASE}/graphql").mock(return_value=httpx.Response(200, json=_edges()))
    result = await _analyzer().execute(classify(_IP))
    assert result.status is ReportStatus.SUCCESS
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value


@respx.mock
async def test_a_hash_is_looked_up_under_its_hash_key() -> None:
    route = respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(200, json=_edges(_node(score=95)))
    )
    await _analyzer().execute(classify("ab" * 32))
    body = route.calls[0].request.read().decode()
    assert "hashes.SHA-256" in body


@respx.mock
async def test_rejected_token_fails_without_leaking_it() -> None:
    respx.post(f"{_BASE}/graphql").mock(return_value=httpx.Response(403))
    result = await _analyzer().execute(classify(_IP))
    assert result.status is not ReportStatus.SUCCESS
    assert _TOKEN not in repr(result.error) + repr(result.summary)


@respx.mock
async def test_graphql_errors_are_reported_as_failure() -> None:
    respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(200, json={"errors": [{"message": "Unauthorized"}]})
    )
    result = await _analyzer().execute(classify(_IP))
    assert result.status is ReportStatus.FAILED


@respx.mock
async def test_the_token_is_sent_as_a_bearer_credential() -> None:
    route = respx.post(f"{_BASE}/graphql").mock(
        return_value=httpx.Response(200, json=_edges(_node(score=10)))
    )
    await _analyzer().execute(classify(_IP))
    assert route.calls[0].request.headers["authorization"] == f"Bearer {_TOKEN}"
