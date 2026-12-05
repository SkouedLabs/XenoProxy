"""Pulsedive analyzer: the endpoint it calls, and the answer it reads. Mocks only."""

from __future__ import annotations

import httpx
import respx

from app.models.job import ReportStatus, Verdict
from app.plugins.analyzer.pulsedive import PulsediveAnalyzer
from app.services.observables import classify

_ENDPOINT = "https://pulsedive.com/api/info.php"


def _analyzer() -> PulsediveAnalyzer:
    return PulsediveAnalyzer(options={}, secrets={"api_key": "pd_test_key_0123456789"})


@respx.mock
async def test_the_current_endpoint_is_called() -> None:
    # The former /api/v1/info.php now answers 302 to the documentation, which is refused.
    route = respx.get(_ENDPOINT).mock(
        return_value=httpx.Response(
            200, json={"iid": 1, "risk": "high", "threats": [], "feeds": []}
        )
    )
    result = await _analyzer().execute(classify("203.0.113.9"))
    assert route.called
    assert result.status is ReportStatus.SUCCESS
    assert result.summary.as_dict()["verdict"] == Verdict.MALICIOUS.value


@respx.mock
async def test_an_error_key_is_not_found() -> None:
    respx.get(_ENDPOINT).mock(
        return_value=httpx.Response(200, json={"error": "Indicator not found"})
    )
    result = await _analyzer().execute(classify("203.0.113.9"))
    assert result.status is ReportStatus.SUCCESS
    assert result.raw_output == {"found": False} or result.raw_output.get("found") is False
