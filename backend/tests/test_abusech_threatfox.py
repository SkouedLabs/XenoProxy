"""ThreatFox verdicts: only an IOC naming the exact observable counts. Mocks only."""

from __future__ import annotations

import httpx
import respx

from app.models.job import ReportStatus, Verdict
from app.plugins.analyzer.abusech import ThreatFoxAnalyzer
from app.services.observables import classify

_URL = "https://threatfox-api.abuse.ch/api/v1/"
_KEY = "abuse_test_key_0123456789"


def _analyzer(**options: object) -> ThreatFoxAnalyzer:
    return ThreatFoxAnalyzer(options=dict(options), secrets={"auth_key": _KEY})


def _ioc(ioc_value: str, ioc_type: str, confidence: int = 90) -> dict:
    return {
        "id": "1",
        "ioc": ioc_value,
        "ioc_value": ioc_value,
        "ioc_type": ioc_type,
        "threat_type": "botnet_cc",
        "malware_printable": "Example Family",
        "confidence_level": confidence,
        "tags": ["example"],
    }


def _ok(*items: dict) -> httpx.Response:
    return httpx.Response(200, json={"query_status": "ok", "data": list(items)})


@respx.mock
async def test_a_url_ioc_under_a_domain_does_not_make_the_domain_malicious() -> None:
    respx.post(_URL).mock(
        return_value=_ok(_ioc("https://storage.googleapis.com/bucket/payload.exe", "url"))
    )
    result = await _analyzer().execute(classify("google.com"))

    assert result.status is ReportStatus.SUCCESS
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.UNKNOWN.value
    assert summary["extra"]["related_iocs_ignored"] == 1


@respx.mock
async def test_an_exact_domain_ioc_at_high_confidence_is_malicious() -> None:
    respx.post(_URL).mock(return_value=_ok(_ioc("evil.example.com", "domain", 90)))
    result = await _analyzer().execute(classify("evil.example.com"))
    assert result.summary.as_dict()["verdict"] == Verdict.MALICIOUS.value


@respx.mock
async def test_a_low_confidence_match_is_suspicious_not_malicious() -> None:
    respx.post(_URL).mock(return_value=_ok(_ioc("evil.example.com", "domain", 30)))
    result = await _analyzer().execute(classify("evil.example.com"))
    assert result.summary.as_dict()["verdict"] == Verdict.SUSPICIOUS.value


@respx.mock
async def test_the_malicious_threshold_is_an_option() -> None:
    respx.post(_URL).mock(return_value=_ok(_ioc("evil.example.com", "domain", 60)))
    result = await _analyzer(malicious_threshold=80).execute(classify("evil.example.com"))
    assert result.summary.as_dict()["verdict"] == Verdict.SUSPICIOUS.value


@respx.mock
async def test_an_ip_port_ioc_matches_the_address_only() -> None:
    respx.post(_URL).mock(return_value=_ok(_ioc("192.0.2.10:8443", "ip:port")))
    result = await _analyzer().execute(classify("192.0.2.10"))
    assert result.summary.as_dict()["verdict"] == Verdict.MALICIOUS.value

    respx.post(_URL).mock(return_value=_ok(_ioc("192.0.2.11:8443", "ip:port")))
    result = await _analyzer().execute(classify("192.0.2.10"))
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value


@respx.mock
async def test_a_no_result_answer_is_not_found() -> None:
    respx.post(_URL).mock(return_value=httpx.Response(200, json={"query_status": "no_result"}))
    result = await _analyzer().execute(classify("google.com"))
    assert result.status is ReportStatus.SUCCESS
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value
