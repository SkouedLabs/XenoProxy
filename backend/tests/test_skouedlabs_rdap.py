"""Skouedlabs RDAP Proxy analyzer: queries, token, parsing, errors. Mocks only."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx

from app.models.job import ReportStatus, Verdict
from app.plugins.analyzer.skouedlabs_rdap import SkouedlabsRdapAnalyzer, query_for, summarise
from app.plugins.base.plugin import PluginConfigurationError, PluginQuotaError
from app.services.observables import classify

_BASE = "https://192.0.2.50"
_LOOKUP = f"{_BASE}/api/v1/lookup"
_TOKEN = "rdp_test_token_0123456789"
_IP = "192.0.2.10"


def _analyzer(token: str | None = None, **options: object) -> SkouedlabsRdapAnalyzer:
    secrets = {"base_url": _BASE}
    if token:
        secrets["api_token"] = token
    return SkouedlabsRdapAnalyzer(options=dict(options), secrets=secrets)


def _ip_answer() -> dict:
    """Same shape as the proxy's answer for an address, with documentation data."""
    return {
        "query": _IP,
        "type": "ip",
        "rdap": {
            "ok": True,
            "result": {
                "query": _IP,
                "type": "ip",
                "rdap_server": "https://rdap.example.net/registry/",
                "summary": {
                    "handle": "NET-192-0-2-0-1",
                    "name": "EXAMPLE-NET",
                    "object_class": "ip network",
                    "type": "DIRECT ALLOCATION",
                    "status": ["active"],
                    "ip_version": "v4",
                    "start_address": "192.0.2.0",
                    "end_address": "192.0.2.255",
                    "parent_handle": "NET-192-0-0-0-0",
                    "events": [
                        {"action": "last changed", "date": "2024-01-02T00:00:00Z"},
                        {"action": "registration", "date": "2014-03-14T00:00:00Z"},
                    ],
                    "entities": [
                        {
                            "handle": "EXMPL",
                            "roles": ["registrant"],
                            "name": "Example Org",
                            "entities": [
                                {
                                    "handle": "ABUSE-EX",
                                    "roles": ["abuse"],
                                    "name": "Abuse",
                                    "email": "abuse@example.com",
                                }
                            ],
                        }
                    ],
                },
                "data": {"objectClassName": "ip network"},
            },
        },
        "whois": {
            "ok": True,
            "result": {
                "query": _IP,
                "type": "ip",
                "servers": ["whois.example.net"],
                "parsed": {
                    "netrange": "192.0.2.0 - 192.0.2.255",
                    "cidr": "192.0.2.0/24",
                    "netname": "EXAMPLE-NET",
                    "orgname": "Example Org",
                    "country": "US",
                    "orgabuseemail": "abuse@example.com",
                },
                "raw": "NetRange: 192.0.2.0 - 192.0.2.255",
            },
        },
    }


def _domain_answer(domain: str, registered: str) -> dict:
    return {
        "query": domain,
        "type": "domain",
        "rdap": {
            "ok": True,
            "result": {
                "summary": {
                    "handle": "D1-EXAMPLE",
                    "name": domain,
                    "status": ["client transfer prohibited"],
                    "nameservers": ["ns1.example.net", "ns2.example.net"],
                    "events": [{"action": "registration", "date": registered}],
                    "entities": [{"roles": ["registrar"], "name": "Example Registrar"}],
                }
            },
        },
        "whois": {"ok": False, "error": "no whois server"},
    }


def _missing(domain: str) -> dict:
    return {
        "query": domain,
        "type": "domain",
        "rdap": {"ok": False, "error": "not found"},
        "whois": {"ok": False, "error": "no match"},
    }


# -- queries -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (_IP, _IP),
        ("www.example.com", "www.example.com"),
        ("https://www.example.com/path?q=1", "www.example.com"),
        ("AS64496", "AS64496"),
        ("64496", "AS64496"),
        ("192.0.2.0/24", "192.0.2.0/24"),
    ],
)
def test_the_query_is_the_address_or_the_hostname(raw: str, expected: str) -> None:
    assert query_for(classify(raw)) == expected


def test_a_hash_is_not_sent() -> None:
    assert query_for(classify("d41d8cd98f00b204e9800998ecf8427e")) is None


# -- parsing -------------------------------------------------------------------


def test_rdap_and_whois_are_merged_rdap_first() -> None:
    facts = summarise(_ip_answer())
    assert facts["rdap_ok"] and facts["whois_ok"]
    assert facts["registrant"] == "Example Org"
    assert facts["abuse_email"] == "abuse@example.com"
    assert facts["range"] == "192.0.2.0 - 192.0.2.255"
    assert facts["cidr"] == "192.0.2.0/24"
    assert facts["registered"] == "2014-03-14T00:00:00Z"
    assert facts["country"] == "US"


def test_whois_fills_in_when_rdap_failed() -> None:
    body = _ip_answer()
    body["rdap"] = {"ok": False, "error": "upstream timeout"}
    facts = summarise(body)
    assert not facts["rdap_ok"] and facts["whois_ok"]
    assert facts["registrant"] == "Example Org"
    assert facts["name"] == "EXAMPLE-NET"
    assert facts["rdap_error"] == "upstream timeout"


def test_malformed_blocks_do_not_raise() -> None:
    facts = summarise({"rdap": "nope", "whois": {"ok": True, "result": []}})
    assert not facts["rdap_ok"] and not facts["whois_ok"]


# -- runs ----------------------------------------------------------------------


@respx.mock
async def test_an_address_is_looked_up_without_a_token() -> None:
    route = respx.get(_LOOKUP).mock(return_value=httpx.Response(200, json=_ip_answer()))
    result = await _analyzer().execute(classify(_IP))

    assert result.status is ReportStatus.SUCCESS
    request = route.calls.last.request
    assert request.url.params["q"] == _IP
    assert "authorization" not in request.headers
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.UNKNOWN.value
    assert summary["organisation"] == "Example Org"
    assert summary["country"] == "US"
    assert summary["headline"] == "EXAMPLE-NET, 192.0.2.0/24, Example Org"
    assert summary["extra"]["abuse_email"] == "abuse@example.com"


@respx.mock
async def test_the_token_is_sent_as_a_bearer() -> None:
    route = respx.get(_LOOKUP).mock(return_value=httpx.Response(200, json=_ip_answer()))
    await _analyzer(token=_TOKEN).execute(classify(_IP))
    assert route.calls.last.request.headers["authorization"] == f"Bearer {_TOKEN}"


@respx.mock
async def test_a_subdomain_walks_up_to_the_registered_domain() -> None:
    old = "2010-01-01T00:00:00Z"

    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params["q"]
        if q == "example.com":
            return httpx.Response(200, json=_domain_answer(q, old))
        return httpx.Response(200, json=_missing(q))

    route = respx.get(_LOOKUP).mock(side_effect=handler)
    result = await _analyzer().execute(classify("a.b.example.com"))

    asked = [call.request.url.params["q"] for call in route.calls]
    assert asked == ["a.b.example.com", "b.example.com", "example.com"]
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.UNKNOWN.value
    assert summary["organisation"] == "Example Registrar"
    assert summary["hostnames"] == ["ns1.example.net", "ns2.example.net"]
    assert "rdap-only" in summary["tags"]


@respx.mock
async def test_a_recent_domain_gets_the_chosen_verdict() -> None:
    recent = (datetime.now(UTC) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    respx.get(_LOOKUP).mock(
        return_value=httpx.Response(200, json=_domain_answer("example.com", recent))
    )
    result = await _analyzer(recent_verdict="malicious").execute(classify("example.com"))
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    assert "recently-registered" in summary["tags"]


@respx.mock
async def test_no_record_on_either_side_is_not_found() -> None:
    respx.get(_LOOKUP).mock(return_value=httpx.Response(200, json=_missing("example.com")))
    result = await _analyzer().execute(classify("example.com"))
    assert result.status is ReportStatus.SUCCESS
    assert result.raw_output == {"found": False} or result.raw_output.get("found") is False


@respx.mock
async def test_401_without_a_token_says_one_is_needed() -> None:
    respx.get(_LOOKUP).mock(return_value=httpx.Response(401, json={"detail": "x"}))
    result = await _analyzer().execute(classify(_IP))
    assert result.status is ReportStatus.FAILED
    assert "requires a token" in (result.error or "")


@respx.mock
async def test_401_with_a_token_says_it_was_rejected() -> None:
    respx.get(_LOOKUP).mock(return_value=httpx.Response(401, json={"detail": "x"}))
    result = await _analyzer(token=_TOKEN).execute(classify(_IP))
    assert result.status is ReportStatus.FAILED
    assert "rejected the token" in (result.error or "")
    assert _TOKEN not in (result.error or "")


@respx.mock
async def test_429_is_a_quota_error() -> None:
    respx.get(_LOOKUP).mock(return_value=httpx.Response(429, headers={"Retry-After": "5"}))
    with pytest.raises(PluginQuotaError):
        await _analyzer().run(classify(_IP))


@respx.mock
async def test_502_fails() -> None:
    respx.get(_LOOKUP).mock(return_value=httpx.Response(502, json={"detail": "upstream"}))
    result = await _analyzer().execute(classify(_IP))
    assert result.status is ReportStatus.FAILED


async def test_a_missing_url_is_a_configuration_error() -> None:
    analyzer = SkouedlabsRdapAnalyzer(options={}, secrets={})
    with pytest.raises(PluginConfigurationError):
        await analyzer.run(classify(_IP))
