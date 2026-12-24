"""Pivots: fingerprints read on a site, and the indexes searched with them. Providers are mocked."""

from __future__ import annotations

from typing import Any

import pytest

from app import enrichers
from app.core.http_client import HttpResult
from app.enrichers import fingerprints, pivots, web
from app.enrichers.base import EnricherError
from app.models.job import Tlp

DIGEST = "ab" * 32


async def _run(name: str, kind: str, value: str, **extra: Any) -> dict[str, Any]:
    return await enrichers.execute(
        enrichers.load()[name], kind=kind, value=value, tlp=Tlp.GREEN, **extra
    )


def _values(result: dict[str, Any], kind: str) -> set[str]:
    return {n["label"] for n in result["nodes"] if n["kind"] == kind}


def _json(monkeypatch: pytest.MonkeyPatch, body: Any) -> list[str]:
    asked: list[str] = []

    async def fake(url: str, **_: Any) -> Any:
        asked.append(url)
        return body

    monkeypatch.setattr(pivots, "fetch_json", fake)
    return asked


def _text(monkeypatch: pytest.MonkeyPatch, text: str) -> list[str]:
    asked: list[str] = []

    async def fake(url: str, **_: Any) -> HttpResult:
        asked.append(url)
        return HttpResult(status_code=200, json_body=None, text=text, elapsed_ms=1)

    monkeypatch.setattr(pivots, "fetch", fake)
    return asked


# -- fingerprints ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "expected"),
    [(b"", 0), (b"hello", 613153351), (b"foo", -156908512), (b"hello, world", 345750399)],
)
def test_murmur3_matches_the_reference(data: bytes, expected: int) -> None:
    assert fingerprints.murmur3(data) == expected


async def test_favicon_skips_an_error_page_served_as_an_icon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    icon = b"\x89PNG\r\n\x1a\n" + b"0" * 40

    async def download(url: str, *, limit: int = 0) -> tuple[web.Page, bytes]:
        if url.endswith("/icon.png"):
            return web.Page(url, 200, {}, [], ""), icon
        text = '<link rel="icon" href="/icon.png">'
        return web.Page(url, 200, {}, [], text), text.encode()

    monkeypatch.setattr(web, "download", download)
    result = await _run("favicon", "domain", "example.com")
    found = [n for n in result["nodes"] if n["kind"] == "favicon"]
    assert len(found) == 1
    assert found[0]["data"]["favicon_hash"] == fingerprints.favicon_hash(icon)


# -- indexes ---------------------------------------------------------------------


async def test_favicon_sites_relates_each_host_once(monkeypatch: pytest.MonkeyPatch) -> None:
    page = {"domain": "twin.example.net", "ip": "192.0.2.4", "title": "Shop"}
    asked = _json(monkeypatch, {"results": [{"page": page}, {"page": page}, {"page": None}, 3]})
    result = await _run("favicon_sites", "favicon", DIGEST)
    assert f"hash%3A{DIGEST}" in asked[0]
    assert _values(result, "domain") == {"twin.example.net"}
    assert _values(result, "ip") == {"192.0.2.4"}


async def test_analytics_property_is_searched_by_account(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _text(monkeypatch, "one.example.net\ntwo.example.net\nnot a host\n")
    result = await _run("tracker_sites", "tracker", "UA-1234567-8")
    assert asked[0].endswith("q=UA-1234567")
    assert _values(result, "domain") == {"one.example.net", "two.example.net"}


async def test_spent_quota_is_an_error_not_an_empty_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _text(monkeypatch, "API count exceeded - Increase Quota with Membership")
    with pytest.raises(EnricherError, match="quota"):
        await _run("reverse_ip", "ip", "192.0.2.4")


async def test_dns_identity_reads_senders_accounts_and_contacts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = {
        ("example.com", "TXT"): [
            "v=spf1 ip4:192.0.2.0/24 include:_spf.example.net -all",
            "google-site-verification=abcdefgh12345678",
        ],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:dmarc@example.org"],
        ("example.com", "SOA"): ["ns1.example.net. host\\.master.example.com. 1 2 3 4 5"],
    }

    async def resolve(name: str, record: str) -> list[str]:
        return records[(name, record)]

    monkeypatch.setattr(pivots, "resolve", resolve)
    result = await _run("dns_identity", "domain", "example.com")
    assert _values(result, "email") == {"dmarc@example.org", "host.master@example.com"}
    assert _values(result, "tracker") == {"abcdefgh12345678"}
    assert "_spf.example.net" in _values(result, "domain")
    assert _values(result, "prefix") == {"192.0.2.0/24"}


async def test_wildcard_zone_does_not_invent_subdomains(monkeypatch: pytest.MonkeyPatch) -> None:
    async def resolve(name: str, record: str) -> list[str]:
        return ["192.0.2.9"] if name == "mail.example.com" else ["192.0.2.1"]

    monkeypatch.setattr(pivots, "resolve", resolve)
    result = await _run("common_subdomains", "domain", "example.com")
    assert _values(result, "domain") - {"example.com"} == {"mail.example.com"}


async def test_certificate_history_keeps_the_key_to_pivot_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = {
        "cert_sha256": DIGEST,
        "pubkey_sha256": "cd" * 32,
        "dns_names": ["example.com", "*.example.com", "other.example.net"],
        "not_before": "2026-01-01T00:00:00Z",
        "issuer": {"friendly_name": "Test CA"},
    }
    _json(monkeypatch, [row])
    result = await _run("certificate_history", "domain", "example.com")
    certificate = next(n for n in result["nodes"] if n["kind"] == "certificate")
    assert certificate["data"]["public_key_sha256"] == "cd" * 32
    assert "other.example.net" in _values(result, "domain")


async def test_same_key_needs_the_key_and_searches_it(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _json(monkeypatch, [{"common_name": "twin.example.net", "name_value": ""}])
    with pytest.raises(EnricherError, match="unknown"):
        await _run("certificate_same_key", "certificate", DIGEST)
    result = await _run(
        "certificate_same_key", "certificate", DIGEST, data={"public_key_sha256": "cd" * 32}
    )
    assert "spkisha256=" + "cd" * 32 in asked[0]
    assert _values(result, "domain") == {"twin.example.net"}


def test_lookalikes_are_other_valid_names_within_the_limit() -> None:
    names = pivots.lookalikes("mail.example.com", limit=80)
    assert 0 < len(names) <= 80
    assert "example.com" not in names
    assert "examp1e.com" in names
    assert all(pivots._HOST.match(name) for name in names)


@pytest.mark.parametrize(
    ("kind", "value", "data", "query"),
    [
        ("favicon", DIGEST, {"favicon_hash": -12}, "http.favicon.hash:-12"),
        ("fingerprint", 'title:A "B', {}, None),
        ("tracker", "G-ABCDEF", {}, 'http.html:"G-ABCDEF"'),
    ],
)
def test_shodan_query(kind: str, value: str, data: dict[str, Any], query: str | None) -> None:
    built = pivots.shodan_query(kind, value, data)
    if query:
        assert built == query
    else:
        # A quote in the value cannot close the filter and add another one.
        assert built.startswith('http.title:"')
        assert built.replace('\\"', "").count('"') == 2


@pytest.mark.parametrize(("kind", "value"), [("favicon", DIGEST), ("fingerprint", "page:ab")])
def test_shodan_refuses_what_it_does_not_index(kind: str, value: str) -> None:
    with pytest.raises(EnricherError):
        pivots.shodan_query(kind, value, {})
