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
    return RefExposerAnalyzer(options={"base_url": _HOST, **options}, secrets={"api_token": _TOKEN})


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


def _watch(**verdicts: str) -> list[dict]:
    return [{"id": ident, "name": ident, "verdict": verdict} for ident, verdict in verdicts.items()]


@respx.mock
async def test_each_watched_referential_gives_its_own_verdict() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(
            200, json={"results": [_entry("allow", "Allow-list"), _entry("block", "Blocklist")]}
        )
    )
    only_allow = await _analyzer(watchlist=_watch(allow="clean")).execute(classify("203.0.113.9"))
    assert only_allow.summary.as_dict()["verdict"] == Verdict.CLEAN.value
    only_block = await _analyzer(watchlist=_watch(block="malicious")).execute(
        classify("203.0.113.9")
    )
    assert only_block.summary.as_dict()["verdict"] == Verdict.MALICIOUS.value


@respx.mock
async def test_most_severe_watched_verdict_wins_and_unwatched_are_ignored() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(
            200,
            json={
                "results": [_entry("allow", "Allow"), _entry("block", "Block"), _entry("x", "X")]
            },
        )
    )
    result = await _analyzer(watchlist=_watch(allow="clean", block="malicious")).execute(
        classify("203.0.113.9")
    )
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    refs = summary["extra"]["referentials"]
    assert [r["id"] for r in refs] == ["allow", "block"]
    assert {r["id"]: r["verdict"] for r in refs} == {"allow": "clean", "block": "malicious"}


@respx.mock
async def test_a_watch_list_without_a_match_is_not_found() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(200, json={"results": [_entry("x", "X")]})
    )
    result = await _analyzer(watchlist=_watch(allow="clean")).execute(classify("203.0.113.9"))
    assert result.summary.as_dict()["verdict"] == Verdict.UNKNOWN.value


@respx.mock
async def test_available_referentials_are_listed_with_the_token() -> None:
    route = respx.get(f"{_HOST}/api/referentials").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"id": "b", "name": "Beta", "category": "assets", "rows": 12},
                {"id": "a", "name": "Alpha"},
                {"name": "no id"},
            ],
        )
    )
    listed = await _analyzer().list_referentials()
    assert [r["id"] for r in listed] == ["a", "b"]
    assert listed[1]["rows"] == 12
    assert route.calls[0].request.headers["authorization"] == f"Bearer {_TOKEN}"


def test_watch_list_is_cleaned() -> None:
    from app.plugins.analyzer.refexposer import parse_watchlist

    cleaned = parse_watchlist(
        [
            {"id": "A", "verdict": "MALICIOUS"},
            {"id": "a", "verdict": "clean"},
            {"id": "b", "verdict": "nonsense"},
            {"id": ""},
            "junk",
        ]
    )
    assert [(e["id"], e["verdict"]) for e in cleaned] == [("a", "clean"), ("b", "unknown")]


def _tagged_entry() -> dict:
    return {
        "id": "assets",
        "name": "Assets",
        "category": "inventory",
        "total": 2,
        "columns": [{"name": "ip", "type": "VARCHAR"}, {"name": "customer", "type": "VARCHAR"}],
        "rows": [
            {"ip": "203.0.113.9", "customer": "Acme", "vip": True, "critical": "no"},
            {"ip": "203.0.113.9", "customer": "Acme", "vip": False, "critical": "oui"},
        ],
    }


@respx.mock
async def test_chosen_columns_become_tags_and_flags() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(200, json={"results": [_tagged_entry()]})
    )
    watch = [
        {
            "id": "assets",
            "name": "Assets",
            "verdict": "clean",
            "tag_columns": ["customer", "vip", "critical", "missing"],
        }
    ]
    result = await _analyzer(watchlist=watch).execute(classify("203.0.113.9"))
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.CLEAN.value
    assert set(summary["tags"]) == {"inventory", "customer:Acme", "vip", "critical"}
    refs = summary["extra"]["referentials"]
    assert refs[0]["columns"] == ["ip", "customer"]
    assert refs[0]["rows"][0] == ["203.0.113.9", "Acme"]


@respx.mock
async def test_no_tag_column_means_no_extra_tag() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(200, json={"results": [_tagged_entry()]})
    )
    watch = [{"id": "assets", "name": "Assets", "verdict": "unknown"}]
    result = await _analyzer(watchlist=watch).execute(classify("203.0.113.9"))
    assert result.summary.as_dict()["tags"] == ["inventory"]


@respx.mock
async def test_columns_of_a_referential_are_listed() -> None:
    route = respx.get(f"{_HOST}/api/referentials/assets").mock(
        return_value=httpx.Response(
            200, json={"columns": [{"name": "ip", "type": "VARCHAR"}, {"name": "vip"}, "plain", {}]}
        )
    )
    columns = await _analyzer().list_columns("assets")
    assert columns == [
        {"name": "ip", "type": "VARCHAR"},
        {"name": "vip", "type": ""},
        {"name": "plain", "type": ""},
    ]
    assert route.calls[0].request.headers["authorization"] == f"Bearer {_TOKEN}"


@respx.mock
async def test_a_fixed_tag_is_added_on_a_match() -> None:
    respx.get(f"{_HOST}/api/search").mock(
        return_value=httpx.Response(200, json={"results": [_tagged_entry()]})
    )
    watch = [{"id": "assets", "name": "Assets", "verdict": "malicious", "tag": "  VIP  asset "}]
    result = await _analyzer(watchlist=watch).execute(classify("203.0.113.9"))
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    assert set(summary["tags"]) == {"inventory", "VIP asset"}


def test_tag_columns_are_cleaned() -> None:
    from app.plugins.analyzer.refexposer import parse_watchlist

    cleaned = parse_watchlist(
        [{"id": "a", "tag_columns": ["x", "x", " ", "y", "z", "u", "v", "w", 3]}]
    )
    assert cleaned[0]["tag_columns"] == ["x", "y", "z", "u", "v"]
