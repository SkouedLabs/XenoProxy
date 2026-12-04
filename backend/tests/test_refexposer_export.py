"""RefExposer export connector, against mocked responses only."""

from __future__ import annotations

import json
import uuid

import httpx
import respx

from app.models.job import ReportStatus, Tlp, Verdict
from app.plugins.base.plugin import JobContext
from app.plugins.connector.refexposer_export import (
    DEFAULT_REFERENTIAL_ID,
    RefExposerExportConnector,
    parse_verdicts,
)
from app.services.observables import classify

_BASE = "https://192.0.2.20"
_TOKEN = "rfx_export_token_0123456789"
_REF = f"{_BASE}/api/referentials"
_ROW = f"{_BASE}/api/referentials/{DEFAULT_REFERENTIAL_ID}/records"


def _context(value: str, verdict: Verdict, tlp: Tlp = Tlp.AMBER) -> JobContext:
    return JobContext(
        job_id=uuid.uuid4(),
        observable=classify(value),
        verdict=verdict,
        tlp=tlp,
        tags=["phishing"],
        summary={},
        reports=[],
        requested_by="analyst",
    )


def _connector(**options: object) -> RefExposerExportConnector:
    return RefExposerExportConnector(
        secrets={"api_token": _TOKEN}, options={"base_url": _BASE, **options}
    )


def test_every_tlp_is_allowed_by_default_through_the_trusted_internal_option() -> None:
    from app.services import tlp as tlp_policy

    cls = RefExposerExportConnector
    defaults = {k: v["default"] for k, v in cls.options_schema.items()}
    assert tlp_policy.effective_cap(cls.max_tlp, cls.trusted_internal_max_tlp, defaults) is Tlp.RED


def test_verdict_option_is_cleaned() -> None:
    assert parse_verdicts("Malicious, suspicious,bogus") == {"malicious", "suspicious"}
    assert parse_verdicts(None) == set()


@respx.mock
async def test_missing_referential_is_created_then_the_row_is_upserted() -> None:
    respx.get(_REF).mock(return_value=httpx.Response(200, json=[]))
    create = respx.post(f"{_BASE}/api/internal-referentials").mock(
        return_value=httpx.Response(201, json={})
    )
    put = respx.put(f"{_ROW}/evil.example.com").mock(return_value=httpx.Response(200, json={}))
    result = await _connector().run(_context("evil.example.com", Verdict.MALICIOUS))
    assert result.status is ReportStatus.SUCCESS
    body = json.loads(create.calls[0].request.content)
    assert body["id"] == DEFAULT_REFERENTIAL_ID and body["key"] == "observable"
    row = json.loads(put.calls[0].request.content)
    assert row["observable"] == "evil.example.com" and row["verdict"] == "malicious"
    assert put.calls[0].request.headers["authorization"] == f"Bearer {_TOKEN}"
    assert _TOKEN not in json.dumps(result.summary.as_dict())


@respx.mock
async def test_existing_referential_is_not_created_again() -> None:
    respx.get(_REF).mock(
        return_value=httpx.Response(200, json=[{"id": DEFAULT_REFERENTIAL_ID, "name": "x"}])
    )
    create = respx.post(f"{_BASE}/api/internal-referentials").mock(
        return_value=httpx.Response(201, json={})
    )
    respx.put(url__startswith=_ROW).mock(return_value=httpx.Response(200, json={}))
    result = await _connector().run(_context("8.8.8.8", Verdict.SUSPICIOUS))
    assert result.status is ReportStatus.SUCCESS
    assert create.call_count == 0


@respx.mock
async def test_conflict_on_creation_is_fine() -> None:
    respx.get(_REF).mock(return_value=httpx.Response(200, json=[]))
    respx.post(f"{_BASE}/api/internal-referentials").mock(return_value=httpx.Response(409))
    respx.put(url__startswith=_ROW).mock(return_value=httpx.Response(200, json={}))
    result = await _connector().run(_context("8.8.8.8", Verdict.MALICIOUS))
    assert result.status is ReportStatus.SUCCESS


@respx.mock
async def test_clean_verdict_is_skipped_by_default_and_pushed_when_asked() -> None:
    skipped = await _connector().run(_context("8.8.8.8", Verdict.CLEAN))
    assert skipped.status is ReportStatus.SKIPPED
    respx.get(_REF).mock(return_value=httpx.Response(200, json=[{"id": DEFAULT_REFERENTIAL_ID}]))
    respx.put(url__startswith=_ROW).mock(return_value=httpx.Response(200, json={}))
    pushed = await _connector(verdicts="clean").run(_context("8.8.8.8", Verdict.CLEAN))
    assert pushed.status is ReportStatus.SUCCESS


@respx.mock
async def test_tlp_red_is_exported_to_a_private_instance() -> None:
    respx.get(_REF).mock(return_value=httpx.Response(200, json=[{"id": DEFAULT_REFERENTIAL_ID}]))
    put = respx.put(url__startswith=_ROW).mock(return_value=httpx.Response(200, json={}))
    connector = _connector()
    connector.job_tlp = Tlp.RED
    result = await connector.run(_context("evil.example.com", Verdict.MALICIOUS, Tlp.RED))
    assert result.status is ReportStatus.SUCCESS
    assert json.loads(put.calls[0].request.content)["tlp"] == "red"


@respx.mock
async def test_non_admin_token_gets_a_clear_failure() -> None:
    respx.get(_REF).mock(return_value=httpx.Response(200, json=[]))
    respx.post(f"{_BASE}/api/internal-referentials").mock(return_value=httpx.Response(403))
    result = await _connector().run(_context("8.8.8.8", Verdict.MALICIOUS))
    assert result.status is ReportStatus.FAILED
    assert "administrator or advanced" in (result.error or "")
    assert _TOKEN not in (result.error or "")


@respx.mock
async def test_rejected_credential_and_bad_listing_fail() -> None:
    respx.get(_REF).mock(return_value=httpx.Response(401))
    denied = await _connector().run(_context("8.8.8.8", Verdict.MALICIOUS))
    assert denied.status is ReportStatus.FAILED
    respx.get(_REF).mock(return_value=httpx.Response(200, json={"oops": 1}))
    odd = await _connector().run(_context("8.8.8.8", Verdict.MALICIOUS))
    assert odd.status is ReportStatus.FAILED
