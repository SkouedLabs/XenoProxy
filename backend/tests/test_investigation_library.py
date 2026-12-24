"""Enrichers that need a key, declared enrichers, and their secrets. Providers are mocked."""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app import enrichers
from app.core.errors import ValidationFailedError
from app.core.http_client import HttpResult
from app.enrichers import base, identity, keyed, network, template
from app.enrichers.template import TemplateSpec
from app.models.investigation import InvestigationTemplate
from app.models.job import Tlp
from app.services import investigation_flows, investigation_library
from app.services.settings_sections import InvestigationSettings


async def _run(name: str, kind: str, value: str, config: dict[str, Any] | None = None) -> Any:
    return await enrichers.execute(
        enrichers.load()[name], kind=kind, value=value, tlp=Tlp.GREEN, config=config
    )


def _values(result: dict[str, Any], kind: str) -> set[str]:
    return {n["label"] for n in result["nodes"] if n["kind"] == kind}


def _answers(monkeypatch: pytest.MonkeyPatch, module: Any, body: Any) -> list[dict[str, Any]]:
    """Every request of `module` gets `body`; what was asked is returned."""
    asked: list[dict[str, Any]] = []

    async def fake(url: str, **kwargs: Any) -> Any:
        asked.append({"url": url, **kwargs})
        return body

    monkeypatch.setattr(module, "fetch_json", fake)
    return asked


# -- with a key ----------------------------------------------------------------


def test_an_enricher_without_its_key_says_so() -> None:
    settings = InvestigationSettings(enabled=True)
    for name in ("whoxy_history", "whoisxml_history", "dehashed_search", "workflow_webhook"):
        assert enrichers.load()[name].missing(settings)
    ready = InvestigationSettings(enabled=True, whoxy_key="k")
    item = enrichers.load()["whoxy_history"]
    assert item.missing(ready) is None
    assert item.config(ready) == {"whoxy_key": "k"}


async def test_whois_history_leaves_hidden_holders_out(monkeypatch: pytest.MonkeyPatch) -> None:
    _answers(
        monkeypatch,
        keyed,
        {
            "status": 1,
            "whois_records": [
                {
                    "domain_registrar": {"registrar_name": "OVH"},
                    "registrant_contact": {
                        "full_name": "Jane Example",
                        "company_name": "REDACTED FOR PRIVACY",
                        "email_address": "Jane@Example.org",
                    },
                }
            ],
        },
    )
    result = await _run("whoxy_history", "domain", "example.org", {"whoxy_key": "k"})
    assert _values(result, "person") == {"Jane Example"}
    assert _values(result, "organization") == set()
    assert _values(result, "email") == {"jane@example.org"}


async def test_dehashed_never_keeps_a_password(monkeypatch: pytest.MonkeyPatch) -> None:
    _answers(
        monkeypatch,
        keyed,
        {
            "entries": [
                {
                    "email": ["a@example.org"],
                    "username": "alice",
                    "password": ["hunter2-secret"],
                    "hashed_password": ["deadbeefcafe"],
                    "database_name": "Leak 2020",
                }
            ]
        },
    )
    result = await _run("dehashed_search", "domain", "example.org", {"dehashed_key": "k"})
    assert _values(result, "email") == {"a@example.org"}
    text = json.dumps(result, default=str)
    assert "hunter2" not in text and "deadbeef" not in text


async def test_webhook_entities_are_typed_and_cannot_write_a_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = _answers(
        monkeypatch,
        keyed,
        {
            "entities": [
                {
                    "kind": "domain",
                    "value": "a.example",
                    "relation": "Hosted On!",
                    "data": {"findings": "malicious", "owner": "x"},
                },
                {"kind": "Not A Kind", "value": "dropped"},
            ]
        },
    )
    result = await _run(
        "workflow_webhook",
        "ip",
        "198.51.100.7",
        {"webhook_url": "https://flows.example/hook", "webhook_token": "t"},
    )
    assert asked[0]["headers"] == {"Authorization": "Bearer t"}
    assert _values(result, "domain") == {"a.example"}
    node = next(n for n in result["nodes"] if n["kind"] == "domain")
    assert "findings" not in node["data"]
    assert result["edges"][0]["relation"] == "hosted_on"


async def test_scamalytics_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    _answers(
        monkeypatch,
        keyed,
        {
            "scamalytics": {
                "status": "ok",
                "scamalytics_score": 80,
                "scamalytics_risk": "high",
                "scamalytics_proxy": {"is_vpn": True, "is_datacenter": False},
            }
        },
    )
    config = {"scamalytics_user": "u", "scamalytics_key": "k", "scamalytics_host": "api11"}
    result = await _run("scamalytics_ip", "ip", "198.51.100.7", config)
    assert _values(result, "tag") == {"vpn"}


# -- without a key -------------------------------------------------------------


async def test_certificates_by_certspotter(monkeypatch: pytest.MonkeyPatch) -> None:
    _answers(
        monkeypatch,
        network,
        [
            {
                "id": "1",
                "dns_names": ["example.org", "*.example.org", "www.example.org"],
                "issuer": {"friendly_name": "Let's Encrypt"},
                "not_before": "2026-01-01T00:00:00Z",
            }
        ],
    )
    result = await _run("domain_certspotter", "domain", "example.org")
    assert "www.example.org" in _values(result, "domain")


async def test_infected_machines_of_a_phone(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _answers(monkeypatch, identity, {"stealers": []})
    result = await _run("hudsonrock_phone", "phone", "+33123456789")
    assert asked
    assert not _values(result, "infection")


# -- declared ------------------------------------------------------------------


def _spec(**changes: Any) -> dict[str, Any]:
    return {
        "name": "my_source",
        "label": "My source",
        "kinds": ["domain"],
        "secrets": [{"name": "KEY"}],
        "request": {
            "url": "https://api.example/v1/{{value}}",
            "headers": {"X-Key": "{{secrets.KEY}}"},
        },
        "response": {"map": {"ip": "address.v4", "city": "geo.city"}},
        "output": {"kind": "ip", "value": "ip", "is_array": True, "array_path": "data.items"},
        "retry": {"max_retries": 2, "backoff_factor": 0},
        **changes,
    }


def _http(monkeypatch: pytest.MonkeyPatch, *answers: HttpResult) -> list[tuple[str, dict]]:
    asked: list[tuple[str, dict]] = []

    async def fake(url: str, **kwargs: Any) -> HttpResult:
        asked.append((url, kwargs))
        return answers[min(len(asked), len(answers)) - 1]

    monkeypatch.setattr(template, "fetch", fake)
    return asked


def _answer(status: int, text: str) -> HttpResult:
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    return HttpResult(
        **{
            **dict.fromkeys(HttpResult.__dataclass_fields__),
            "status_code": status,
            "text": text,
            "json_body": body,
        }
    )


@pytest.mark.parametrize(
    "request_",
    [
        {"url": "https://{{value}}/x"},
        {"url": "https://user:pass@api.example/x"},
        {"url": "file:///etc/passwd-long"},
        {"url": "https://api.example/{{secrets.OTHER}}"},
    ],
)
def test_a_node_never_chooses_where_the_request_goes(request_: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        TemplateSpec.model_validate(_spec(request=request_))


async def test_a_declared_enricher_maps_its_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {"data": {"items": [{"address": {"v4": "198.51.100.7"}, "geo": {"city": "Rennes"}}, {}]}}
    asked = _http(monkeypatch, _answer(503, ""), _answer(200, json.dumps(body)))
    item = template.enricher_of(TemplateSpec.model_validate(_spec()), {"KEY": "s3cret"})
    result = await enrichers.execute(item, kind="domain", value="a.example/../b", tlp=Tlp.GREEN)
    # Retried once, the value quoted, the key in its header.
    assert len(asked) == 2
    assert asked[1][0] == "https://api.example/v1/a.example%2F..%2Fb"
    assert asked[1][1]["headers"]["X-Key"] == "s3cret"
    node = next(n for n in result["nodes"] if n["kind"] == "ip")
    assert node["label"] == "198.51.100.7"
    assert node["data"]["city"] == "Rennes"


def test_a_missing_secret_refuses_the_scan() -> None:
    item = template.enricher_of(TemplateSpec.model_validate(_spec()), {})
    assert "KEY" in (item.missing(InvestigationSettings()) or "")


@pytest.mark.parametrize(
    ("expect", "text", "mapping", "path"),
    [
        ("xml", "<r><h><n>a.example</n></h><h><n>b.example</n></h></r>", {"v": "n"}, "h"),
        ("text", "a.example\n\nb.example\n", {"v": "line"}, "lines"),
        ("json", '["a.example", "b.example"]', {"v": "."}, ""),
    ],
)
def test_formats(expect: str, text: str, mapping: dict[str, str], path: str) -> None:
    spec = TemplateSpec.model_validate(
        _spec(
            response={"expect": expect, "map": mapping},
            output={"kind": "domain", "value": "v", "is_array": True, "array_path": path},
        )
    )
    results, total = template.read(spec, template.parse(spec, _answer(200, text)))
    assert [r["v"] for r in results] == ["a.example", "b.example"]
    assert total == 2


def test_xml_entities_are_refused() -> None:
    spec = TemplateSpec.model_validate(_spec(response={"expect": "xml", "map": {"ip": "a"}}))
    bomb = '<!DOCTYPE r [<!ENTITY a "b">]><r>&a;</r>'
    with pytest.raises(base.EnricherError):
        template.parse(spec, _answer(200, bomb))


class _Session:
    """Enough of a session for one template."""

    def __init__(self) -> None:
        self.rows: list[InvestigationTemplate] = []

    async def execute(self, _query: Any) -> Any:
        rows = self.rows
        return SimpleNamespace(
            scalar_one_or_none=lambda: rows[0].id if rows else None, scalars=lambda: rows
        )

    def add(self, row: InvestigationTemplate) -> None:
        row.id = uuid.uuid4()
        self.rows.append(row)

    async def flush(self) -> None: ...

    async def refresh(self, _row: Any) -> None: ...


async def test_a_stored_secret_does_not_follow_a_new_host() -> None:
    session, user = _Session(), SimpleNamespace(username="admin")
    spec = TemplateSpec.model_validate(_spec())

    async def save(row: Any, spec: TemplateSpec, secrets: dict[str, str]) -> Any:
        return await investigation_library.save_template(
            session, user, row, spec=spec, enabled=True, secrets=secrets
        )

    row = await save(None, spec, {"KEY": "s3cret", "UNKNOWN": "x"})
    assert investigation_library._open(row) == {"KEY": "s3cret"}
    assert "s3cret" not in json.dumps(investigation_library.describe(row), default=str)

    row = await save(row, spec, {})
    assert investigation_library._open(row) == {"KEY": "s3cret"}

    moved = TemplateSpec.model_validate(
        _spec(request={**_spec()["request"], "url": "https://elsewhere.example/{{value}}"})
    )
    assert investigation_library._open(await save(row, moved, {})) == {}


async def test_trying_a_template_masks_the_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    _http(monkeypatch, _answer(401, '{"message": "bad key s3cret"}'))
    out = await investigation_library.try_template(
        TemplateSpec.model_validate(_spec()),
        {"KEY": "s3cret"},
        None,
        kind="domain",
        value="a.example",
    )
    assert out["status"] == 401
    assert out["error"]
    assert "s3cret" not in json.dumps(out)


def test_a_flow_accepts_a_declared_enricher_only_when_given() -> None:
    item = template.enricher_of(TemplateSpec.model_validate(_spec()), {"KEY": "k"})
    steps = [{"id": "a", "parent": None, "scanner": "tpl_my_source"}]
    assert investigation_flows.check_steps("domain", steps, [item])
    with pytest.raises(ValidationFailedError):
        investigation_flows.check_steps("domain", steps)
