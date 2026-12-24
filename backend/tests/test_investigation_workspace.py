"""Enrichers, imports, flow validation and node detection. Providers are mocked."""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from app import enrichers
from app.core.errors import ValidationFailedError
from app.enrichers import identity, local, network, organisations
from app.enrichers.base import graph_from
from app.models.investigation import Investigation, InvestigationNode
from app.models.job import Tlp
from app.services import investigation_flows as flows
from app.services import investigation_import as imports
from app.services import investigations


async def _run(name: str, kind: str, value: str, tlp: Tlp = Tlp.GREEN) -> dict[str, Any]:
    enrichers.load()
    item = enrichers.get(name)
    assert item is not None
    return await enrichers.execute(item, kind=kind, value=value, tlp=tlp)


def _values(result: dict[str, Any], kind: str) -> set[str]:
    return {n["label"] for n in result["nodes"] if n["kind"] == kind}


# --- detection ------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "kind", "value"),
    [
        ("Someone@Example.org", "email", "someone@example.org"),
        ("as16276", "asn", "AS16276"),
        ("@some_one", "username", "some_one"),
        ("192.0.2.7/24", "prefix", "192.0.2.0/24"),
        ("example.org", "domain", "example.org"),
        ("192.0.2.7", "ip", "192.0.2.7"),
        ("https://example.org/a", "url", "https://example.org/a"),
    ],
)
def test_untyped_values_become_the_right_node(raw: str, kind: str, value: str) -> None:
    assert investigations.detect(raw) == (kind, value)


# --- registry and storage -------------------------------------------------


def test_every_enricher_is_described_and_bounded() -> None:
    found = enrichers.load()
    assert len(found) >= 20
    for item in found.values():
        assert item.label and item.description and item.kinds, item.name
        assert item.interaction.value in {"local", "passive", "active"}
        if item.interaction.value != "local":
            assert item.max_tlp is Tlp.AMBER, item.name


async def test_email_parts_links_domain_and_survives_storage() -> None:
    result = await _run("email_parts", "email", "someone@example.org", Tlp.RED)
    stored = graph_from(json.loads(json.dumps(result)))
    assert "example.org" in _values(result, "domain")
    assert stored.root in stored.nodes
    assert all(
        e["source"] in stored.nodes and e["target"] in stored.nodes for e in stored.edges.values()
    )


def test_registered_domain_keeps_two_level_suffixes() -> None:
    assert local.registered_domain("a.b.example.org") == "example.org"
    assert local.registered_domain("www.example.co.uk") == "example.co.uk"


# --- providers, mocked ----------------------------------------------------


async def test_asn_prefixes(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(url: str, **_: Any) -> Any:
        assert "AS64500" in url
        return {"data": {"prefixes": [{"prefix": "192.0.2.0/24"}, {"prefix": "2001:db8::/32"}]}}

    monkeypatch.setattr(network, "fetch_json", fake)
    result = await _run("asn_prefixes", "asn", "AS64500")
    assert _values(result, "prefix") == {"192.0.2.0/24", "2001:db8::/32"}


def _company(name: str, siren: str) -> dict[str, Any]:
    return {
        "nom_complet": name,
        "nom_raison_sociale": name,
        "siren": siren,
        "etat_administratif": "A",
        "siege": {"adresse": "1 RUE FICTIVE 35000 RENNES", "latitude": "48.1", "longitude": "-1.6"},
        "dirigeants": [
            {
                "type_dirigeant": "personne physique",
                "nom": "EXEMPLE",
                "prenoms": "ALEX CAMILLE",
                "qualite": "Gérant",
                "annee_de_naissance": "1980",
            }
        ],
    }


async def test_company_exact_match_gives_officers_without_birth_year(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake(url: str, **_: Any) -> Any:
        assert "q=123456789" in url  # the number inside "NAME (123456789)", not the name
        return {"results": [_company("SOCIETE FICTIVE", "123456789")]}

    monkeypatch.setattr(organisations, "fetch_json", fake)
    result = await _run("sirene_company", "organization", "SOCIETE FICTIVE (123456789)")
    assert _values(result, "person") == {"Alex Exemple"}
    assert "1980" not in json.dumps(result)


async def test_ambiguous_company_is_proposed_not_chosen(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(url: str, **_: Any) -> Any:
        return {
            "results": [_company("FICTIF NORD", "111111111"), _company("FICTIF SUD", "222222222")]
        }

    monkeypatch.setattr(organisations, "fetch_json", fake)
    result = await _run("sirene_company", "organization", "FICTIF")
    assert {e["relation"] for e in result["edges"]} == {"possible_match"}
    assert not _values(result, "person")


async def test_provider_failure_is_an_enricher_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(url: str, **_: Any) -> Any:
        raise enrichers.EnricherError("provider answered 503")

    monkeypatch.setattr(identity, "fetch_json", fake)
    with pytest.raises(enrichers.EnricherError):
        await _run("hudsonrock_domain", "domain", "example.org")


# --- import ---------------------------------------------------------------


async def _preview(
    monkeypatch: pytest.MonkeyPatch, file_format: str, content: str
) -> dict[str, Any]:
    async def index(*_: Any) -> dict[tuple[str, str], Any]:
        return {("domain", "example.org"): object()}

    monkeypatch.setattr(imports, "_index", index)
    return await imports.preview(
        None,
        Investigation(id=uuid.uuid4()),
        file_format=file_format,
        content=content,  # type: ignore[arg-type]
    )


async def test_text_import_detects_kinds_and_known_nodes(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await _preview(monkeypatch, "txt", "# list\nexample.org\n\n192.0.2.1\na@example.org\n")
    assert [(e["kind"], e["exists"]) for e in out["entities"]] == [
        ("domain", True),
        ("ip", False),
        ("email", False),
    ]


async def test_csv_import_reads_kind_and_note(monkeypatch: pytest.MonkeyPatch) -> None:
    out = await _preview(monkeypatch, "csv", "value;kind;note\nAlex Exemple;person;seen twice\n")
    entity = out["entities"][0]
    assert (entity["kind"], entity["value"], entity["note"]) == (
        "person",
        "Alex Exemple",
        "seen twice",
    )


async def test_json_import_keeps_relations_and_drops_bad_positions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = (
        '{"nodes":[{"id":"a","kind":"domain","value":"example.org","x":NaN,"y":4},'
        '{"id":"b","kind":"ip","value":"192.0.2.1","props":{"n":3}}],'
        '"edges":[{"source":"a","target":"b","relation":"resolves_to"}]}'
    )
    out = await _preview(monkeypatch, "json", body)
    assert out["entities"][0]["x"] is None and out["entities"][0]["y"] == 4
    assert out["entities"][1]["props"] == {"n": "3"}
    assert out["relations"] == [{"source": "a", "target": "b", "relation": "resolves_to"}]


@pytest.mark.parametrize("content", ["{", '{"a":1}', "[]", "[" * 100_000])
async def test_unusable_json_is_refused(monkeypatch: pytest.MonkeyPatch, content: str) -> None:
    with pytest.raises(ValidationFailedError):
        await _preview(monkeypatch, "json", content)


# --- flows ----------------------------------------------------------------


def test_flow_steps_form_a_tree_that_accepts_its_input() -> None:
    steps = flows.check_steps(
        "domain",
        [
            {"id": "1", "scanner": "dns", "parent": None},
            {"id": "2", "scanner": "ip_network", "parent": "1"},
        ],
    )
    assert [s["parent"] for s in steps] == [None, "1"]


@pytest.mark.parametrize(
    "steps",
    [
        [],
        [{"id": "1", "scanner": "nope", "parent": None}],
        [
            {"id": "1", "scanner": "dns", "parent": "2"},
            {"id": "2", "scanner": "dns", "parent": "1"},
        ],
        [{"id": "1", "scanner": "dns"}, {"id": "1", "scanner": "rdap"}],
        [{"id": "1", "scanner": "email_parts", "parent": None}],
    ],
)
def test_broken_flows_are_refused(steps: list[dict[str, Any]]) -> None:
    with pytest.raises(ValidationFailedError):
        flows.check_steps("domain", steps)


def test_flow_catalogue_never_offers_a_verdict_only_source() -> None:
    names = {item["name"] for item in flows.catalogue()}
    assert {"dns", "ip_network"} <= names
    assert not names & {"ai_assessment", "llm_synthesizer"}


def test_worker_task_depends_on_the_scanner_family() -> None:
    job, scan = uuid.uuid4(), uuid.uuid4()
    assert investigations.task_of(SimpleNamespace(job_id=job, id=scan)) == ("run_job", str(job))  # type: ignore[arg-type]
    assert investigations.task_of(SimpleNamespace(job_id=None, id=scan)) == (  # type: ignore[arg-type]
        "run_enricher",
        str(scan),
    )


def test_an_as_found_by_a_scan_is_scanned_by_number() -> None:
    node = InvestigationNode(kind="asn", value="AS64500 EXAMPLE")
    assert investigations.scan_value(node) == "AS64500"
