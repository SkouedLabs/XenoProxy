"""Investigations (experimental): scanner tagging, node normalisation, scan ingestion."""

from __future__ import annotations

import pytest

from app.core.errors import ValidationFailedError
from app.models.job import (
    Job,
    ObservableType,
    PluginKind,
    PluginReport,
    ReportStatus,
)
from app.plugins.base.registry import iter_plugins
from app.services import investigation_graph as graph
from app.services import investigation_scanners as scanners
from app.services.investigation_scanners import Interaction, Role
from app.services.investigations import normalise_node
from app.services.settings_sections import SECTIONS, InvestigationSettings


def test_section_is_off_by_default() -> None:
    assert SECTIONS["investigations"] is InvestigationSettings
    cfg = InvestigationSettings()
    assert cfg.enabled is False
    assert cfg.active_scans is False


def test_every_plugin_is_classified_with_a_reason_when_excluded() -> None:
    for kind in PluginKind:
        for cls in iter_plugins(kind):
            tagged = scanners.tag(cls)
            if tagged.role is Role.SCANNER:
                assert tagged.interaction is not None, cls.name
            else:
                assert tagged.interaction is None and tagged.reason, cls.name


def test_connectors_and_pivots_are_not_scanners() -> None:
    for cls in iter_plugins(PluginKind.CONNECTOR):
        assert scanners.role_of(cls) is Role.CONNECTOR
    for cls in iter_plugins(PluginKind.PIVOT):
        assert scanners.role_of(cls) is Role.PIVOT


def test_known_interactions() -> None:
    by_name = {cls.name: cls for cls in iter_plugins(PluginKind.ANALYZER)}
    assert scanners.base_interaction(by_name["screenshot"]) is Interaction.ACTIVE
    assert scanners.base_interaction(by_name["dns"]) is Interaction.PASSIVE
    assert scanners.base_interaction(by_name["phone_info"]) is Interaction.LOCAL
    assert scanners.base_interaction(by_name["crypto_taint"]) is Interaction.LOCAL


def test_submission_option_makes_a_scanner_active() -> None:
    urlscan = next(c for c in iter_plugins(PluginKind.ANALYZER) if c.name == "urlscan")
    assert scanners.interaction_of(urlscan, {}) is Interaction.PASSIVE
    assert scanners.interaction_of(urlscan, {"submit_new_scan": True}) is Interaction.ACTIVE
    assert scanners.tag(urlscan).conditional is True
    assert scanners.runtime_overrides("urlscan", active=False) == {
        "urlscan": {"submit_new_scan": False}
    }
    assert scanners.runtime_overrides("urlscan", active=True) == {}
    assert scanners.runtime_overrides("dns", active=False) == {}


def test_toggles_refuse_with_a_reason() -> None:
    assert scanners.allowed(Interaction.ACTIVE, passive=True, active=False)
    assert scanners.allowed(Interaction.PASSIVE, passive=False, active=True)
    assert scanners.allowed(Interaction.LOCAL, passive=False, active=False) is None
    assert scanners.allowed(Interaction.ACTIVE, passive=False, active=True) is None


def test_node_values_are_classified_and_deduplicated_by_key() -> None:
    assert normalise_node("Example.COM.", None)[0] == "domain"
    kind, _, key = normalise_node("8.8.8.8", None)
    assert (kind, key) == ("ip", "8.8.8.8")
    assert normalise_node("Example.com", None)[2] == normalise_node("example.com.", None)[2]
    assert normalise_node("Alice", "person") == ("person", "Alice", "alice")
    with pytest.raises(ValidationFailedError):
        normalise_node("  ", None)
    with pytest.raises(ValidationFailedError):
        normalise_node("x", "Not A Kind")


def _job(value: str, kind: ObservableType, reports: list[PluginReport]) -> Job:
    job = Job(observable_value=value, observable_type=kind)
    job.reports = reports
    return job


def _report(name: str, summary: dict, raw: dict) -> PluginReport:
    return PluginReport(
        plugin_name=name,
        plugin_type=PluginKind.ANALYZER,
        status=ReportStatus.SUCCESS,
        observable_value="example.com",
        observable_type=ObservableType.DOMAIN,
        summary_data=summary,
        raw_output=raw,
    )


def test_dns_scan_becomes_resolves_to_and_mail_relations() -> None:
    raw = {
        "hostname": "example.com",
        "records": {
            "A": ["93.184.216.34"],
            "NS": ["ns1.example.net."],
            "MX": ["10 mail.example.com."],
        },
    }
    job = _job("example.com", ObservableType.DOMAIN, [_report("dns", {}, raw)])
    extracted = graph.extract(job)
    relations = {(e["relation"], e["target"]) for e in extracted.edges.values()}
    assert ("resolves_to", "ip:93.184.216.34") in relations
    assert ("nameserver", "domain:ns1.example.net") in relations
    assert any(rel == "mail_server" for rel, _ in relations)
    assert extracted.root == "domain:example.com"


def test_failed_scan_extracts_only_the_root() -> None:
    report = _report("dns", {}, {})
    report.status = ReportStatus.FAILED
    extracted = graph.extract(_job("example.com", ObservableType.DOMAIN, [report]))
    assert list(extracted.nodes) == ["domain:example.com"]
    assert not extracted.edges
