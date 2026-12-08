"""Compiled IOCs and their STIX form, on synthetic jobs only."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app.models.job import ObservableType, PluginKind, ReportStatus, Tlp, Verdict
from app.services import ioc, ioc_stix
from app.services.settings_sections import XenoScoreSettings

NOW = datetime(2026, 1, 10, 12, 0, tzinfo=UTC)
OFF = XenoScoreSettings(enabled=False)
SHA256 = "a" * 64


def _report(
    value: str,
    kind: ObservableType,
    plugin: str = "virustotal",
    verdict: str = "malicious",
    raw: dict | None = None,
    summary: dict | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        plugin_name=plugin,
        plugin_type=PluginKind.ANALYZER,
        status=ReportStatus.SUCCESS,
        observable_value=value,
        observable_type=kind,
        summary_data={"verdict": verdict, **(summary or {})},
        raw_output=raw,
    )


def _job(
    value: str,
    kind: ObservableType = ObservableType.IP,
    verdict: Verdict = Verdict.MALICIOUS,
    tlp: Tlp = Tlp.GREEN,
    reports: list | None = None,
    when: datetime = NOW,
    tags: list[str] | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid.uuid4(),
        observable_value=value,
        observable_type=kind,
        parent_job_id=None,
        pivot_name=None,
        reports=reports if reports is not None else [_report(value, kind)],
        verdict=verdict,
        tlp=tlp,
        tags=tags or [],
        created_at=when,
    )


def _collect(jobs: list, **options: object) -> list[ioc.Indicator]:
    return ioc.collect(jobs, OFF, **options)  # type: ignore[arg-type]


def test_a_malicious_observable_is_an_indicator_with_its_sources() -> None:
    found = _collect([_job("93.184.216.9", tags=["botnet"])])
    assert [(i.kind, i.value, i.verdict, i.origin) for i in found] == [
        ("ip", "93.184.216.9", Verdict.MALICIOUS, "observable")
    ]
    assert found[0].sources == {"virustotal"}
    assert found[0].tags == {"botnet"}


def test_clean_and_unknown_observables_are_not_indicators() -> None:
    jobs = [
        _job("93.184.216.1", verdict=Verdict.CLEAN),
        _job("93.184.216.2", verdict=Verdict.UNKNOWN),
    ]
    assert _collect(jobs) == []


def test_a_job_at_tlp_red_is_never_exported() -> None:
    assert _collect([_job("93.184.216.9", tlp=Tlp.RED)]) == []


def test_internal_and_malformed_values_are_dropped() -> None:
    jobs = [
        _job("10.0.0.5"),
        _job("not-an-ip"),
        _job("host.internal", ObservableType.DOMAIN),
    ]
    assert _collect(jobs) == []


def test_the_same_value_seen_twice_is_merged() -> None:
    first = _job("93.184.216.9", verdict=Verdict.SUSPICIOUS, when=NOW - timedelta(days=2))
    second = _job("93.184.216.9", verdict=Verdict.MALICIOUS, when=NOW)
    found = _collect([first, second])
    assert len(found) == 1
    assert found[0].verdict is Verdict.MALICIOUS
    assert found[0].first_seen == NOW - timedelta(days=2)
    assert found[0].last_seen == NOW
    assert found[0].job_ids == {str(first.id), str(second.id)}


def test_the_minimum_verdict_and_the_types_filter_the_set() -> None:
    jobs = [
        _job("93.184.216.9", verdict=Verdict.SUSPICIOUS),
        _job("evil-sample.net", ObservableType.DOMAIN),
    ]
    only_bad = _collect(jobs, min_verdict=Verdict.MALICIOUS)
    assert [i.value for i in only_bad] == ["evil-sample.net"]
    only_ip = _collect(jobs, kinds=frozenset({"ip"}))
    assert [i.kind for i in only_ip] == ["ip"]


def test_a_hash_is_lowercased_and_typed_by_its_length() -> None:
    found = _collect([_job(SHA256.upper(), ObservableType.HASH)])
    assert found[0].value == SHA256
    assert ioc.hash_algorithm(SHA256) == "SHA-256"
    assert ioc.hash_algorithm("b" * 32) == "MD5"
    assert ioc.hash_algorithm("c" * 40) == "SHA-1"
    assert ioc.normalise("hash", "xyz") is None


def test_a_url_with_unsafe_characters_is_refused() -> None:
    assert ioc.normalise("url", "http://evil-sample.net/a?b=1") == "http://evil-sample.net/a?b=1"
    assert ioc.normalise("url", "http://evil-sample.net/a'b") is None
    assert ioc.normalise("url", "javascript:alert(1)") is None
    assert ioc.normalise("url", "http://evil-sample.net/a b") is None


def test_a_high_score_makes_an_indicator_without_a_verdict(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ioc.xeno_score, "compute", lambda *a, **k: SimpleNamespace(score=72))
    settings = XenoScoreSettings(enabled=True)
    job = _job("93.184.216.9", verdict=Verdict.UNKNOWN)
    found = ioc.collect([job], settings, min_score=60)
    assert [(i.origin, i.score, i.sources) for i in found] == [("score", 72, {"xeno-score"})]
    assert found[0].verdict is Verdict.MALICIOUS
    assert ioc.collect([job], settings, min_score=80) == []
    assert ioc.collect([job], settings, min_score=60, include_score=False) == []


def test_resolved_addresses_inherit_the_verdict_of_the_analyzer() -> None:
    report = _report(
        "evil-sample.net",
        ObservableType.DOMAIN,
        plugin="dns",
        raw={"records": {"A": ["151.101.1.1"], "NS": ["ns1.example.net"]}},
    )
    job = _job("evil-sample.net", ObservableType.DOMAIN, reports=[report])
    found = {(i.kind, i.value): i for i in _collect([job])}
    assert set(found) == {("domain", "evil-sample.net"), ("ip", "151.101.1.1")}
    related = found[("ip", "151.101.1.1")]
    assert related.origin == "related"
    assert related.sources == {"dns"}
    assert related.verdict is Verdict.MALICIOUS
    assert _collect([job], include_related=False)[0].value == "evil-sample.net"


def test_a_clean_analyzer_does_not_taint_what_it_reports() -> None:
    report = _report(
        "evil-sample.net",
        ObservableType.DOMAIN,
        plugin="dns",
        verdict="clean",
        raw={"records": {"A": ["151.101.1.1"]}},
    )
    job = _job("evil-sample.net", ObservableType.DOMAIN, verdict=Verdict.UNKNOWN, reports=[report])
    assert _collect([job]) == []


def test_the_newest_indicator_comes_first() -> None:
    old = _job("93.184.216.1", when=NOW - timedelta(days=3))
    new = _job("93.184.216.2", when=NOW)
    assert [i.value for i in _collect([old, new])] == ["93.184.216.2", "93.184.216.1"]


def test_stix_patterns_are_typed_and_escaped() -> None:
    assert ioc_stix.pattern("ip", "93.184.216.9") == "[ipv4-addr:value = '93.184.216.9']"
    assert ioc_stix.pattern("ip", "2606:4700::1111") == "[ipv6-addr:value = '2606:4700::1111']"
    assert ioc_stix.pattern("domain", "evil-sample.net") == (
        "[domain-name:value = 'evil-sample.net']"
    )
    assert ioc_stix.pattern("hash", SHA256) == f"[file:hashes.'SHA-256' = '{SHA256}']"
    assert ioc_stix.escape("a'b\\c") == "a\\'b\\\\c"
    with pytest.raises(ValueError):
        ioc_stix.pattern("email", "a@b.example")


def test_a_stix_indicator_has_a_stable_id_and_valid_timestamps() -> None:
    indicator = _collect([_job("93.184.216.9")])[0]
    first = ioc_stix.to_stix(indicator)
    again = ioc_stix.to_stix(indicator)
    assert first["id"] == again["id"]
    assert first["id"].startswith("indicator--")
    assert first["created"] == "2026-01-10T12:00:00.000Z"
    assert first["indicator_types"] == ["malicious-activity"]
    assert first["pattern_type"] == "stix"
    assert first["created_by_ref"] == ioc_stix.IDENTITY_ID
    assert first["x_xenoproxy_sources"] == ["virustotal"]
    other = _collect([_job("93.184.216.10")])[0]
    assert ioc_stix.to_stix(other)["id"] != first["id"]


def test_a_bundle_carries_the_identity_once() -> None:
    found = _collect([_job("93.184.216.9"), _job("evil-sample.net", ObservableType.DOMAIN)])
    built = ioc_stix.bundle(ioc_stix.objects(found))
    assert built["type"] == "bundle"
    kinds = [item["type"] for item in built["objects"]]
    assert kinds.count("identity") == 1
    assert kinds.count("indicator") == 2
    assert [item["type"] for item in ioc_stix.objects(found, with_identity=False)] == [
        "indicator",
        "indicator",
    ]
