"""Xeno-Score engine: Noisy-OR, time decay, confidence, vetoes and the explanation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from app.models.job import PluginKind, ReportStatus
from app.services.settings_sections import ScoreListEntry, XenoScoreSettings
from app.services.xeno_score import compute, for_export, for_results, parse_timestamp

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _report(
    name: str,
    verdict: str | None,
    *,
    status: ReportStatus = ReportStatus.SUCCESS,
    kind: PluginKind = PluginKind.ANALYZER,
    age_days: float | None = None,
    extra: dict[str, Any] | None = None,
    summary_extra: dict[str, Any] | None = None,
    from_cache: bool = False,
) -> Any:
    summary: dict[str, Any] = {"verdict": verdict} if verdict else {}
    if summary_extra:
        summary.update(summary_extra)
    if extra:
        summary["extra"] = extra
    finished = NOW - timedelta(days=age_days) if age_days is not None else None
    return SimpleNamespace(
        plugin_name=name,
        plugin_type=kind,
        status=status,
        summary_data=summary,
        finished_at=finished,
        created_at=finished,
        from_cache=from_cache,
    )


def test_a_single_malicious_source_scores_its_reliability() -> None:
    result = compute([_report("virustotal", "malicious")], now=NOW)
    assert result.malicious_score == 90
    assert result.score == 90
    assert result.band == "malicious"


def test_noisy_or_accumulates_instead_of_averaging() -> None:
    result = compute(
        [_report("virustotal", "malicious"), _report("abuseipdb", "malicious")], now=NOW
    )
    # 1 - (1 - 0.9) * (1 - 0.7)
    assert result.malicious_score == 97


def test_a_clean_source_does_not_dilute_a_malicious_one() -> None:
    result = compute([_report("virustotal", "malicious"), _report("abuseipdb", "clean")], now=NOW)
    assert result.malicious_score == 90


def test_suspicious_uses_its_strength() -> None:
    result = compute([_report("virustotal", "suspicious")], now=NOW)
    assert result.malicious_score == 45


def test_unknown_and_failed_sources_are_left_out_not_counted_as_zero() -> None:
    result = compute(
        [
            _report("virustotal", "malicious"),
            _report("otx", "unknown"),
            _report("greynoise", "clean", status=ReportStatus.FAILED),
        ],
        now=NOW,
    )
    assert result.malicious_score == 90
    assert result.sources_scored == 1
    assert result.sources_considered == 3
    assert result.unscored == ["greynoise", "otx"]


def test_no_definite_verdict_gives_no_score() -> None:
    result = compute([_report("otx", "unknown")], now=NOW)
    assert result.malicious_score is None
    assert result.band == "unknown"
    assert compute([], now=NOW).malicious_score is None


def test_non_analyzer_reports_are_ignored() -> None:
    result = compute(
        [
            _report("virustotal", "clean"),
            _report("opencti", "malicious", kind=PluginKind.CONNECTOR),
        ],
        now=NOW,
    )
    assert result.malicious_score == 0
    assert result.sources_considered == 1


def test_an_unlisted_analyzer_uses_the_default_reliability() -> None:
    assert compute([_report("urlscan", "malicious")], now=NOW).malicious_score == 40


def test_reliability_can_differ_per_observable_type() -> None:
    cfg = XenoScoreSettings(reliability_by_type={"ip": {"virustotal": 50}})
    assert compute([_report("virustotal", "malicious")], cfg, observable_type="ip").score == 50
    assert compute([_report("virustotal", "malicious")], cfg, observable_type="domain").score == 90


def test_time_decay_halves_the_weight_at_the_half_life() -> None:
    # IP half-life is 30 days: 0.9 * 0.5.
    result = compute(
        [_report("virustotal", "malicious", age_days=30)], observable_type="ip", now=NOW
    )
    assert result.malicious_score == 45
    source = result.explanation.sources[0]  # type: ignore[union-attr]
    assert source.initial_weight == pytest.approx(0.9)
    assert source.decay_factor == pytest.approx(0.5)
    assert source.final_weight == pytest.approx(0.45)
    assert source.observed_from == "report:analysis"


def test_a_domain_decays_slower_than_an_ip() -> None:
    reports = [_report("virustotal", "malicious", age_days=30)]
    ip = compute(reports, observable_type="ip", now=NOW).malicious_score
    domain = compute(reports, observable_type="domain", now=NOW).malicious_score
    assert ip is not None and domain is not None and domain > ip


def test_a_hash_never_decays() -> None:
    result = compute(
        [_report("virustotal", "malicious", age_days=3650)], observable_type="hash", now=NOW
    )
    assert result.malicious_score == 90
    assert result.explanation.sources[0].decay_factor == 1.0  # type: ignore[union-attr]


def test_the_provider_last_seen_date_wins_over_the_report_date() -> None:
    seen = (NOW - timedelta(days=60)).isoformat()
    report = _report("virustotal", "malicious", age_days=0, extra={"last_seen": seen})
    result = compute([report], observable_type="ip", now=NOW)
    source = result.explanation.sources[0]  # type: ignore[union-attr]
    assert source.observed_from == "provider:last_seen"
    assert source.age_days == pytest.approx(60)
    assert result.malicious_score == 22  # 0.9 * 0.25 = 0.225


def test_a_cached_result_is_aged_from_its_original_run() -> None:
    report = _report("virustotal", "malicious", age_days=30, from_cache=True)
    result = compute([report], observable_type="ip", now=NOW)
    assert result.malicious_score == 45
    assert result.explanation.sources[0].observed_from == "report:cached result"  # type: ignore[union-attr]


def test_a_source_without_any_date_is_not_decayed() -> None:
    assert compute([_report("virustotal", "malicious")], observable_type="ip", now=NOW).score == 90


def test_a_custom_half_life_applies() -> None:
    cfg = XenoScoreSettings(half_life_days={"ip": 10})
    result = compute(
        [_report("virustotal", "malicious", age_days=10)], cfg, observable_type="ip", now=NOW
    )
    assert result.malicious_score == 45


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-05-01T00:00:00Z", datetime(2026, 5, 1, tzinfo=UTC)),
        ("2026-05-01", datetime(2026, 5, 1, tzinfo=UTC)),
        (1_777_593_600, datetime.fromtimestamp(1_777_593_600, UTC)),
        (1_777_593_600_000, datetime.fromtimestamp(1_777_593_600, UTC)),
        ("garbage", None),
        ("", None),
        (None, None),
        (True, None),
    ],
)
def test_parse_timestamp(value: Any, expected: datetime | None) -> None:
    assert parse_timestamp(value) == expected


def test_confidence_is_the_share_of_expected_reliability_that_answered() -> None:
    result = compute(
        [
            _report("virustotal", "malicious"),
            _report("abuseipdb", "clean", status=ReportStatus.FAILED),
        ],
        now=NOW,
    )
    # 0.9 answered of 1.6 expected.
    assert result.confidence_score == 56
    assert result.explanation.confidence.not_answered == ["abuseipdb"]  # type: ignore[union-attr]


def test_confidence_is_full_when_everything_answered_and_skipped_is_not_expected() -> None:
    result = compute(
        [
            _report("virustotal", "clean"),
            _report("abuseipdb", "clean"),
            _report("shodan", None, status=ReportStatus.SKIPPED),
        ],
        now=NOW,
    )
    assert result.confidence_score == 100


def test_zero_reliability_excludes_the_analyzer_from_score_and_confidence() -> None:
    cfg = XenoScoreSettings(reliability={"noisy": 0})
    result = compute([_report("noisy", "malicious"), _report("quiet", "clean")], cfg, now=NOW)
    assert result.malicious_score == 0
    assert result.excluded == ["noisy"]
    assert result.confidence_score == 100


def test_contributions_add_up_to_the_raw_score() -> None:
    result = compute(
        [
            _report("virustotal", "malicious"),
            _report("abuseipdb", "suspicious"),
            _report("urlscan", "malicious"),
        ],
        now=NOW,
    )
    assert sum(item.points for item in result.contributions) == pytest.approx(
        result.raw_malicious_score, abs=0.5
    )


def test_the_allowlist_forces_zero_without_changing_the_inputs() -> None:
    cfg = XenoScoreSettings(allowlist=[ScoreListEntry(value="google.com", match="subdomains")])
    result = compute(
        [_report("virustotal", "malicious")],
        cfg,
        observable="mail.Google.com",
        observable_type="domain",
        now=NOW,
    )
    assert result.malicious_score == 0
    assert result.raw_malicious_score == 90
    assert result.band == "clean"
    assert result.explanation.vetoes[0].kind == "allowlist"  # type: ignore[union-attr]


def test_an_exact_entry_does_not_cover_subdomains() -> None:
    cfg = XenoScoreSettings(allowlist=[ScoreListEntry(value="google.com")])
    result = compute(
        [_report("virustotal", "malicious")],
        cfg,
        observable="evil.google.com",
        observable_type="domain",
        now=NOW,
    )
    assert result.malicious_score == 90
    assert result.explanation.vetoes == []  # type: ignore[union-attr]


def test_a_url_is_matched_through_its_host() -> None:
    cfg = XenoScoreSettings(allowlist=[ScoreListEntry(value="example.org", match="subdomains")])
    result = compute(
        [_report("virustotal", "malicious")],
        cfg,
        observable="https://www.example.org/path?q=1",
        observable_type="url",
        now=NOW,
    )
    assert result.malicious_score == 0


def test_the_hard_list_forces_100_and_beats_the_allowlist() -> None:
    cfg = XenoScoreSettings(
        allowlist=[ScoreListEntry(value="198.51.100.7")],
        hardlist=[ScoreListEntry(value="198.51.100.7", label="CERT")],
    )
    result = compute(
        [_report("virustotal", "clean")],
        cfg,
        observable="198.51.100.7",
        observable_type="ip",
        now=NOW,
    )
    assert result.malicious_score == 100
    assert result.band == "malicious"
    vetoes = {veto.kind: veto for veto in result.explanation.vetoes}  # type: ignore[union-attr]
    assert vetoes["hard_block"].applied is True
    assert vetoes["allowlist"].applied is False


def test_a_veto_bypasses_the_minimum_source_count() -> None:
    cfg = XenoScoreSettings(min_sources=3, hardlist=[ScoreListEntry(value="198.51.100.7")])
    result = compute([], cfg, observable="198.51.100.7", observable_type="ip", now=NOW)
    assert result.malicious_score == 100
    assert result.band == "malicious"


def test_a_refexposer_override_forces_zero_and_can_be_switched_off() -> None:
    reports = [
        _report("virustotal", "malicious"),
        _report("refexposer", "clean", extra={"whitelisted": True}),
    ]
    assert compute(reports, now=NOW).malicious_score == 0
    off = compute(reports, XenoScoreSettings(apply_refexposer_veto=False), now=NOW)
    assert off.malicious_score == 90
    assert off.explanation.vetoes[0].applied is False  # type: ignore[union-attr]


def test_the_explanation_names_the_formula_sources_and_verdict_note() -> None:
    result = compute(
        [_report("virustotal", "malicious", age_days=30)],
        observable="1.2.3.4",
        observable_type="ip",
        now=NOW,
    )
    explanation = result.explanation
    assert explanation is not None
    assert "1 - product" in explanation.formula
    assert explanation.parameters["observable_type"] == "ip"
    text = "\n".join(explanation.audit_trail)
    assert "virustotal" in text
    assert "Noisy-OR" in text
    assert "Confidence" in text
    assert "never change it" in explanation.verdict_note


def test_the_score_is_serialised_with_both_dimensions() -> None:
    data = compute([_report("virustotal", "malicious")], now=NOW).model_dump(mode="json")
    assert data["scale"] == 100
    assert data["band"] == "malicious"
    assert data["thresholds"] == {"suspicious_from": 25, "malicious_from": 60}
    assert data["malicious_score"] == data["score"] == 90
    assert data["confidence_score"] == 56 or data["confidence_score"] == 100


def test_disabled_score_is_not_computed_or_shown() -> None:
    cfg = XenoScoreSettings(enabled=False)
    job = SimpleNamespace(
        reports=[_report("virustotal", "malicious")],
        observable_value="1.2.3.4",
        observable_type="ip",
    )
    assert compute(job.reports, cfg).malicious_score is None
    assert for_results(job, cfg) is None
    assert for_export(job, cfg) is None


def test_visibility_is_per_surface() -> None:
    job = SimpleNamespace(
        reports=[_report("virustotal", "malicious")],
        observable_value="1.2.3.4",
        observable_type="ip",
    )
    hidden = XenoScoreSettings(show_in_results=False)
    assert for_results(job, hidden) is None
    assert for_export(job, hidden) is not None
    no_export = XenoScoreSettings(show_in_exports=False)
    assert for_results(job, no_export) is not None
    assert for_export(job, no_export) is None
