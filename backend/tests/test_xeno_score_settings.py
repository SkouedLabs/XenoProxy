"""Xeno-Score settings: weights, points, bands, coverage and visibility."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.models.job import PluginKind, ReportStatus
from app.services.settings_sections import SECTIONS, XenoScoreSettings
from app.services.xeno_score import band_for, compute, for_export, for_results


def _report(name: str, verdict: str | None, *, status: ReportStatus = ReportStatus.SUCCESS) -> Any:
    summary = {"verdict": verdict} if verdict else {}
    return SimpleNamespace(
        plugin_name=name, plugin_type=PluginKind.ANALYZER, status=status, summary_data=summary
    )


def test_section_is_registered_with_the_historical_defaults() -> None:
    cfg = SECTIONS["xeno_score"]()
    assert isinstance(cfg, XenoScoreSettings)
    assert cfg.weights == {"virustotal": 40.0, "abuseipdb": 20.0}
    assert (cfg.points_clean, cfg.points_suspicious, cfg.points_malicious) == (0, 50, 100)
    assert cfg.default_weight == 10.0


def test_custom_weight_changes_the_score() -> None:
    cfg = XenoScoreSettings(weights={"virustotal": 10, "abuseipdb": 30})
    result = compute([_report("virustotal", "malicious"), _report("abuseipdb", "clean")], cfg)
    assert result.score == 25


def test_weight_names_are_normalised_and_looked_up_case_insensitively() -> None:
    cfg = XenoScoreSettings(weights={" VirusTotal ": 90})
    assert "virustotal" in cfg.weights
    result = compute([_report("VirusTotal", "malicious"), _report("x", "clean")], cfg)
    assert result.score == 90


def test_zero_weight_excludes_the_analyzer() -> None:
    cfg = XenoScoreSettings(weights={"noisy": 0})
    result = compute([_report("noisy", "malicious"), _report("quiet", "clean")], cfg)
    assert result.score == 0
    assert result.as_dict()["excluded"] == ["noisy"]


def test_everything_excluded_gives_no_score() -> None:
    cfg = XenoScoreSettings(default_weight=0, weights={})
    result = compute([_report("a", "malicious")], cfg)
    assert result.score is None
    assert result.band == "unknown"


def test_custom_points() -> None:
    cfg = XenoScoreSettings(points_clean=5, points_suspicious=40, points_malicious=90)
    assert compute([_report("a", "suspicious")], cfg).score == 40
    assert compute([_report("a", "malicious")], cfg).score == 90


@pytest.mark.parametrize(
    ("score", "band"),
    [(0, "clean"), (24, "clean"), (25, "suspicious"), (59, "suspicious"), (60, "malicious")],
)
def test_bands_follow_the_thresholds(score: int, band: str) -> None:
    assert band_for(score, 3, XenoScoreSettings()) == band


def test_band_is_unknown_below_the_minimum_coverage() -> None:
    cfg = XenoScoreSettings(min_sources=2)
    assert compute([_report("a", "malicious")], cfg).band == "unknown"
    assert compute([_report("a", "malicious"), _report("b", "malicious")], cfg).band == "malicious"


def test_custom_thresholds() -> None:
    cfg = XenoScoreSettings(suspicious_from=10, malicious_from=30)
    assert compute([_report("a", "suspicious")], cfg).band == "malicious"


def test_disabled_score_is_not_computed_or_shown() -> None:
    cfg = XenoScoreSettings(enabled=False)
    assert compute([_report("a", "malicious")], cfg).score is None
    assert for_results([_report("a", "malicious")], cfg) is None
    assert for_export([_report("a", "malicious")], cfg) is None


def test_visibility_is_per_surface() -> None:
    reports = [_report("a", "malicious")]
    cfg = XenoScoreSettings(show_in_results=False)
    assert for_results(reports, cfg) is None
    assert for_export(reports, cfg) is not None
    cfg = XenoScoreSettings(show_in_exports=False)
    assert for_results(reports, cfg) is not None
    assert for_export(reports, cfg) is None


def test_as_dict_carries_scale_band_and_thresholds() -> None:
    data = compute([_report("a", "malicious")]).as_dict()
    assert data["scale"] == 100
    assert data["band"] == "malicious"
    assert data["thresholds"] == {"suspicious_from": 25, "malicious_from": 60}


@pytest.mark.parametrize(
    "values",
    [
        {"points_clean": 60, "points_suspicious": 50},
        {"suspicious_from": 70, "malicious_from": 60},
        {"weights": {"bad name!": 5}},
        {"weights": {"ok": 101}},
        {"weights": {"ok": -1}},
        {"min_sources": 0},
        {"default_weight": 101},
    ],
)
def test_invalid_settings_are_rejected(values: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        XenoScoreSettings(**values)
