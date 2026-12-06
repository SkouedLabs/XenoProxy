"""Xeno-Score settings: reliabilities, strengths, half-lives, bands, lists and validation."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.models.job import PluginKind, ReportStatus
from app.services.settings_sections import SECTIONS, ScoreListEntry, XenoScoreSettings
from app.services.xeno_score import band_for, compute


def _report(name: str, verdict: str) -> Any:
    return SimpleNamespace(
        plugin_name=name,
        plugin_type=PluginKind.ANALYZER,
        status=ReportStatus.SUCCESS,
        summary_data={"verdict": verdict},
        finished_at=None,
        created_at=None,
        from_cache=False,
    )


def test_section_is_registered_with_the_defaults() -> None:
    cfg = SECTIONS["xeno_score"]()
    assert isinstance(cfg, XenoScoreSettings)
    assert cfg.reliability == {"virustotal": 90.0, "abuseipdb": 70.0}
    assert (cfg.strength_suspicious, cfg.strength_malicious) == (50, 100)
    assert cfg.half_life_days["hash"] is None
    assert cfg.half_life_days["ip"] < cfg.half_life_days["domain"]  # type: ignore[operator]


def test_legacy_stored_keys_are_ignored() -> None:
    cfg = XenoScoreSettings(**{"weights": {"virustotal": 40}, "points_malicious": 80})
    assert cfg.reliability["virustotal"] == 90.0


def test_reliability_names_are_normalised_and_looked_up_case_insensitively() -> None:
    cfg = XenoScoreSettings(reliability={" VirusTotal ": 50})
    assert cfg.reliability == {"virustotal": 50.0}
    assert compute([_report("VirusTotal", "malicious")], cfg).malicious_score == 50


def test_custom_strengths() -> None:
    cfg = XenoScoreSettings(strength_suspicious=20, strength_malicious=80, default_reliability=100)
    assert compute([_report("a", "suspicious")], cfg).malicious_score == 20
    assert compute([_report("a", "malicious")], cfg).malicious_score == 80


@pytest.mark.parametrize(
    ("score", "band"),
    [(0, "clean"), (24, "clean"), (25, "suspicious"), (59, "suspicious"), (60, "malicious")],
)
def test_bands_follow_the_thresholds(score: int, band: str) -> None:
    assert band_for(score, 3, XenoScoreSettings()) == band


def test_band_is_unknown_below_the_minimum_coverage() -> None:
    cfg = XenoScoreSettings(min_sources=2, default_reliability=100)
    assert compute([_report("a", "malicious")], cfg).band == "unknown"
    assert compute([_report("a", "malicious"), _report("b", "malicious")], cfg).band == "malicious"


def test_custom_thresholds() -> None:
    cfg = XenoScoreSettings(suspicious_from=10, malicious_from=30, default_reliability=100)
    assert compute([_report("a", "suspicious")], cfg).band == "malicious"


def test_list_entries_are_normalised() -> None:
    entry = ScoreListEntry(value="  Example.COM. ")
    assert entry.value == "example.com"
    with pytest.raises(ValidationError):
        ScoreListEntry(value="two words")


@pytest.mark.parametrize(
    "values",
    [
        {"strength_suspicious": 90, "strength_malicious": 50},
        {"suspicious_from": 70, "malicious_from": 60},
        {"reliability": {"bad name!": 5}},
        {"reliability": {"ok": 101}},
        {"reliability": {"ok": -1}},
        {"reliability_by_type": {"nonsense": {"ok": 5}}},
        {"half_life_days": {"ip": 0}},
        {"half_life_days": {"bogus": 5}},
        {"min_sources": 0},
        {"default_reliability": 101},
    ],
)
def test_invalid_settings_are_rejected(values: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        XenoScoreSettings(**values)
