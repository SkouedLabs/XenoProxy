"""Xeno-Score: one weighted 0-100 number over the analyzers that answered.

This is a second opinion stored beside the job verdict, never a replacement for
it. The verdict is a rule an analyst can check (the worst verdict any source
reported); the score is an average that a single loud source cannot dominate,
which is the point of weighting. Both are shown, and the score states how many
sources it actually covered, so a 0 built from one quiet provider is not read as
an exoneration.

Every number that shapes the score (the weight of each analyzer, the points of
each verdict, the band thresholds, the minimum coverage, where it is shown) is
an instance setting, kept in the `xeno_score` section and read through
`app_settings`. The defaults reproduce the first calibration.

Only analyzer reports that succeeded and carried a definite verdict take part.
An `unknown` verdict means the source had nothing to say, so it is left out of
the average rather than counted as a zero. Weights are normalised over the
sources that took part, so the score is always on the 0-100 scale.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from app.models.job import PluginKind, PluginReport, ReportStatus
from app.services.settings_sections import XenoScoreSettings

METHOD = "weighted-verdict-v1"
SCALE = 100

Band = Literal["clean", "suspicious", "malicious", "unknown"]


@dataclass
class Contribution:
    plugin: str
    verdict: str
    weight: float
    points: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "plugin": self.plugin,
            "verdict": self.verdict,
            "weight": self.weight,
            "points": self.points,
        }


@dataclass
class XenoScore:
    score: int | None
    band: Band
    method: str
    enabled: bool = True
    min_sources: int = 1
    suspicious_from: int = 25
    malicious_from: int = 60
    contributions: list[Contribution] = field(default_factory=list)
    considered: int = 0
    unscored: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "score": self.score,
            "band": self.band,
            "scale": SCALE,
            "method": self.method,
            "alpha": True,
            "min_sources": self.min_sources,
            "thresholds": {
                "suspicious_from": self.suspicious_from,
                "malicious_from": self.malicious_from,
            },
            "sources_scored": len(self.contributions),
            "sources_considered": self.considered,
            "contributions": [entry.as_dict() for entry in self.contributions],
            "unscored": sorted(self.unscored),
            "excluded": sorted(self.excluded),
        }


def band_for(score: int | None, sources: int, settings: XenoScoreSettings) -> Band:
    """The band a score reads as. No score, or too little coverage, is Unknown."""
    if score is None or sources < settings.min_sources:
        return "unknown"
    if score >= settings.malicious_from:
        return "malicious"
    if score >= settings.suspicious_from:
        return "suspicious"
    return "clean"


def compute(
    reports: Sequence[PluginReport], settings: XenoScoreSettings | None = None
) -> XenoScore:
    """Weighted average of verdict points over the analyzers that gave a verdict.

    Returns `score=None` when no analyzer gave a definite verdict: no answer is
    not the same as a score of zero. With the score disabled, nothing is computed.
    """
    cfg = settings or XenoScoreSettings()
    analyzers = [report for report in reports if report.plugin_type is PluginKind.ANALYZER]
    considered = len(analyzers)
    base = {
        "method": METHOD,
        "min_sources": cfg.min_sources,
        "suspicious_from": cfg.suspicious_from,
        "malicious_from": cfg.malicious_from,
        "considered": considered,
    }
    if not cfg.enabled:
        return XenoScore(score=None, band="unknown", enabled=False, **base)

    points_of = {
        "clean": float(cfg.points_clean),
        "suspicious": float(cfg.points_suspicious),
        "malicious": float(cfg.points_malicious),
    }
    contributions: list[Contribution] = []
    unscored: list[str] = []
    excluded: list[str] = []

    for report in analyzers:
        name = str(report.plugin_name).lower()
        raw = str((report.summary_data or {}).get("verdict") or "")
        if report.status is not ReportStatus.SUCCESS or raw not in points_of:
            unscored.append(report.plugin_name)
            continue
        weight = cfg.weights.get(name, cfg.default_weight)
        if weight <= 0:
            excluded.append(report.plugin_name)
            continue
        contributions.append(
            Contribution(
                plugin=report.plugin_name,
                verdict=raw,
                weight=weight,
                points=points_of[raw],
            )
        )

    if not contributions:
        return XenoScore(
            score=None,
            band="unknown",
            unscored=unscored,
            excluded=excluded,
            **base,
        )

    total_weight = sum(entry.weight for entry in contributions)
    weighted = sum(entry.weight * entry.points for entry in contributions)
    score = max(0, min(SCALE, round(weighted / total_weight)))
    return XenoScore(
        score=score,
        band=band_for(score, len(contributions), cfg),
        contributions=contributions,
        unscored=unscored,
        excluded=excluded,
        **base,
    )


def for_results(
    reports: Sequence[PluginReport], settings: XenoScoreSettings | None
) -> dict[str, Any] | None:
    """The score as the interface shows it, or None when it is not shown there."""
    cfg = settings or XenoScoreSettings()
    if not (cfg.enabled and cfg.show_in_results):
        return None
    return compute(reports, cfg).as_dict()


def for_export(
    reports: Sequence[PluginReport], settings: XenoScoreSettings | None
) -> dict[str, Any] | None:
    """The score as an export carries it, or None when exports leave it out."""
    cfg = settings or XenoScoreSettings()
    if not (cfg.enabled and cfg.show_in_exports):
        return None
    return compute(reports, cfg).as_dict()
