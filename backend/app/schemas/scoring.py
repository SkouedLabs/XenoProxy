"""The Xeno-Score result, with the explanation that makes it checkable.

A score on its own is a claim. These models carry the working as well: the formula,
the parameters it was computed with, what each analyzer contributed and why, which
vetoes fired, and how much of the expected evidence actually answered. The same
object feeds the API, the HTML report and the recap, so an analyst and a dashboard
read the same numbers.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class XenoScoreThresholds(BaseModel):
    suspicious_from: int
    malicious_from: int


class XenoScoreContribution(BaseModel):
    """A source that counted, in the flat shape older clients read.

    `weight` is the decayed reliability the source carried, on 0-100. `points` is its
    share of the malicious score, so the points of all counted sources add up to it.
    """

    plugin: str
    verdict: str
    weight: float
    points: float


class SourceExplanation(BaseModel):
    """What one analyzer did to the score, step by step."""

    plugin: str
    status: str
    verdict: str | None = None
    counted: bool
    # Why the source counted, or why it did not: the sentence an analyst reads.
    reason: str
    # The date used to age the source, and where it came from.
    observed_at: datetime | None = None
    observed_from: str | None = None
    age_days: float | None = None
    # Reliability for this observable type, before decay, on 0-1.
    initial_weight: float
    half_life_days: float | None = None
    # 2^(-age / half-life), on 0-1. One when the type never decays.
    decay_factor: float = 1.0
    # initial_weight x decay_factor, on 0-1: the weight the source finally carried.
    final_weight: float = 0.0
    # Strength p of the verdict, on 0-1: 0 for clean, the configured value otherwise.
    strength: float = 0.0
    # p x final_weight, the term the source adds to the Noisy-OR.
    term: float = 0.0
    # Share of the raw malicious score this source produced, on 0-100. Additive.
    points: float = 0.0


class VetoOutcome(BaseModel):
    """A rule that can force the score, whether it fired or was overridden."""

    kind: Literal["hard_block", "allowlist", "refexposer_override", "external_list"]
    # 100 forces the score up, 0 forces it down.
    forced_to: int = Field(ge=0, le=100)
    # The list entry or referential that matched.
    matched: str | None = None
    label: str | None = None
    note: str | None = None
    applied: bool
    reason: str


class ConfidenceOut(BaseModel):
    """How much of the expected evidence answered. Independent of the score itself."""

    percent: int = Field(ge=0, le=100)
    answered_weight: float
    expected_weight: float
    answered_sources: int
    expected_sources: int
    not_answered: list[str]


class ScoringExplanation(BaseModel):
    formula: str
    parameters: dict[str, Any]
    sources: list[SourceExplanation]
    vetoes: list[VetoOutcome]
    confidence: ConfidenceOut
    # One human-readable line per step, in the order the engine took them.
    audit_trail: list[str]
    verdict_note: str


class ScoringResult(BaseModel):
    """The whole outcome of one scoring run. Serialised as it is; nothing is stored."""

    enabled: bool = True
    alpha: bool = True
    method: str
    scale: int = 100
    # The malicious score after the vetoes. `score` is the same number, kept for
    # clients that predate the two-dimensional result.
    malicious_score: int | None = None
    score: int | None = None
    raw_malicious_score: int | None = None
    confidence_score: int = 0
    band: Literal["clean", "suspicious", "malicious", "unknown"] = "unknown"
    thresholds: XenoScoreThresholds
    min_sources: int = 1
    sources_scored: int = 0
    sources_considered: int = 0
    contributions: list[XenoScoreContribution] = Field(default_factory=list)
    unscored: list[str] = Field(default_factory=list)
    excluded: list[str] = Field(default_factory=list)
    explanation: ScoringExplanation | None = None
