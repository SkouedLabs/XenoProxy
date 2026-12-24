"""Xeno-Score: a malicious score, a confidence, and the working behind both.

This is a second opinion stored beside the job verdict, never a replacement for it.
The verdict stays the worst verdict any analyzer reported. The score answers a
different question: given every source that was asked, how strongly does the evidence
point at malice, and how much of the expected evidence actually came back.

Method `noisy-or-decay-v1`:

- Each analyzer that gave a definite verdict contributes a term p x w, where p is the
  strength of its verdict (clean is always zero) and w its reliability for this type
  of observable, decayed by the age of its last observation.
- The raw malicious score is the Noisy-OR of those terms: S = 1 - product(1 - p x w).
  Independent sources reinforce each other and nothing is diluted by a source that
  simply had no answer.
- Vetoes then force the score: an observable on the hard-block list reads 100, an
  observable on the allowlist, marked as a RefExposer override or on an imported
  Tranco or NSRL list reads 0. A hard block wins over any of them.
- The confidence is the share of the expected reliability that answered successfully,
  independent of what the answers said.

Nothing here is stored. The result is computed when it is read, from the reports, the
settings in force and the clock, and it returns every intermediate value so that each
number can be checked by hand.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from app.core.json_values import as_dict
from app.models.job import PluginKind, PluginReport, ReportStatus
from app.schemas.scoring import (
    ConfidenceOut,
    ScoringExplanation,
    ScoringResult,
    SourceExplanation,
    VetoOutcome,
    XenoScoreContribution,
    XenoScoreThresholds,
)
from app.services import external_lists
from app.services.settings_sections import (
    DEFAULT_HALF_LIFE_DAYS,
    IOC_TYPES,
    ScoreListEntry,
    XenoScoreSettings,
)

METHOD = "noisy-or-decay-v1"
SCALE = 100
# A term of exactly 1 would make log(1 - term) undefined in the decomposition.
_TERM_CAP = 0.999999
_STRENGTH_KEYS = ("clean", "suspicious", "malicious")
# Fields a provider uses for the date it last saw the observable, most specific first.
_OBSERVED_KEYS = (
    "last_seen",
    "last_analysis_date",
    "last_reported_at",
    "last_observed",
    "last_updated_at",
)
_SECONDS_PER_DAY = 86_400.0
_ROUND = 4

Band = str


def band_for(score: int | None, sources: int, settings: XenoScoreSettings) -> Band:
    """The band a score reads as. No score, or too little coverage, is Unknown."""
    if score is None or sources < settings.min_sources:
        return "unknown"
    return _threshold_band(score, settings)


def _threshold_band(score: int, settings: XenoScoreSettings) -> Band:
    if score >= settings.malicious_from:
        return "malicious"
    if score >= settings.suspicious_from:
        return "suspicious"
    return "clean"


def parse_timestamp(value: Any) -> datetime | None:
    """A provider's date as an aware UTC datetime, or None when it is not one.

    Accepts ISO 8601 (with or without a zone), Unix seconds, and Unix milliseconds
    (any integer above 10^11 is read as milliseconds). Anything else is None rather
    than a guess.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value) / 1000 if abs(value) > 1e11 else float(value)
        try:
            return datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        return parse_timestamp(int(text))
    if text[-1:] in ("Z", "z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _observation(report: Any) -> tuple[datetime | None, str | None]:
    """When the source last saw the observable, and where that date came from.

    A provider's own last-seen field wins, because it describes the observable rather
    than our run. Otherwise the report's finish time is used. A cached result keeps the
    finish time of the run that produced it, so serving it from the cache does not make
    it look fresh.
    """
    summary = getattr(report, "summary_data", None) or {}
    extra = as_dict(summary.get("extra"))
    for container in (summary, extra):
        for key in _OBSERVED_KEYS:
            if key in container:
                parsed = parse_timestamp(container[key])
                if parsed is not None:
                    return parsed, f"provider:{key}"
    finished = getattr(report, "finished_at", None) or getattr(report, "created_at", None)
    if isinstance(finished, datetime):
        moment = finished if finished.tzinfo else finished.replace(tzinfo=UTC)
        origin = (
            "report:cached result" if getattr(report, "from_cache", False) else "report:analysis"
        )
        return moment.astimezone(UTC), origin
    return None, None


def _initial_reliability(settings: XenoScoreSettings, kind: str, plugin: str) -> float:
    """Reliability on 0-1 for this observable type: the per-type value, then the default."""
    per_type = settings.reliability_by_type.get(kind, {})
    if plugin in per_type:
        return per_type[plugin] / 100
    if plugin in settings.reliability:
        return settings.reliability[plugin] / 100
    return settings.default_reliability / 100


def _half_life(settings: XenoScoreSettings, kind: str) -> float | None:
    if kind in settings.half_life_days:
        return settings.half_life_days[kind]
    return DEFAULT_HALF_LIFE_DAYS.get(kind)


def _strength(settings: XenoScoreSettings, verdict: str) -> float:
    if verdict == "malicious":
        return settings.strength_malicious / 100
    if verdict == "suspicious":
        return settings.strength_suspicious / 100
    return 0.0


def _candidates(observable: str, kind: str) -> set[str]:
    """The names an observable can be matched under: itself, and a URL's host."""
    value = observable.strip().lower().rstrip(".")
    names = {value} if value else set()
    if kind == "url" and value:
        try:
            host = urlsplit(value if "://" in value else f"//{value}").hostname
        except ValueError:
            host = None
        if host:
            names.add(host.rstrip("."))
    return names


def _matches(entry: ScoreListEntry, names: set[str]) -> bool:
    for name in names:
        if name == entry.value:
            return True
        if entry.match == "subdomains" and name.endswith("." + entry.value):
            return True
    return False


def _refexposer_overrides(reports: Sequence[PluginReport]) -> list[str]:
    """Analyzers that flagged the observable as an override (allow-list) referential."""
    names: list[str] = []
    for report in reports:
        if (
            report.plugin_type is not PluginKind.ANALYZER
            or report.status is not ReportStatus.SUCCESS
        ):
            continue
        summary = report.summary_data or {}
        if (summary.get("extra") or {}).get("whitelisted") is True:
            names.append(str(report.plugin_name))
    return names


def _parameters(settings: XenoScoreSettings, kind: str) -> dict[str, Any]:
    return {
        "observable_type": kind,
        "default_reliability": settings.default_reliability,
        "reliability": dict(settings.reliability),
        "reliability_by_type": {
            key: dict(value) for key, value in settings.reliability_by_type.items()
        },
        "strength_suspicious": settings.strength_suspicious,
        "strength_malicious": settings.strength_malicious,
        "half_life_days": {ioc: _half_life(settings, ioc) for ioc in IOC_TYPES},
        "min_sources": settings.min_sources,
        "suspicious_from": settings.suspicious_from,
        "malicious_from": settings.malicious_from,
        "apply_refexposer_veto": settings.apply_refexposer_veto,
        "tranco_veto": settings.tranco_veto,
        "nsrl_veto": settings.nsrl_veto,
        "allowlist_entries": len(settings.allowlist),
        "hardlist_entries": len(settings.hardlist),
    }


_FORMULA = (
    "raw = 100 x (1 - product over counted sources of (1 - p_i x w_i)), "
    "with w_i = r_i x 0.5^(age_i / half_life_type) and p_i the verdict strength "
    "(clean = 0). Vetoes then force the score to 100 (hard-block list) or 0 (allowlist, "
    "RefExposer override, imported Tranco or NSRL list). "
    "Confidence = answered reliability / expected reliability."
)
_VERDICT_NOTE = (
    "The job verdict is the worst verdict any analyzer reported. This score and its "
    "vetoes never change it."
)


def _when(moment: datetime | None) -> str:
    return moment.strftime("%Y-%m-%d") if moment is not None else "unknown date"


def _source_line(entry: dict[str, Any]) -> str:
    name = entry["plugin"]
    if not entry["counted"]:
        return f"{name}: not counted, {entry['reason']}"
    half = entry["half_life_days"]
    half_text = "no decay for this type" if half is None else f"half-life {half:g} d"
    return (
        f"{name}: {entry['verdict']} verdict, strength p={entry['strength']:.2f}; reliability "
        f"r={entry['initial_weight']:.2f} for this type; last seen {_when(entry['observed_at'])} "
        f"({entry['observed_from']}), age {entry['age_days'] or 0:.1f} d, {half_text}, "
        f"decay {entry['decay_factor']:.3f}; final weight w={entry['final_weight']:.3f}, "
        f"term {entry['term']:.3f}, adds {entry['points']:.2f} points."
    )


def compute(
    reports: Sequence[PluginReport],
    settings: XenoScoreSettings | None = None,
    *,
    observable: str = "",
    observable_type: str = "generic",
    now: datetime | None = None,
) -> ScoringResult:
    """Score one job's analyzer reports, with the explanation of every step.

    `observable` and `observable_type` decide which lists match and which half-life and
    reliabilities apply. `now` is injectable so the decay can be checked at a fixed date.
    """
    cfg = settings or XenoScoreSettings()
    kind = str(observable_type or "generic").lower()
    thresholds = XenoScoreThresholds(
        suspicious_from=cfg.suspicious_from, malicious_from=cfg.malicious_from
    )
    analyzers = [report for report in reports if report.plugin_type is PluginKind.ANALYZER]
    head: dict[str, Any] = {
        "method": METHOD,
        "thresholds": thresholds,
        "min_sources": cfg.min_sources,
        "sources_considered": len(analyzers),
    }
    if not cfg.enabled:
        return ScoringResult(enabled=False, band="unknown", **head)

    current = now or datetime.now(UTC)
    entries: list[dict[str, Any]] = []
    unscored: list[str] = []
    excluded: list[str] = []
    not_answered: list[str] = []
    expected_weight = 0.0
    answered_weight = 0.0
    expected_sources = 0
    answered_sources = 0

    for report in analyzers:
        name = str(report.plugin_name)
        plugin = name.lower()
        initial = _initial_reliability(cfg, kind, plugin)
        status = report.status.value
        entry: dict[str, Any] = {
            "plugin": name,
            "status": status,
            "verdict": None,
            "counted": False,
            "reason": "",
            "observed_at": None,
            "observed_from": None,
            "age_days": None,
            "initial_weight": initial,
            "half_life_days": None,
            "decay_factor": 1.0,
            "final_weight": 0.0,
            "strength": 0.0,
            "term": 0.0,
        }
        entries.append(entry)

        if report.status is ReportStatus.SKIPPED:
            entry["reason"] = "the analyzer declined to run, so it is not expected"
            continue
        if initial <= 0:
            excluded.append(name)
            entry["reason"] = "its reliability is zero, so the administrator left it out"
            continue

        expected_sources += 1
        expected_weight += initial
        if report.status is not ReportStatus.SUCCESS:
            unscored.append(name)
            not_answered.append(name)
            entry["reason"] = f"no answer (status {status}), so it carries no weight"
            continue

        answered_sources += 1
        answered_weight += initial
        summary = report.summary_data or {}
        verdict = str(summary.get("verdict") or "").lower()
        entry["verdict"] = verdict or None
        if verdict not in _STRENGTH_KEYS:
            unscored.append(name)
            entry["reason"] = "no definite verdict (unknown), so it had nothing to say"
            continue

        observed, origin = _observation(report)
        half = _half_life(cfg, kind)
        age: float | None = None
        decay = 1.0
        if observed is not None:
            age = max(0.0, (current - observed).total_seconds() / _SECONDS_PER_DAY)
            if half is not None:
                decay = 0.5 ** (age / half)
        strength = _strength(cfg, verdict)
        final_weight = initial * decay
        term = min(strength * final_weight, _TERM_CAP)
        entry.update(
            counted=True,
            reason=f"{verdict} verdict",
            observed_at=observed,
            observed_from=origin or "no date: not decayed",
            age_days=round(age, _ROUND) if age is not None else None,
            half_life_days=half,
            decay_factor=round(decay, _ROUND),
            final_weight=round(final_weight, _ROUND),
            strength=round(strength, _ROUND),
            term=round(term, _ROUND),
        )
        entry["_term"] = term

    counted = [entry for entry in entries if entry["counted"]]
    raw_score: int | None = None
    raw_fraction: float | None = None
    survival = 1.0
    if counted:
        survival = math.prod(1 - entry["_term"] for entry in counted)
        raw_fraction = 1 - survival
        raw_score = max(0, min(SCALE, round(raw_fraction * SCALE)))
        log_total = sum(-math.log(1 - entry["_term"]) for entry in counted)
        for entry in counted:
            share = -math.log(1 - entry["_term"])
            entry["points"] = raw_fraction * SCALE * share / log_total if log_total > 0 else 0.0
    for entry in entries:
        entry.setdefault("points", 0.0)
        entry.pop("_term", None)

    names = _candidates(observable, kind)
    vetoes: list[VetoOutcome] = []
    hard_hits = [entry for entry in cfg.hardlist if _matches(entry, names)]
    allow_hits = [entry for entry in cfg.allowlist if _matches(entry, names)]
    for hit in hard_hits:
        vetoes.append(
            VetoOutcome(
                kind="hard_block",
                forced_to=SCALE,
                matched=hit.value,
                label=hit.label,
                note=hit.note or None,
                applied=True,
                reason="on the hard-block list: the score is forced to 100",
            )
        )
    hard_applied = bool(hard_hits)
    for hit in allow_hits:
        vetoes.append(
            VetoOutcome(
                kind="allowlist",
                forced_to=0,
                matched=hit.value,
                label=hit.label,
                note=hit.note or None,
                applied=not hard_applied,
                reason=(
                    "overridden by a hard-block match"
                    if hard_applied
                    else "on the allowlist: the score is forced to 0"
                ),
            )
        )
    for list_id, enabled in (("tranco", cfg.tranco_veto), ("nsrl", cfg.nsrl_veto)):
        if not enabled:
            continue
        matched = external_lists.match(list_id, observable, kind)
        if matched is None:
            continue
        label = external_lists.LISTS[list_id].label
        vetoes.append(
            VetoOutcome(
                kind="external_list",
                forced_to=0,
                matched=matched,
                label=label,
                applied=not hard_applied,
                reason=(
                    "overridden by a hard-block match"
                    if hard_applied
                    else f"on the imported {label} list: the score is forced to 0"
                ),
            )
        )
    overrides = _refexposer_overrides(reports)
    for plugin in overrides:
        if not cfg.apply_refexposer_veto:
            reason = "the RefExposer override is switched off in the settings"
            applied = False
        elif hard_applied:
            reason = "overridden by a hard-block match"
            applied = False
        else:
            reason = "a RefExposer referential marks it as an override: the score is forced to 0"
            applied = True
        vetoes.append(
            VetoOutcome(
                kind="refexposer_override",
                forced_to=0,
                matched=observable or None,
                label=plugin,
                applied=applied,
                reason=reason,
            )
        )

    applied_vetoes = [veto for veto in vetoes if veto.applied]
    if hard_applied:
        final: int | None = SCALE
    elif applied_vetoes:
        final = 0
    else:
        final = raw_score

    if final is None:
        band: Band = "unknown"
        band_reason = "no analyzer gave a definite verdict, so there is no score"
    elif applied_vetoes:
        band = _threshold_band(final, cfg)
        band_reason = "decided by a veto, so the minimum source count does not apply"
    elif len(counted) < cfg.min_sources:
        band = "unknown"
        band_reason = (
            f"only {len(counted)} source(s) counted, below the minimum of {cfg.min_sources}"
        )
    else:
        band = _threshold_band(final, cfg)
        band_reason = (
            f"{final} is at or above {cfg.malicious_from}"
            if band == "malicious"
            else f"{final} is at or above {cfg.suspicious_from}"
            if band == "suspicious"
            else f"{final} is below {cfg.suspicious_from}"
        )

    confidence = round(100 * answered_weight / expected_weight) if expected_weight > 0 else 0
    confidence = max(0, min(100, confidence))

    trail: list[str] = [
        f"Observable {observable!r} ({kind}), method {METHOD}.",
        f"Formula: {_FORMULA}",
    ]
    trail.extend(_source_line(entry) for entry in entries)
    if counted and raw_fraction is not None:
        trail.append(
            f"Noisy-OR over {len(counted)} counted source(s): 1 - {survival:.4f} = "
            f"{raw_fraction:.4f}, raw malicious score {raw_score}/100."
        )
    else:
        trail.append("No counted source: the raw score is undefined, which is not a zero.")
    for veto in vetoes:
        status_text = (
            f"applied, score forced to {veto.forced_to}" if veto.applied else "not applied"
        )
        trail.append(
            f"Veto {veto.kind} on {veto.matched} ({veto.label}): {status_text}. {veto.reason}."
        )
    if final is None:
        trail.append("Malicious score: unavailable.")
    else:
        trail.append(f"Malicious score: {final}/100.")
    trail.append(
        f"Confidence {confidence}%: {answered_weight:.2f} of {expected_weight:.2f} expected "
        f"reliability answered ({answered_sources} of {expected_sources} expected sources)."
    )
    trail.append(f"Band: {band.capitalize()}, because {band_reason}.")
    trail.append(_VERDICT_NOTE)

    sources = [
        SourceExplanation(
            **{key: value for key, value in entry.items() if key != "points"},
            points=round(entry["points"], 2),
        )
        for entry in entries
    ]
    contributions = [
        XenoScoreContribution(
            plugin=entry["plugin"],
            verdict=entry["verdict"],
            weight=round(entry["final_weight"] * 100, 2),
            points=round(entry["points"], 2),
        )
        for entry in counted
    ]
    explanation = ScoringExplanation(
        formula=_FORMULA,
        parameters=_parameters(cfg, kind),
        sources=sources,
        vetoes=vetoes,
        confidence=ConfidenceOut(
            percent=confidence,
            answered_weight=round(answered_weight, _ROUND),
            expected_weight=round(expected_weight, _ROUND),
            answered_sources=answered_sources,
            expected_sources=expected_sources,
            not_answered=sorted(not_answered),
        ),
        audit_trail=trail,
        verdict_note=_VERDICT_NOTE,
    )
    return ScoringResult(
        malicious_score=final,
        score=final,
        raw_malicious_score=raw_score,
        confidence_score=confidence,
        band=band,
        sources_scored=len(counted),
        contributions=contributions,
        unscored=sorted(unscored),
        excluded=sorted(excluded),
        explanation=explanation,
        **head,
    )


def _subject(job: Any) -> dict[str, Any]:
    return {
        "observable": str(job.observable_value),
        "observable_type": str(getattr(job.observable_type, "value", job.observable_type)),
    }


def for_results(job: Any, settings: XenoScoreSettings | None) -> dict[str, Any] | None:
    """The score as the interface shows it, or None when it is not shown there."""
    cfg = settings or XenoScoreSettings()
    if not (cfg.enabled and cfg.show_in_results):
        return None
    return compute(job.reports, cfg, **_subject(job)).model_dump(mode="json")


def for_export(job: Any, settings: XenoScoreSettings | None) -> dict[str, Any] | None:
    """The score as an export carries it, or None when exports leave it out."""
    cfg = settings or XenoScoreSettings()
    if not (cfg.enabled and cfg.show_in_exports):
        return None
    return compute(job.reports, cfg, **_subject(job)).model_dump(mode="json")
