"""Indicators of compromise compiled from stored jobs, in one shape for every consumer.

An indicator is a network or file identifier worth blocking, hunting or sharing, with the
verdict it carries and the sources that gave it. Four origins feed the set:

- `observable`: the job's own observable, when its aggregated verdict is suspicious or
  malicious.
- `related`: an IP or a domain an analyzer reported as a resolution or a reverse-DNS name,
  inheriting the verdict of the analyzer that reported it. Nameservers and certificate names
  are left out: they are shared infrastructure, not an indicator of their own.
- `sandbox`: an IP, domain, URL or hash a Joe Sandbox report listed as malicious, kept only
  when that analyzer reported suspicious or worse.
- `score`: any observable whose Xeno-Score reaches a threshold, even without a verdict.

Nothing is stored. The set is derived from the reports when it is read, so it can never
disagree with the jobs it came from. A stable identifier per (type, value) lets a consumer
that pulls the set again update its existing record rather than create a duplicate.

Only jobs at TLP CLEAR, GREEN or AMBER leave the database, as for the blocklists. Values are
validated before they are emitted, so a value cannot carry a newline or break a STIX pattern.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.models.job import ObservableType, ReportStatus, Verdict
from app.services import blocklist, recap, xeno_score
from app.services.settings_sections import XenoScoreSettings

IOC_TYPES = ("ip", "domain", "url", "hash")
ORIGINS = ("observable", "related", "sandbox", "score")
DEFAULT_MIN_SCORE = 60
MAX_URL = 2048
MAX_JOBS = 2000

_SEVERITY = {Verdict.UNKNOWN: 0, Verdict.CLEAN: 1, Verdict.SUSPICIOUS: 2, Verdict.MALICIOUS: 3}
_VERDICT_BY_NAME = {verdict.value: verdict for verdict in Verdict}
_HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
_UNSAFE_URL = re.compile(r"[\s'\"\\<>]")
_OBSERVABLE_KIND = {
    ObservableType.IP.value: "ip",
    ObservableType.DOMAIN.value: "domain",
    ObservableType.URL.value: "url",
    ObservableType.HASH.value: "hash",
}
# A reading of the score when the verdict says nothing: the suspicious band.
_SCORE_VERDICT_FLOOR = Verdict.SUSPICIOUS
_RELATED_RELATIONS = frozenset({"resolves_to", "reverse_dns"})


def normalise(kind: str, value: str) -> str | None:
    """The value as it is emitted, or None when it is not a usable indicator."""
    text = str(value or "").strip()
    if not text:
        return None
    if kind == "ip":
        return blocklist.normalise_ip(text)
    if kind == "domain":
        return blocklist.normalise_domain(text)
    if kind == "hash":
        lowered = text.lower()
        return lowered if _HASH.match(lowered) else None
    if kind == "url":
        if len(text) > MAX_URL or _UNSAFE_URL.search(text):
            return None
        if not text.lower().startswith(("http://", "https://")):
            return None
        return text
    return None


def hash_algorithm(value: str) -> str:
    return {32: "MD5", 40: "SHA-1", 64: "SHA-256"}[len(value)]


def worst(verdicts: list[Verdict]) -> Verdict:
    return max(verdicts, key=_SEVERITY.__getitem__, default=Verdict.UNKNOWN)


@dataclass
class Indicator:
    kind: str
    value: str
    verdict: Verdict
    origin: str
    score: int | None = None
    sources: set[str] = field(default_factory=set)
    job_ids: set[str] = field(default_factory=set)
    observable: str = ""
    tags: set[str] = field(default_factory=set)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def absorb(self, other: Indicator) -> None:
        """Merge a sighting of the same (type, value) into this one."""
        if _SEVERITY[other.verdict] > _SEVERITY[self.verdict]:
            self.verdict = other.verdict
        if ORIGINS.index(other.origin) < ORIGINS.index(self.origin):
            self.origin = other.origin
        if other.score is not None and (self.score is None or other.score > self.score):
            self.score = other.score
        self.sources |= other.sources
        self.job_ids |= other.job_ids
        self.tags |= other.tags
        if other.first_seen and (self.first_seen is None or other.first_seen < self.first_seen):
            self.first_seen = other.first_seen
        if other.last_seen and (self.last_seen is None or other.last_seen > self.last_seen):
            self.last_seen = other.last_seen

    def as_dict(self) -> dict[str, Any]:
        return {
            "type": self.kind,
            "value": self.value,
            "verdict": self.verdict.value,
            "score": self.score,
            "origin": self.origin,
            "sources": sorted(self.sources),
            "job_ids": sorted(self.job_ids),
            "tags": sorted(self.tags),
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
        }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _analyzer_sources(job: Any, floor: Verdict) -> set[str]:
    """Analyzers that reported at or above `floor`, the sources that justify the indicator."""
    found: set[str] = set()
    for report in job.reports:
        if report.plugin_type != "analyzer" or report.status is not ReportStatus.SUCCESS:
            continue
        verdict = _VERDICT_BY_NAME.get(str((report.summary_data or {}).get("verdict") or ""))
        if verdict is not None and _SEVERITY[verdict] >= _SEVERITY[floor]:
            found.add(report.plugin_name)
    return found


def _related(job: Any, kind_of_observable: str | None) -> list[Indicator]:
    """IPs and domains an analyzer reported, with that analyzer's verdict."""
    graph = recap.build_graph(job, [job], with_analyzers=True)
    found: list[Indicator] = []
    for edge in graph.edges.values():
        source = graph.nodes.get(edge["source"])
        target = graph.nodes.get(edge["target"])
        if source is None or target is None or source["kind"] != "analyzer":
            continue
        if target["kind"] not in ("ip", "domain") or edge["relation"] not in _RELATED_RELATIONS:
            continue
        verdict = _VERDICT_BY_NAME.get(str(source["data"].get("verdict") or ""))
        if verdict is None or _SEVERITY[verdict] < _SEVERITY[_SCORE_VERDICT_FLOOR]:
            continue
        value = normalise(target["kind"], target["id"].split(":", 1)[1])
        if value is None or (target["kind"] == kind_of_observable and value == job_value(job)):
            continue
        found.append(
            Indicator(
                kind=target["kind"],
                value=value,
                verdict=verdict,
                origin="related",
                sources={source["label"]},
                job_ids={str(job.id)},
                observable=str(job.observable_value),
                first_seen=job.created_at,
                last_seen=job.created_at,
            )
        )
    return found


_SANDBOX_KEYS = (("ips", "ip"), ("domains", "domain"), ("urls", "url"), ("hashes", "hash"))


def _sandbox(job: Any) -> list[Indicator]:
    """Malicious indicators a sandbox listed itself, kept only when it judged the sample bad."""
    found: list[Indicator] = []
    for report in job.reports:
        if report.plugin_type != "analyzer" or report.status is not ReportStatus.SUCCESS:
            continue
        if not str(report.plugin_name).startswith("joesandbox"):
            continue
        summary = report.summary_data or {}
        verdict = _VERDICT_BY_NAME.get(str(summary.get("verdict") or ""))
        if verdict is None or _SEVERITY[verdict] < _SEVERITY[_SCORE_VERDICT_FLOOR]:
            continue
        iocs = ((summary.get("extra") or {}).get("sandbox") or {}).get("iocs") or {}
        for key, kind in _SANDBOX_KEYS:
            values = iocs.get(key)
            if not isinstance(values, list):
                continue
            for raw in values:
                value = normalise(kind, raw) if isinstance(raw, str) else None
                if value is None or value == job_value(job):
                    continue
                found.append(
                    Indicator(
                        kind=kind,
                        value=value,
                        verdict=verdict,
                        origin="sandbox",
                        sources={str(report.plugin_name)},
                        job_ids={str(job.id)},
                        observable=str(job.observable_value),
                        first_seen=job.created_at,
                        last_seen=job.created_at,
                    )
                )
    return found


def job_value(job: Any) -> str:
    return str(job.observable_value).strip().lower()


def from_job(job: Any, settings: XenoScoreSettings, min_score: int) -> list[Indicator]:
    """Every indicator one job yields, before the verdict filter and the merge."""
    if job.tlp not in blocklist.EXPORT_TLPS:
        return []
    kind = _OBSERVABLE_KIND.get(job.observable_type.value)
    found: list[Indicator] = []
    score: int | None = None
    if settings.enabled:
        result = xeno_score.compute(
            job.reports,
            settings,
            observable=str(job.observable_value),
            observable_type=job.observable_type.value,
        )
        score = result.score

    if kind is not None:
        value = normalise(kind, job.observable_value)
        if value is not None:
            sources = _analyzer_sources(job, _SCORE_VERDICT_FLOOR)
            if job.verdict in (Verdict.SUSPICIOUS, Verdict.MALICIOUS):
                found.append(
                    Indicator(
                        kind=kind,
                        value=value,
                        verdict=job.verdict,
                        origin="observable",
                        score=score,
                        sources=sources or {"xenoproxy"},
                        job_ids={str(job.id)},
                        observable=str(job.observable_value),
                        tags=set(job.tags or []),
                        first_seen=job.created_at,
                        last_seen=job.created_at,
                    )
                )
            elif score is not None and score >= min_score:
                found.append(
                    Indicator(
                        kind=kind,
                        value=value,
                        verdict=(
                            Verdict.MALICIOUS
                            if score >= settings.malicious_from
                            else _SCORE_VERDICT_FLOOR
                        ),
                        origin="score",
                        score=score,
                        sources={"xeno-score"},
                        job_ids={str(job.id)},
                        observable=str(job.observable_value),
                        tags=set(job.tags or []),
                        first_seen=job.created_at,
                        last_seen=job.created_at,
                    )
                )
    found.extend(_related(job, kind))
    found.extend(_sandbox(job))
    return found


def collect(
    jobs: list[Any],
    settings: XenoScoreSettings,
    *,
    min_verdict: Verdict = Verdict.SUSPICIOUS,
    kinds: frozenset[str] = frozenset(IOC_TYPES),
    min_score: int = DEFAULT_MIN_SCORE,
    include_score: bool = True,
    include_related: bool = True,
) -> list[Indicator]:
    """Merged indicators from the jobs, filtered by verdict, type and origin.

    The result is sorted by last sighting, newest first, so a page is the freshest part.
    """
    merged: dict[tuple[str, str], Indicator] = {}
    for job in jobs:
        for indicator in from_job(job, settings, min_score):
            if indicator.kind not in kinds:
                continue
            if _SEVERITY[indicator.verdict] < _SEVERITY[min_verdict]:
                continue
            if indicator.origin == "score" and not include_score:
                continue
            if indicator.origin in ("related", "sandbox") and not include_related:
                continue
            key = (indicator.kind, indicator.value)
            if key in merged:
                merged[key].absorb(indicator)
            else:
                merged[key] = indicator
    return sorted(
        merged.values(),
        key=lambda item: (item.last_seen is not None, item.last_seen, item.value),
        reverse=True,
    )
