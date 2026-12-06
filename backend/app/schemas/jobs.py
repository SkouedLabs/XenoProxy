"""Job submission and reporting schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.job import (
    JobOrigin,
    JobStatus,
    ObservableType,
    PluginKind,
    ReportStatus,
    ScanMode,
    Tlp,
    Verdict,
)
from app.schemas.common import StrictModel


class JobCreate(StrictModel):
    """A scan submission.

    Leaving every plugin list and `playbook` empty is the normal case: every
    analyzer that can run on the detected type, at the chosen TLP, is selected.
    Connectors and pivots are never implied — naming one is what turns it on for
    the job, because one publishes outside the instance and the other creates
    further jobs.

    `plugins` accepts names of any type and sorts them by declaration, so a
    scripted client need not know which phase each belongs to.
    """

    observable: str = Field(min_length=1, max_length=2048)
    analyzers: list[str] = Field(default_factory=list, max_length=40)
    connectors: list[str] = Field(default_factory=list, max_length=10)
    pivots: list[str] = Field(default_factory=list, max_length=10)
    plugins: list[str] = Field(default_factory=list, max_length=60)
    playbook: str | None = Field(default=None, max_length=128)
    tags: list[str] = Field(default_factory=list, max_length=20)
    tlp: Tlp | None = None
    scan_mode: ScanMode | None = None
    scan_check_minutes: int | None = Field(default=None, ge=0, le=43200)
    # Per-plugin option overrides for this job only, keyed by plugin name.
    runtime_configuration: dict[str, dict[str, Any]] = Field(default_factory=dict)
    # Kept for existing callers: equivalent to scan_mode = force_new.
    force_rescan: bool = False
    # Send every request of this job through a proxy profile. With no profile named,
    # every configured profile is used and the analyzers are spread over them.
    through_proxy: bool = False
    proxy_profiles: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("analyzers", "connectors", "pivots", "plugins", "tags")
    @classmethod
    def _bounded_entries(cls, values: list[str]) -> list[str]:
        for value in values:
            if len(value) > 64:
                raise ValueError("entries are limited to 64 characters")
        return values


class ObservablePreviewRequest(StrictModel):
    value: str = Field(min_length=1, max_length=2048)
    tlp: Tlp | None = None
    # The analyst picked a file whose digest is the value. The file-only analyzers
    # (YARA, File_Info, ...) then become runnable, exactly as on submission.
    has_sample: bool = False


class PluginAvailability(BaseModel):
    """A plugin the detected type supports, and whether it can run."""

    name: str
    plugin_type: PluginKind
    available: bool
    reason: str | None = None


class ProxyChoice(BaseModel):
    """A proxy profile a scan may be forced through: its name only, never its address."""

    name: str
    red_approved: bool


class ObservablePreview(BaseModel):
    value: str
    type: ObservableType
    hash_algorithm: str | None
    is_private: bool
    refanged: bool
    tlp: Tlp
    compatible_analyzers: list[str]
    compatible_connectors: list[str]
    compatible_pivots: list[str]
    compatible_playbooks: list[str]
    # Plugins that support this type but cannot run, each with the reason.
    unavailable_analyzers: list[dict[str, str]]
    unavailable_plugins: list[dict[str, str]]
    auto_select: bool
    default_scan_mode: ScanMode
    proxy_profiles: list[ProxyChoice] = Field(default_factory=list)


class PluginReportOut(BaseModel):
    id: uuid.UUID
    plugin_name: str
    plugin_type: PluginKind
    status: ReportStatus
    summary_data: dict[str, Any]
    errors: str | None
    execution_time_ms: int | None
    from_cache: bool
    derived_observables: list[dict[str, Any]]
    spawned_job_ids: list[uuid.UUID]
    created_at: datetime
    finished_at: datetime | None


class PluginReportDetail(PluginReportOut):
    raw_output: dict[str, Any] | None


class XenoScoreBrief(BaseModel):
    """The score as a list row shows it: the number and its band, nothing else."""

    score: int | None
    band: str = "unknown"
    scale: int = 100


class JobSummaryOut(BaseModel):
    id: uuid.UUID
    observable_value: str
    observable_type: ObservableType
    status: JobStatus
    verdict: Verdict
    tags: list[str]
    tlp: Tlp
    playbook_name: str | None
    requested_by_name: str
    # Which entry point submitted it. The account alone cannot say whether the
    # analyst ran this themselves or the assistant ran it for them.
    origin: JobOrigin = JobOrigin.UI
    # Only set for public submissions: the address the request came from.
    submitter_ip: str | None = None
    # Only set for a job submitted as a file: its name, shown beside the digest.
    file_name: str | None = None
    created_at: datetime
    finished_at: datetime | None
    analyzer_count: int
    # Pivot lineage, so a list can show that a job was derived rather than asked for.
    parent_job_id: uuid.UUID | None = None
    pivot_name: str | None = None
    depth: int = 0
    # Filled by the list endpoints; None when the score is off or hidden.
    xeno_score: XenoScoreBrief | None = None


class JobResultOut(JobSummaryOut):
    """A job with each plugin's normalised outcome. Raw provider payloads stay out of it."""

    reports: list[PluginReportOut]


class SampleOut(BaseModel):
    """What was recorded about a submitted file. The stored path is never part of it."""

    model_config = ConfigDict(from_attributes=True)

    sha256: str
    sha1: str
    md5: str
    size: int
    kind: str
    mime: str
    entropy: float
    magic_hex: str
    extension: str
    extension_mismatch: bool
    details: dict[str, Any]
    first_name: str
    first_submitted_by: str
    submission_count: int
    first_submitted_at: datetime
    last_submitted_at: datetime


class JobDetailOut(JobSummaryOut):
    # `file_name` comes from the summary. The stored path is deliberately absent:
    # it is an internal location, and the bytes are never served back.
    file_size: int | None = None
    # The browser's user agent, for public submissions only.
    submitter_user_agent: str | None = None
    requested_analyzers: list[str]
    requested_connectors: list[str]
    requested_pivots: list[str]
    force_rescan: bool
    scan_mode: ScanMode
    scan_check_minutes: int | None
    runtime_configuration: dict[str, Any]
    proxy_profiles: list[str] = Field(default_factory=list)
    summary: dict[str, Any]
    started_at: datetime | None
    sample: SampleOut | None = None
    # Filled only where the job is read for display; None when the score is hidden.
    xeno_score: XenoScoreOut | None = None
    reports: list[PluginReportOut]


class JobTagsUpdate(StrictModel):
    tags: list[str] = Field(default_factory=list, max_length=20)


class GraphNodeOut(BaseModel):
    id: str
    kind: str
    label: str
    data: dict[str, Any]


class GraphEdgeOut(BaseModel):
    source: str
    target: str
    relation: str
    plugin: str | None


class GraphOut(BaseModel):
    root: str | None
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    truncated: bool


class RecapSubject(BaseModel):
    job_id: uuid.UUID
    observable_value: str
    observable_type: ObservableType
    status: JobStatus
    verdict: Verdict
    tlp: Tlp
    tags: list[str]
    requested_by_name: str
    created_at: datetime
    finished_at: datetime | None
    jobs: int
    reports: int


class RecapNetwork(BaseModel):
    ips: list[str]
    domains: list[str]
    asns: list[str]
    countries: list[str]
    cities: list[str]
    ports: list[str]
    technologies: list[str]
    cves: list[str]


class RecapCertificates(BaseModel):
    names: list[str]
    issuers: list[str]
    certificates: list[dict[str, Any]]


class RecapRegistration(BaseModel):
    registrars: list[str]
    contacts: list[str]
    prefixes: list[str]


class RecapVerdictLine(BaseModel):
    job_id: uuid.UUID
    observable_value: str
    plugin_name: str
    plugin_type: PluginKind
    status: ReportStatus
    verdict: str
    detection_ratio: str | None
    headline: str | None
    links: list[dict[str, Any]]


class XenoScoreContribution(BaseModel):
    plugin: str
    verdict: str
    weight: float
    points: float


class XenoScoreThresholds(BaseModel):
    suspicious_from: int
    malicious_from: int


class XenoScoreOut(BaseModel):
    score: int | None
    band: str = "unknown"
    scale: int = 100
    enabled: bool = True
    method: str
    alpha: bool = True
    min_sources: int = 1
    thresholds: XenoScoreThresholds | None = None
    sources_scored: int
    sources_considered: int
    contributions: list[XenoScoreContribution]
    unscored: list[str]
    excluded: list[str] = Field(default_factory=list)


class RecapScreenshot(BaseModel):
    """A page capture kept for the job. Its image is read from the report's screenshot route."""

    job_id: uuid.UUID
    report_id: uuid.UUID
    observable_value: str
    plugin_name: str
    title: str | None
    final_url: str | None
    headline: str | None


class RecapOut(BaseModel):
    subject: RecapSubject
    network: RecapNetwork
    certificates: RecapCertificates
    registration: RecapRegistration
    verdicts: list[RecapVerdictLine]
    screenshots: list[RecapScreenshot] = []
    graph: GraphOut
    xeno_score: XenoScoreOut | None = None


JobDetailOut.model_rebuild()
