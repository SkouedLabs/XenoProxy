"""HTML report of a job: escaped, self-contained, and inert when opened."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from app.models.job import (
    Job,
    JobStatus,
    ObservableType,
    PluginKind,
    PluginReport,
    ReportStatus,
    Tlp,
    Verdict,
)
from app.services.export import job_to_html

_PAYLOAD = '<script>alert("x")</script>'


def _job() -> Job:
    job = Job(
        id=uuid.uuid4(),
        observable_value="evil.example.com",
        observable_type=ObservableType.DOMAIN,
        status=JobStatus.SUCCESS,
        verdict=Verdict.MALICIOUS,
        tlp=Tlp.AMBER,
        requested_by_name="analyst",
        playbook_name=None,
        tags=["phishing"],
        summary={"tags": ["phishing", _PAYLOAD], "countries": ["FR"]},
    )
    job.reports = [
        PluginReport(
            id=uuid.uuid4(),
            plugin_name="virustotal",
            plugin_type=PluginKind.ANALYZER,
            status=ReportStatus.SUCCESS,
            observable_value="evil.example.com",
            observable_type=ObservableType.DOMAIN,
            summary_data={
                "verdict": "malicious",
                "headline": f"Flagged by 9 engines {_PAYLOAD}",
                "links": [
                    {"label": "Open", "url": "https://vt.example/x"},
                    {"label": "Bad", "url": "javascript:alert(1)"},
                ],
            },
            from_cache=False,
            execution_time_ms=120,
        ),
        PluginReport(
            id=uuid.uuid4(),
            plugin_name="dns",
            plugin_type=PluginKind.ANALYZER,
            status=ReportStatus.FAILED,
            observable_value="evil.example.com",
            observable_type=ObservableType.DOMAIN,
            summary_data={},
            errors="resolver timeout",
            execution_time_ms=5000,
        ),
    ]
    return job


def test_the_page_is_self_contained_and_carries_its_own_policy() -> None:
    page = job_to_html(_job())
    assert page.startswith("<!doctype html>")
    assert "Content-Security-Policy" in page
    assert "img-src data:" in page
    assert "<link " not in page
    assert 'src="http' not in page


def test_every_value_is_escaped() -> None:
    page = job_to_html(_job())
    assert _PAYLOAD not in page
    assert "&lt;script&gt;" in page


def test_only_web_links_become_anchors() -> None:
    page = job_to_html(_job())
    assert 'href="https://vt.example/x"' in page
    assert "javascript:" not in page


def test_verdict_tlp_and_failure_are_shown() -> None:
    page = job_to_html(_job())
    assert 'class="verdict malicious"' in page
    assert "TLP:AMBER" in page
    assert "resolver timeout" in page


def test_a_stored_capture_is_embedded_as_a_data_uri() -> None:
    job = _job()
    report_id = str(job.reports[0].id)
    page = job_to_html(job, {report_id: "data:image/png;base64,AAAA"})
    assert 'src="data:image/png;base64,AAAA"' in page


def test_a_job_with_no_report_still_renders() -> None:
    job = _job()
    job.reports = []
    assert "No analyzer ran" in job_to_html(job)


def test_the_page_carries_the_logo_and_inline_charts() -> None:
    page = job_to_html(_job())
    assert 'aria-label="XenoProxy"' in page
    assert 'class="chart stack"' in page
    assert 'class="chart"' in page
    assert "Time per analyzer" in page


def test_ports_and_the_creation_date_are_shown() -> None:
    job = _job()
    job.summary = {**(job.summary or {}), "open_ports": [22, 443]}
    job.created_at = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
    job.finished_at = datetime(2026, 1, 2, 3, 5, 30, tzinfo=UTC)
    page = job_to_html(job)
    assert "Open ports" in page
    assert ">443<" in page
    assert "2026-01-02 03:04 UTC" in page
    assert "1 min 30 s" in page


def test_a_capture_kept_but_not_embedded_is_explained() -> None:
    job = _job()
    job.reports[0].summary_data = {
        **job.reports[0].summary_data,
        "screenshot_url": "capture:11111111-1111-1111-1111-111111111111",
    }
    page = job_to_html(job)
    assert "not embedded here" in page
    assert "<img " not in page


def test_a_provider_hosted_screenshot_is_linked_not_fetched() -> None:
    job = _job()
    job.reports[0].summary_data = {
        **job.reports[0].summary_data,
        "screenshot_url": "https://urlscan.example/shot.png",
    }
    page = job_to_html(job)
    assert 'href="https://urlscan.example/shot.png"' in page
    assert 'src="https://urlscan.example' not in page


def _with_ai(job: Job, verdict: str = "suspicious") -> Job:
    job.reports.append(
        PluginReport(
            id=uuid.uuid4(),
            plugin_name="ai_assessment",
            plugin_type=PluginKind.CONNECTOR,
            status=ReportStatus.SUCCESS,
            observable_value="evil.example.com",
            observable_type=ObservableType.DOMAIN,
            summary_data={
                "verdict": verdict,
                "tags": [f"ai-{verdict}", "ai-confidence-high"],
                "extra": {
                    "reasoning": f"Looks odd {_PAYLOAD}",
                    "key_findings": ["Young domain"],
                    "disagreements": ["dns failed"],
                },
            },
            execution_time_ms=900,
        )
    )
    return job


def test_the_ai_opinion_is_labelled_escaped_and_not_counted_as_a_vote() -> None:
    page = job_to_html(_with_ai(_job()))
    assert "AI assessment" in page
    assert "AI-generated second opinion" in page
    assert "Differs from the aggregated verdict" in page
    assert "Young domain" in page
    assert _PAYLOAD not in page
    assert "&lt;script&gt;" in page


def test_without_the_connector_there_is_no_ai_section() -> None:
    assert "AI assessment" not in job_to_html(_job())


def test_a_failed_ai_run_adds_no_section() -> None:
    job = _with_ai(_job())
    job.reports[-1].status = ReportStatus.FAILED
    assert "AI-generated second opinion" not in job_to_html(job)
