"""HTML report of a job: escaped, self-contained, and inert when opened."""

from __future__ import annotations

import uuid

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
