"""Joe Sandbox: the native reading of its report and IOC list, and the files it keeps.

Synthetic documents and mocked responses only. The report's real nesting is not
documented publicly, so these tests check what the reader does with the key names
it knows; they do not prove a real Joe Sandbox report reads correctly.
"""

from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import respx

from app.models.job import ReportStatus, Verdict
from app.models.sandbox_artifact import SandboxArtifactKind
from app.plugins.analyzer import joesandbox_report
from app.plugins.analyzer.joesandbox import JoeSandboxCloudAnalyzer
from app.services import sandbox_artifacts
from app.services.observables import classify

_SHA = "e" * 64
_KEY = "joe-test-key-0123456789abcdef0123"
_BASE = "https://jbxcloud.joesecurity.org/api"
_WEB_ID = "1234"

_REPORT = {
    "analysis": {
        "score": 80,
        "confidence": 92,
        "signatures": [
            {"name": "Detected Emotet", "description": "family match", "severity": "high"},
            {"name": "Detected Emotet", "description": "duplicate", "severity": "high"},
        ],
        "network": {
            "contacted_ips": ["203.0.113.9", "not-an-ip"],
            "contacted_domains": ["evil.example.test"],
            "contacted_urls": ["http://evil.example.test/a.bin"],
        },
        "dropped_hashes": ["a" * 64, "short"],
        "screenshots": [{"index": 1}, {"index": 2}],
    }
}


# -- pure reading -----------------------------------------------------------


def test_report_summary_reads_score_signatures_and_network_without_duplicates() -> None:
    summary = joesandbox_report.report_summary(_REPORT)
    assert summary["score"] == 80
    assert summary["confidence"] == 92
    assert [sig["name"] for sig in summary["signatures"]] == ["Detected Emotet"]
    assert summary["ips"] == ["203.0.113.9"]
    assert summary["domains"] == ["evil.example.test"]
    assert summary["urls"] == ["http://evil.example.test/a.bin"]
    assert summary["hashes"] == ["a" * 64]
    assert summary["screenshot_count"] == 2


def test_report_summary_ignores_booleans_as_scores() -> None:
    summary = joesandbox_report.report_summary({"score": True, "analysis": {"score": 5}})
    assert summary["score"] == 5


def test_ioc_list_reads_json_and_refuses_non_json() -> None:
    body = json.dumps({"iocs": {"ip": ["198.51.100.4"], "sha256": ["b" * 64]}}).encode()
    iocs = joesandbox_report.ioc_list(body)
    assert iocs["ips"] == ["198.51.100.4"]
    assert iocs["hashes"] == ["b" * 64]
    assert joesandbox_report.ioc_list(b"<html>not json</html>") == {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
    }


def test_artifact_limits_refuse_empty_and_oversized_bodies() -> None:
    limit = sandbox_artifacts.MAX_BYTES[SandboxArtifactKind.IOC_LIST]
    assert sandbox_artifacts.within_limit(SandboxArtifactKind.IOC_LIST, limit)
    assert not sandbox_artifacts.within_limit(SandboxArtifactKind.IOC_LIST, limit + 1)
    assert not sandbox_artifacts.within_limit(SandboxArtifactKind.IOC_LIST, 0)
    assert not sandbox_artifacts.within_limit("unknown_kind", 10)


# -- the analyzer, on mocks --------------------------------------------------


def _download_handler(
    *, html: bytes, ioc: bytes, screenshots_status: int = 200
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        form = request.content.decode()
        if "type=jsonfixed" in form:
            return httpx.Response(
                200,
                content=json.dumps(_REPORT).encode(),
                headers={"content-type": "application/json"},
            )
        if "type=html" in form:
            return httpx.Response(
                200,
                content=html,
                headers={
                    "content-type": "text/html",
                    "content-disposition": 'attachment; filename="report.html"',
                },
            )
        if "type=iocjson" in form:
            return httpx.Response(200, content=ioc)
        if "type=screenshots" in form:
            return httpx.Response(screenshots_status, content=b"PK\x03\x04zip")
        return httpx.Response(400)

    return handler


@respx.mock
async def test_joe_cloud_keeps_every_download_and_builds_the_native_summary() -> None:
    respx.post(f"{_BASE}/v2/analysis/search").mock(
        return_value=httpx.Response(200, json={"data": [{"webid": _WEB_ID}]})
    )
    respx.post(f"{_BASE}/v2/analysis/info").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "detection": "malicious",
                    "score": 80,
                    "threatname": "Emotet",
                    "classification": "trojan",
                    "status": "finished",
                }
            },
        )
    )
    respx.post(f"{_BASE}/v2/analysis/download").mock(
        side_effect=_download_handler(
            html=b"<html><body>report</body></html>",
            ioc=json.dumps({"ip": ["198.51.100.4"]}).encode(),
        )
    )

    result = await JoeSandboxCloudAnalyzer(secrets={"api_key": _KEY}).execute(classify(_SHA))

    assert result.status is ReportStatus.SUCCESS
    summary = result.summary.as_dict()
    assert summary["verdict"] == Verdict.MALICIOUS.value
    native = summary["extra"]["sandbox"]
    assert native["score"] == 80
    assert native["iocs"]["ips"] == ["198.51.100.4"]
    assert [sig["name"] for sig in native["signatures"]] == ["Detected Emotet"]
    assert native["unavailable"] == []
    kinds = {artifact["kind"] for artifact in result.artifacts}
    assert kinds == {
        SandboxArtifactKind.JSON_REPORT,
        SandboxArtifactKind.HTML_REPORT,
        SandboxArtifactKind.IOC_LIST,
        SandboxArtifactKind.SCREENSHOTS,
    }
    html = next(a for a in result.artifacts if a["kind"] == SandboxArtifactKind.HTML_REPORT)
    assert html["name"] == "report.html"
    assert html["content"] == b"<html><body>report</body></html>"
    # The raw provider JSON stays in the report; the files are not duplicated into it.
    assert "content" not in json.dumps(result.raw_output)


@respx.mock
async def test_a_refused_download_is_reported_as_unavailable_not_as_failure() -> None:
    respx.post(f"{_BASE}/v2/analysis/search").mock(
        return_value=httpx.Response(200, json={"data": [{"webid": _WEB_ID}]})
    )
    respx.post(f"{_BASE}/v2/analysis/info").mock(
        return_value=httpx.Response(200, json={"data": {"detection": "clean"}})
    )
    respx.post(f"{_BASE}/v2/analysis/download").mock(
        side_effect=_download_handler(html=b"<html></html>", ioc=b"{}", screenshots_status=404)
    )

    result = await JoeSandboxCloudAnalyzer(secrets={"api_key": _KEY}).execute(classify(_SHA))

    assert result.status is ReportStatus.SUCCESS
    assert "screenshots" in result.summary.as_dict()["extra"]["sandbox"]["unavailable"]
    assert all(a["kind"] != SandboxArtifactKind.SCREENSHOTS for a in result.artifacts)


def test_sandbox_iocs_feed_the_ioc_set() -> None:
    from types import SimpleNamespace

    from app.models.job import ReportStatus
    from app.services import ioc

    report = SimpleNamespace(
        plugin_type="analyzer",
        plugin_name="joesandbox_cloud",
        status=ReportStatus.SUCCESS,
        summary_data={
            "verdict": Verdict.MALICIOUS.value,
            "extra": {
                "sandbox": {"iocs": {"ips": ["93.184.216.34"], "domains": ["Malware-Host.org"]}}
            },
        },
    )
    job = SimpleNamespace(
        id="j1",
        observable_value="f" * 64,
        created_at=None,
        reports=[report],
    )
    found = ioc._sandbox(job)
    assert {(item.kind, item.value) for item in found} == {
        ("ip", "93.184.216.34"),
        ("domain", "malware-host.org"),
    }
    assert all(item.origin == "sandbox" for item in found)
    report.summary_data["verdict"] = Verdict.CLEAN.value
    assert ioc._sandbox(job) == []


def test_report_summary_reads_the_real_joe_layout() -> None:
    document = {
        "analysis": {
            "product": "CloudBasic",
            "system": "Windows 10 x64",
            "url": "http://example.test/",
            "startdate": "11/12/2026",
            "starttime": "17:37:41",
            "detection": {"malicious": False, "clean": True, "score": 1, "maxscore": 100},
            "confidence": {"score": 5, "maxscore": 5},
            "dropped": {
                "file": [
                    {"name": "a", "malicious": True, "sha256": "A" * 64},
                    {"name": "b", "malicious": False, "sha256": "B" * 64},
                ]
            },
            "contacted": {
                "ips": {
                    "ip": [
                        {"@malicious": "true", "$": "203.0.113.9"},
                        {"@malicious": "false", "$": "192.0.2.1"},
                    ]
                },
                "domains": {"domain": [{"name": "evil.test", "malicious": True, "ip": "x"}]},
                "urls": {"url": [{"name": "http://evil.test/a", "malicious": False}]},
            },
            "signatures": "",
        }
    }
    summary = joesandbox_report.report_summary(document)
    assert summary["score"] == 1
    assert summary["max_score"] == 100
    assert summary["confidence"] == 5
    assert summary["ips"] == ["203.0.113.9", "192.0.2.1"]
    assert summary["urls"] == ["http://evil.test/a"]
    assert summary["iocs"] == {
        "ips": ["203.0.113.9"],
        "domains": ["evil.test"],
        "urls": [],
        "hashes": ["a" * 64],
    }
    assert summary["signatures"] == []
    assert summary["analysed_url"] == "http://example.test/"


def test_report_summary_reads_a_malicious_pdf_report() -> None:
    """Shape of a real malicious PDF run: string signatures wrapped in a dict."""
    document = {
        "analysis": {
            "detection": {"malicious": True, "score": 52, "maxscore": 100},
            "confidence": {"score": 5, "maxscore": 5},
            "dropped": {"file": [{"name": "LOG", "malicious": False, "sha256": "1" * 64}]},
            "contacted": {
                "ips": {"ip": [{"@malicious": "true", "$": "156.227.0.19"}]},
                "domains": {"domain": [{"name": "bad.example", "malicious": True}]},
                "urls": {
                    "url": [
                        {"name": "https://bad.example/go", "malicious": True},
                        {"name": "https://fonts.example/a.woff", "malicious": False},
                    ]
                },
            },
            "signatures": {
                "signare": [
                    "Joe Sandbox ML detected suspicious webpage",
                    "AI detected malicious page (phishing or scam)",
                ]
            },
        }
    }
    summary = joesandbox_report.report_summary(document)
    assert summary["score"] == 52
    assert [sig["name"] for sig in summary["signatures"]] == [
        "Joe Sandbox ML detected suspicious webpage",
        "AI detected malicious page (phishing or scam)",
    ]
    assert summary["iocs"] == {
        "ips": ["156.227.0.19"],
        "domains": ["bad.example"],
        "urls": ["https://bad.example/go"],
        "hashes": [],
    }
    # Clean dropped files (browser caches, logs) are not listed as hashes.
    assert summary["hashes"] == []
