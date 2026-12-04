"""The screenshot analyzer: which addresses it tries, what it keeps, and when it refuses.

The browser service is replaced by a stub that answers with a PNG built the way the
service builds one. Nothing here starts a browser or reaches the network.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace
from typing import Any

import pytest

from app.core import http_client
from app.models.job import ObservableType, ReportStatus, Tlp, Verdict
from app.plugins.analyzer import screenshot as module
from app.services import captures
from app.services.observables import Observable


def _png(width: int = 640, height: int = 480) -> bytes:
    return (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\x0dIHDR"
        + struct.pack(">II", width, height)
        + b"\x08\x06\x00\x00\x00"
        + b"\x00" * 16
    )


def _reply(final_url: str = "", title: str = "Example") -> dict[str, Any]:
    return {
        "image": _png(),
        "width": 640,
        "height": 480,
        "final_url": final_url,
        "title": title,
        "blocked_requests": 2,
    }


def _analyzer() -> module.ScreenshotAnalyzer:
    return module.ScreenshotAnalyzer(job_tlp=Tlp.AMBER)


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "get_settings", lambda: SimpleNamespace(capture_enabled=True))
    monkeypatch.setattr(http_client, "validate_destination", lambda url, **_: None)
    monkeypatch.setattr(http_client, "capture_proxy", lambda tlp: None)


def test_it_is_declared_for_urls_and_domains_at_amber() -> None:
    assert module.ScreenshotAnalyzer.name == "screenshot"
    assert module.ScreenshotAnalyzer.supported_types == (
        ObservableType.URL,
        ObservableType.DOMAIN,
    )
    assert module.ScreenshotAnalyzer.max_tlp is Tlp.AMBER
    # A picture is never reused across jobs, so the cache is off for it.
    assert module.ScreenshotAnalyzer.default_cache_ttl == 0


@pytest.mark.asyncio
async def test_it_is_skipped_when_captures_are_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "get_settings", lambda: SimpleNamespace(capture_enabled=False))
    result = await _analyzer().run(Observable("https://example.com/", ObservableType.URL))
    assert result.status is ReportStatus.SKIPPED
    assert "XENOPROXY_CAPTURES" in (result.error or "")


def test_a_domain_is_tried_over_https_then_http() -> None:
    urls = module.ScreenshotAnalyzer._candidates(Observable("example.com", ObservableType.DOMAIN))
    assert urls == ["https://example.com/", "http://example.com/"]


def test_a_url_without_a_scheme_is_taken_as_https() -> None:
    urls = module.ScreenshotAnalyzer._candidates(
        Observable("example.com/login", ObservableType.URL)
    )
    assert urls == ["https://example.com/login"]


def test_a_non_web_scheme_is_refused() -> None:
    with pytest.raises(Exception, match="http"):
        module.ScreenshotAnalyzer._candidates(Observable("ftp://example.com/", ObservableType.URL))


@pytest.mark.asyncio
async def test_a_capture_is_returned_with_its_image_and_no_verdict(
    monkeypatch: pytest.MonkeyPatch, enabled: None
) -> None:
    async def fake_capture(url: str, proxy: Any) -> dict[str, Any]:
        assert url == "https://example.com/"
        return _reply(final_url="https://example.com/")

    monkeypatch.setattr(captures, "capture_page", fake_capture)
    result = await _analyzer().run(Observable("example.com", ObservableType.DOMAIN))

    assert result.status is ReportStatus.SUCCESS
    assert result.summary.verdict is Verdict.UNKNOWN
    assert result.capture is not None
    assert result.capture["requested_url"] == "https://example.com/"
    assert result.capture["image"].startswith(b"\x89PNG")
    # The bytes never reach the report's raw output.
    assert "image" not in (result.raw_output or {})
    assert result.raw_output is not None
    assert result.raw_output["width"] == 640


@pytest.mark.asyncio
async def test_a_domain_falls_back_to_http_when_https_cannot_be_captured(
    monkeypatch: pytest.MonkeyPatch, enabled: None
) -> None:
    calls: list[str] = []

    async def fake_capture(url: str, proxy: Any) -> dict[str, Any]:
        calls.append(url)
        if url.startswith("https://"):
            raise captures.CaptureError("The page did not load.")
        return _reply(final_url=url)

    monkeypatch.setattr(captures, "capture_page", fake_capture)
    result = await _analyzer().run(Observable("example.com", ObservableType.DOMAIN))

    assert calls == ["https://example.com/", "http://example.com/"]
    assert result.status is ReportStatus.SUCCESS
    assert result.capture is not None
    assert result.capture["requested_url"] == "http://example.com/"


@pytest.mark.asyncio
async def test_a_failed_capture_reports_the_service_reason(
    monkeypatch: pytest.MonkeyPatch, enabled: None
) -> None:
    async def fake_capture(url: str, proxy: Any) -> dict[str, Any]:
        raise captures.CaptureError("The screenshot service did not answer.")

    monkeypatch.setattr(captures, "capture_page", fake_capture)
    result = await _analyzer().run(Observable("https://example.com/", ObservableType.URL))

    assert result.status is ReportStatus.FAILED
    assert result.error == "The screenshot service did not answer."
    assert result.capture is None


@pytest.mark.asyncio
async def test_a_refused_destination_is_skipped_and_never_visited(
    monkeypatch: pytest.MonkeyPatch, enabled: None
) -> None:
    def refuse(url: str, **_: Any) -> None:
        raise http_client.OutboundRequestError("the address is on a private network")

    async def must_not_run(url: str, proxy: Any) -> dict[str, Any]:
        raise AssertionError("a refused destination must not be visited")

    monkeypatch.setattr(http_client, "validate_destination", refuse)
    monkeypatch.setattr(captures, "capture_page", must_not_run)
    result = await _analyzer().run(Observable("https://internal.example/", ObservableType.URL))

    assert result.status is ReportStatus.SKIPPED
    assert "private network" in (result.error or "")


@pytest.mark.asyncio
async def test_a_redirect_to_a_refused_destination_discards_the_image(
    monkeypatch: pytest.MonkeyPatch, enabled: None
) -> None:
    def validate(url: str, **_: Any) -> None:
        if "internal" in url:
            raise http_client.OutboundRequestError("the address is on a private network")

    async def fake_capture(url: str, proxy: Any) -> dict[str, Any]:
        return _reply(final_url="https://internal.example/")

    monkeypatch.setattr(http_client, "validate_destination", validate)
    monkeypatch.setattr(captures, "capture_page", fake_capture)
    result = await _analyzer().run(Observable("https://example.com/", ObservableType.URL))

    assert result.status is ReportStatus.SKIPPED
    assert result.capture is None
