"""Screenshot: a picture of a web page, taken by this instance and kept with the job.

The browser runs in the screenshot service on the internal capture network, and the
analyzer only runs when the instance enables captures (`XENOPROXY_CAPTURES`). The
request leaves through the proxy profile assigned to `screenshot`, as any page request
would: the destination is checked before the visit and again where the page ended up.

The picture carries no verdict. A page that renders is not thereby clean, so the
analyzer reports Unknown and the image is shown beside the other findings.

A domain is tried over https first and over http only if https could not be captured.
"""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, ClassVar

from app.core import http_client
from app.core.config import get_settings
from app.core.errors import ValidationFailedError
from app.models.job import ObservableType, Tlp, Verdict
from app.plugins.base.analyzer import BaseAnalyzer
from app.plugins.base.plugin import PluginResult, PluginSummary, ProviderInfo
from app.plugins.base.registry import register
from app.services import captures
from app.services.observables import Observable, hostname_of


@register
class ScreenshotAnalyzer(BaseAnalyzer):
    """Captures the page in a headless browser on this instance."""

    name = "screenshot"
    label = "Screenshot"
    description = "Takes a picture of the web page on this instance and keeps it with the job."
    supported_types: ClassVar[tuple[ObservableType, ...]] = (
        ObservableType.URL,
        ObservableType.DOMAIN,
    )
    provider = ProviderInfo(
        name="Screenshot service (this instance)",
        api_base_url="(internal: screenshot service)",
        free_tier="Local; no account.",
        rate_limit="None; bounded by the analyzer timeout.",
        notes=(
            "Needs XENOPROXY_CAPTURES=true and the screenshot service. The page is loaded "
            "through the proxy profile assigned to 'screenshot', and a TLP:RED job is "
            "never captured."
        ),
    )
    # The page is loaded from a third-party site, which is what an AMBER analyzer does.
    max_tlp = Tlp.AMBER
    free_tier = True
    # The service's navigation budget is 90 seconds; the margin is for the queue.
    default_timeout = 120
    # A picture belongs to the job it was taken for. A cached one would point at an
    # image that another job owns, so a screenshot is never reused.
    default_cache_ttl = 0
    maturity = "alpha"

    async def run(self, observable: Observable) -> PluginResult:
        if not get_settings().capture_enabled:
            return self.skipped(
                "Screenshots are not enabled on this instance (XENOPROXY_CAPTURES is off)."
            )
        try:
            candidates = self._candidates(observable)
        except ValidationFailedError as exc:
            return self.failed(str(exc))

        last_error = ""
        for url in candidates:
            try:
                await asyncio.to_thread(http_client.validate_destination, url)
                proxy = http_client.capture_proxy(self.job_tlp)
            except http_client.OutboundRequestError as exc:
                return self.skipped(f"Not captured: {exc}.")

            try:
                reply = await captures.capture_page(url, proxy)
            except captures.CaptureError as exc:
                last_error = str(exc)
                continue

            final_url = reply["final_url"]
            if final_url and final_url != url:
                try:
                    await asyncio.to_thread(http_client.validate_destination, final_url)
                except http_client.OutboundRequestError as exc:
                    return self.skipped(
                        f"Not kept: the page redirected to a refused destination ({exc})."
                    )
            return self._done(url, reply)

        return self.failed(last_error or "The page could not be captured.")

    @staticmethod
    def _candidates(observable: Observable) -> list[str]:
        """The addresses to try, in order. Each one is checked by the API's own rule."""
        if observable.type is ObservableType.URL:
            value = observable.value.strip()
            if "://" not in value:
                value = f"https://{value}"
            return [captures.check_submitted_url(value)]
        host = hostname_of(observable).strip()
        if not host:
            raise ValidationFailedError("The domain has no host name.")
        return [
            captures.check_submitted_url(f"https://{host}/"),
            captures.check_submitted_url(f"http://{host}/"),
        ]

    def _done(self, url: str, reply: dict[str, Any]) -> PluginResult:
        width = reply["width"]
        height = reply["height"]
        title = str(reply["title"] or "")
        headline = f"Page captured at {width} x {height}" + (f": {title}" if title else "")
        image = reply["image"]
        assert isinstance(image, bytes)
        raw = {
            "requested_url": url,
            "final_url": reply["final_url"],
            "title": title,
            "width": width,
            "height": height,
            "blocked_requests": reply["blocked_requests"],
            "image_bytes": len(image),
            "image_sha256": hashlib.sha256(image).hexdigest(),
        }
        summary = PluginSummary(
            verdict=Verdict.UNKNOWN,
            headline=headline,
            extra={
                "final_url": reply["final_url"],
                "title": title,
                "blocked_requests": reply["blocked_requests"],
            },
        )
        result = self.ok(raw, summary)
        result.capture = {**reply, "requested_url": url}
        return result
