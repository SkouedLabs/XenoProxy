"""RefExposer export connector (alpha).

Writes the verdict of an analysed observable into an internal referential of a
RefExposer instance, so the rest of the team can search it there. RefExposer has no
observation-ingest API: the connector uses an internal referential and its records
API, one row per observable (the key), updated in place on every new analysis.

The referential is created by the connector when it is missing, which needs a token
whose account is an administrator or an advanced user. By default only malicious and
suspicious verdicts are pushed.

Contract note: exercised against mocked RefExposer responses only, never a live
instance. A TLP:RED job is exported only when the instance is on a private network.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import quote

from app.core import http_client
from app.models.job import ObservableType, Tlp, Verdict
from app.plugins.base.connector import BaseConnector
from app.plugins.base.plugin import (
    JobContext,
    PluginConfigurationError,
    PluginResult,
    PluginSummary,
    ProviderInfo,
    SecretSpec,
)
from app.plugins.base.registry import register

DEFAULT_REFERENTIAL_ID = "xenoproxy-verdicts"
_VERDICT_NAMES = {v.value for v in Verdict}

_COLUMNS: list[dict[str, Any]] = [
    {"name": "observable", "type": "text", "required": True, "description": "Analysed value"},
    {"name": "type", "type": "text", "description": "Observable type"},
    {"name": "verdict", "type": "text", "description": "Aggregated verdict"},
    {"name": "tlp", "type": "text", "description": "TLP of the analysis"},
    {"name": "tags", "type": "text", "description": "Tags of the job, comma-separated"},
    {"name": "sources", "type": "integer", "description": "Analyzers that answered"},
    {"name": "analysed_at", "type": "datetime", "description": "Last analysis"},
    {"name": "job_id", "type": "text", "description": "XenoProxy job"},
]


def parse_verdicts(raw: Any) -> set[str]:
    """The verdicts to push, from a comma-separated option; unknown names are dropped."""
    if isinstance(raw, str):
        items = raw.split(",")
    elif isinstance(raw, list):
        items = [str(item) for item in raw]
    else:
        items = []
    return {item.strip().lower() for item in items if item.strip().lower() in _VERDICT_NAMES}


def referential_definition(ref_id: str, name: str) -> dict[str, Any]:
    """The body that creates the internal referential."""
    return {
        "id": ref_id,
        "name": name,
        "description": "Verdicts pushed by XenoProxy. One row per analysed observable.",
        "category": "XenoProxy",
        "tags": ["xenoproxy"],
        "key": "observable",
        "columns": _COLUMNS,
        "search_columns": ["observable", "verdict", "tags"],
    }


@register
class RefExposerExportConnector(BaseConnector):
    """Pushes the verdict of each analysis into an internal RefExposer referential."""

    name = "refexposer_export"
    label = "RefExposer export"
    description = "Writes the observable and its verdict into a RefExposer internal referential."
    supported_types: ClassVar[tuple[ObservableType, ...]] = tuple(ObservableType)
    secrets: ClassVar[tuple[SecretSpec, ...]] = (
        SecretSpec(
            "api_token",
            "API token",
            help_text=(
                "A RefExposer token (rfx_…) of an administrator or advanced account: it "
                "creates the referential and writes its rows."
            ),
        ),
    )
    options_schema: ClassVar[dict[str, Any]] = {
        "trusted_internal": {
            "type": "boolean",
            "default": True,
            "label": "Trusted internal RefExposer: receives every TLP, RED on a private address",
        },
        "base_url": {
            "type": "string",
            "default": "",
            "label": "RefExposer address, for example https://refexposer.example.com",
        },
        "referential_id": {
            "type": "string",
            "default": DEFAULT_REFERENTIAL_ID,
            "label": "Identifier of the referential that receives the verdicts",
        },
        "referential_name": {
            "type": "string",
            "default": "XenoProxy verdicts",
            "label": "Name of the referential when it is created",
        },
        "verdicts": {
            "type": "string",
            "default": "malicious,suspicious",
            "label": "Verdicts to push, comma-separated (clean, suspicious, malicious, unknown)",
        },
        "allow_private_target": {
            "type": "boolean",
            "default": True,
            "label": "Allow a RefExposer instance on the internal network",
        },
    }
    provider = ProviderInfo(
        name="RefExposer (self-hosted)",
        url="",
        api_base_url="{base_url}/api/referentials/{id}/records",
        credential_url="",
        credential_hint="RefExposer: your account, API tokens (administrator or advanced role)",
        free_tier="Self-hosted.",
        notes=(
            "Do not put this referential in the analyzer watch list: Xeno would find its own "
            "verdicts and call them a match."
        ),
        self_hosted=True,
    )
    max_tlp = Tlp.AMBER
    trusted_internal_max_tlp = Tlp.RED
    default_timeout = 30
    default_cache_ttl = 0
    documentation_url = ""
    maturity = "alpha"
    run_on_partial_failure = True

    def _base_url(self) -> str:
        base = str(self.option("base_url", "") or "").strip().rstrip("/")
        if not base:
            raise PluginConfigurationError("The RefExposer address is not configured.")
        return base

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.secret('api_token')}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    async def _ensure_referential(self, base: str, ref_id: str) -> PluginResult | None:
        """Create the referential when absent. Return a failure, or None when it is there."""
        allow_private = bool(self.option("allow_private_target", True))
        listing = await http_client.get(
            f"{base}/api/referentials",
            headers=self._headers(),
            timeout=self.timeout,
            allow_private=allow_private,
        )
        if not listing.ok:
            return self.provider_http_error(listing.status_code)
        entries = listing.json_body
        if not isinstance(entries, list):
            return self.failed("RefExposer returned an unexpected referential list.")
        if any(
            isinstance(e, dict) and str(e.get("id", "")).lower() == ref_id.lower() for e in entries
        ):
            return None
        name = str(self.option("referential_name", "") or "XenoProxy verdicts")[:200]
        created = await http_client.post(
            f"{base}/api/internal-referentials",
            headers=self._headers(),
            json=referential_definition(ref_id, name),
            timeout=self.timeout,
            allow_private=allow_private,
        )
        if created.status_code == 409 or created.ok:
            return None  # 409: it exists but this token may not list it
        if created.status_code == 403:
            return self.failed(
                "RefExposer refused to create the referential: the token must belong to an "
                "administrator or advanced account."
            )
        return self.provider_http_error(created.status_code)

    async def run(self, context: JobContext) -> PluginResult:
        wanted = parse_verdicts(self.option("verdicts", "malicious,suspicious"))
        if context.verdict.value not in wanted:
            return self.skipped(f"the {context.verdict.value} verdict is not set to be exported")

        base = self._base_url()
        refusal = await self.internal_only_refusal(base)
        if refusal:
            return self.skipped(refusal)
        ref_id = str(self.option("referential_id", "") or DEFAULT_REFERENTIAL_ID).strip()

        problem = await self._ensure_referential(base, ref_id)
        if problem is not None:
            return problem

        observable = context.observable
        row = {
            "observable": observable.value,
            "type": observable.type.value,
            "verdict": context.verdict.value,
            "tlp": context.tlp.value,
            "tags": ", ".join(context.tags),
            "sources": len(context.successful_reports()),
            "analysed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S"),
            "job_id": str(context.job_id),
        }
        key = quote(observable.value, safe="")
        response = await http_client.request(
            "PUT",
            f"{base}/api/referentials/{quote(ref_id, safe='')}/records/{key}",
            headers=self._headers(),
            json=row,
            timeout=self.timeout,
            allow_private=bool(self.option("allow_private_target", True)),
        )
        if not response.ok:
            return self.provider_http_error(response.status_code)

        return self.ok(
            {"referential": ref_id, "observable": observable.value},
            PluginSummary(
                verdict=context.verdict,
                score=None,
                tags=[],
                headline=f"Recorded in RefExposer referential '{ref_id}'.",
                links=[
                    {"label": "Open in RefExposer", "url": f"{base}/r/{quote(ref_id, safe='')}"}
                ],
                extra={"referential_id": ref_id},
            ),
        )
