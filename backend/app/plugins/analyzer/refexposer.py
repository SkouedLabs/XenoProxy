"""RefExposer: what your own referentials already know about an observable.

RefExposer is the team's internal search over its reference tables (asset
inventories, allow-lists, past incidents, customer lists). The analyzer asks it
for the observable and lists the referentials that hold a match, with the matching
rows, so an analyst sees "this IP is the VPN gateway of customer X" next to the
threat intelligence.

A match is context, not a verdict: being in an internal table says nothing about
maliciousness by itself. The verdict is therefore Unknown unless the operator says
otherwise. The operator keeps a watch list (Admin, RefExposer): the referentials
Xeno may look at, each with the verdict a match gives (an allow-list says Clean, a
blocklist says Malicious). When several watched referentials match, the most severe
verdict wins. With an empty watch list the older `referentials` and `hit_verdict`
options apply to every match.

The instance is self-hosted, so its address is an option and private addresses are
allowed by default. The token is read-only and only sees the referentials it was
granted.

Contract note: exercised against mocks only, following RefExposer's
`GET /api/search?q=&limit=` response.
"""

from __future__ import annotations

from typing import Any, ClassVar
from urllib.parse import quote

from app.core import http_client
from app.models.job import ObservableType, Tlp, Verdict
from app.plugins.base.analyzer import BaseAnalyzer
from app.plugins.base.plugin import (
    PluginConfigurationError,
    PluginQuotaError,
    PluginResult,
    PluginSummary,
    ProviderInfo,
    SecretSpec,
)
from app.plugins.base.registry import register
from app.services.observables import Observable

_MAX_ROWS = 5
_MAX_COLUMNS = 12
_MAX_CELL = 200
_ALLOWED_HIT_VERDICTS = {"unknown", "clean", "suspicious", "malicious"}
_SEVERITY = {"unknown": 0, "clean": 1, "suspicious": 2, "malicious": 3}


def parse_watchlist(raw: Any) -> list[dict[str, str]]:
    """The stored watch list, cleaned: one entry per referential id, a known verdict each."""
    entries: dict[str, dict[str, str]] = {}
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            ident = str(item.get("id") or "").strip()
            if not ident or len(ident) > 128:
                continue
            verdict = str(item.get("verdict") or "unknown").lower()
            if verdict not in _ALLOWED_HIT_VERDICTS:
                verdict = "unknown"
            entries[ident.lower()] = {
                "id": ident,
                "name": str(item.get("name") or ident)[:200],
                "verdict": verdict,
            }
    return list(entries.values())


def _wanted(raw: Any) -> set[str] | None:
    """The referential ids or names to keep, or None for all of them."""
    text = str(raw or "").strip()
    if not text or text.lower() == "all":
        return None
    return {part.strip().lower() for part in text.split(",") if part.strip()}


def _cell(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    return text if len(text) <= _MAX_CELL else text[: _MAX_CELL - 1] + "…"


def _referential(entry: dict[str, Any], base: str) -> dict[str, Any]:
    columns = [str(c) for c in (entry.get("columns") or [])][:_MAX_COLUMNS]
    rows: list[list[Any]] = []
    for row in (entry.get("rows") or [])[:_MAX_ROWS]:
        if isinstance(row, dict):
            rows.append([_cell(row.get(column)) for column in columns])
        elif isinstance(row, (list, tuple)):
            rows.append([_cell(value) for value in row[:_MAX_COLUMNS]])
    total = entry.get("total")
    ident = str(entry.get("id") or "")
    return {
        "id": ident,
        "name": str(entry.get("name") or ident),
        "category": entry.get("category"),
        "key": entry.get("key"),
        "total": total if isinstance(total, int) and not isinstance(total, bool) else len(rows),
        "total_capped": bool(entry.get("total_capped")),
        "columns": columns,
        "rows": rows,
        "url": f"{base}/r/{quote(ident, safe='')}" if ident else None,
    }


@register
class RefExposerAnalyzer(BaseAnalyzer):
    """Search your RefExposer referentials for the observable."""

    name = "refexposer"
    label = "RefExposer"
    description = "What your own RefExposer referentials hold about this observable."
    supported_types: ClassVar[tuple[ObservableType, ...]] = tuple(ObservableType)
    secrets: ClassVar[tuple[SecretSpec, ...]] = (
        SecretSpec(
            "api_token",
            "API token",
            required=True,
            help_text="A RefExposer token (rfx_…). It only sees the referentials it can read.",
            placeholder="rfx_…",
        ),
    )
    options_schema: ClassVar[dict[str, Any]] = {
        "base_url": {
            "type": "string",
            "default": "",
            "label": "Base URL of your RefExposer instance, for example https://refexposer.internal",
        },
        "referentials": {
            "type": "string",
            "default": "all",
            "label": (
                "Referentials to search when the watch list is empty: "
                "all, or a comma-separated list of ids or names"
            ),
        },
        "hit_verdict": {
            "type": "string",
            "default": "unknown",
            "enum": ["unknown", "clean", "suspicious", "malicious"],
            "label": "Verdict given on a match when the watch list is empty",
        },
        "watchlist": {
            "type": "array",
            "default": [],
            "hidden": True,
            "label": "Watched referentials and their verdicts (managed in Admin, RefExposer)",
        },
        "max_results": {
            "type": "integer",
            "default": 5,
            "label": "Rows kept per referential",
        },
        "allow_private_target": {
            "type": "boolean",
            "default": True,
            "label": "Allow the instance on a private network",
        },
    }
    provider = ProviderInfo(
        name="RefExposer (self-hosted)",
        url="",
        api_base_url="{base_url}/api/search",
        credential_url="",
        credential_hint="Your RefExposer instance, in the token settings.",
        free_tier="Self-hosted; there is no quota to run into.",
        rate_limit="None set by RefExposer; bounded by your instance.",
        notes=(
            "Read-only search over the referentials the token may read. "
            "The base URL is required and is read from the analyzer options."
        ),
        self_hosted=True,
    )
    max_tlp = Tlp.AMBER
    default_timeout = 20
    default_cache_ttl = 3600
    documentation_url = ""
    maturity = "alpha"

    def _base_url(self) -> str:
        base = str(self.option("base_url", "") or "").strip().rstrip("/")
        if not base:
            raise PluginConfigurationError(
                "Set the base URL of your RefExposer instance in the analyzer options."
            )
        return base

    async def list_referentials(self) -> list[dict[str, Any]]:
        """The referentials this token may read, as RefExposer lists them."""
        base = self._base_url()
        response = await http_client.get(
            f"{base}/api/referentials",
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.secret('api_token')}",
            },
            timeout=self.timeout,
            allow_private=bool(self.option("allow_private_target", True)),
        )
        if response.status_code in (401, 403):
            raise PluginQuotaError("RefExposer rejected the API token.")
        if not response.ok or not isinstance(response.json_body, list):
            raise PluginConfigurationError(
                f"RefExposer did not return its referentials (HTTP {response.status_code})."
            )
        available: list[dict[str, Any]] = []
        for entry in response.json_body:
            if not isinstance(entry, dict) or not entry.get("id"):
                continue
            rows = entry.get("rows", entry.get("row_count"))
            available.append(
                {
                    "id": str(entry["id"]),
                    "name": str(entry.get("name") or entry["id"]),
                    "category": entry.get("category"),
                    "rows": rows if isinstance(rows, int) and not isinstance(rows, bool) else None,
                    "description": str(entry.get("description") or "")[:300],
                }
            )
        return sorted(available, key=lambda item: item["name"].lower())

    async def run(self, observable: Observable) -> PluginResult:
        base = self._base_url()
        allow_private = bool(self.option("allow_private_target", True))
        watchlist = {w["id"].lower(): w for w in parse_watchlist(self.option("watchlist", []))}
        try:
            per_ref = max(1, min(int(self.option("max_results", _MAX_ROWS)), 50))
        except (TypeError, ValueError):
            per_ref = _MAX_ROWS
        hit_name = str(self.option("hit_verdict", "unknown") or "unknown").lower()
        hit_name_default = hit_name if hit_name in _ALLOWED_HIT_VERDICTS else "unknown"

        response = await http_client.get(
            f"{base}/api/search",
            params={"q": observable.value, "limit": per_ref},
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.secret('api_token')}",
            },
            timeout=self.timeout,
            allow_private=allow_private,
        )
        if response.status_code == 429:
            raise PluginQuotaError("RefExposer returned HTTP 429.")
        if response.status_code in (401, 403):
            raise PluginQuotaError("RefExposer rejected the API token.")
        if response.status_code == 404:
            return self.not_found("RefExposer has no search endpoint at this address.")
        if not response.ok:
            return self.provider_http_error(response.status_code)

        body = response.json_body if isinstance(response.json_body, dict) else {}
        results = body.get("results")
        if not isinstance(results, list):
            return self.failed("RefExposer returned an unreadable answer.")

        wanted = None if watchlist else _wanted(self.option("referentials", "all"))
        hits: list[dict[str, Any]] = []
        for entry in results:
            if not isinstance(entry, dict) or entry.get("error"):
                continue
            watched = watchlist.get(str(entry.get("id") or "").lower())
            if watchlist and watched is None:
                continue
            if wanted is not None and not (
                str(entry.get("id") or "").lower() in wanted
                or str(entry.get("name") or "").lower() in wanted
            ):
                continue
            total = entry.get("total")
            if not entry.get("rows") and not (isinstance(total, int) and total > 0):
                continue
            hit = _referential(entry, base)
            hit["verdict"] = watched["verdict"] if watched else hit_name_default
            hits.append(hit)

        raw = {"q": observable.value, "referentials": hits}
        if not hits:
            return self.not_found("No referential holds this observable.")

        verdict = Verdict(max((hit["verdict"] for hit in hits), key=_SEVERITY.__getitem__))
        names = ", ".join(hit["name"] for hit in hits[:3])
        more = f" and {len(hits) - 3} more" if len(hits) > 3 else ""
        return self.ok(
            raw,
            PluginSummary(
                verdict=verdict,
                tags=sorted({str(hit["category"]) for hit in hits if hit.get("category")}),
                headline=(
                    f"Found in {len(hits)} referential{'s' if len(hits) > 1 else ''}: {names}{more}"
                ),
                links=[
                    {"label": f"Open {hit['name']}", "url": hit["url"]}
                    for hit in hits
                    if hit.get("url")
                ],
                extra={"referentials": hits},
            ),
        )
