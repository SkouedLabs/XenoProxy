"""Splunk lookup: match the observable against the lookup tables of your Splunk instance.

Each configured lookup is a CSV table already loaded in Splunk (a threat list, an
asset inventory, a customer list). The analyzer runs one exact-match search per lookup
and gives the verdict the operator chose for that lookup: a threat feed says Malicious,
an allow-list says Clean, an inventory says Unknown (context only).

Configuration is one string, `lookup:field:verdict`, comma-separated, for example
`threat_ips:ip:malicious,corp_assets:ip:unknown`. Names are checked against a strict
pattern and never taken from the observable, and the observable is compared with
`where field="value"` (an exact match, so `*` is not a wildcard) with backslashes and
quotes escaped.

The search runs as a one-shot job, read through the REST management port with a Splunk
authentication token. It does not index or write anything.

Contract note: exercised against mocks only, following Splunk's `services/search/jobs`
oneshot response (`results` as a list of rows). Not yet checked against a live instance.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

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

_MAX_LOOKUPS = 10
_MAX_ROWS = 5
_MAX_COLUMNS = 12
_MAX_CELL = 200
_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_APP = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_VERDICTS = {"unknown", "clean", "suspicious", "malicious"}
_SEVERITY = {"unknown": 0, "clean": 1, "suspicious": 2, "malicious": 3}


def parse_lookups(raw: str) -> list[dict[str, str]]:
    """Read `lookup:field:verdict` entries; drop malformed ones rather than guess."""
    entries: list[dict[str, str]] = []
    for part in str(raw or "").split(","):
        pieces = [piece.strip() for piece in part.split(":")]
        if len(pieces) != 3:
            continue
        name, field, verdict = pieces
        verdict = verdict.lower()
        if not _NAME.match(name) or not _FIELD.match(field) or verdict not in _VERDICTS:
            continue
        entries.append({"name": name, "field": field, "verdict": verdict})
    return entries[:_MAX_LOOKUPS]


def build_search(lookup: str, field: str, value: str, limit: int) -> str:
    """The SPL for one exact match. The value is escaped, never interpolated raw."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'| inputlookup {lookup} | where {field}="{escaped}" | head {limit}'


def _cell(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    return text if len(text) <= _MAX_CELL else text[: _MAX_CELL - 1] + "…"


def _rows(results: list[Any]) -> tuple[list[str], list[list[Any]]]:
    rows = [row for row in results if isinstance(row, dict)][:_MAX_ROWS]
    columns: list[str] = []
    for row in rows:
        for key in row:
            if key not in columns and not str(key).startswith("_"):
                columns.append(str(key))
    columns = columns[:_MAX_COLUMNS]
    return columns, [[_cell(row.get(column)) for column in columns] for row in rows]


@register
class SplunkLookupAnalyzer(BaseAnalyzer):
    """Look the observable up in the Splunk lookup tables the operator names."""

    name = "splunk_lookup"
    label = "Splunk lookup"
    description = "Exact matches of this observable in the Splunk lookup tables you chose."
    supported_types: ClassVar[tuple[ObservableType, ...]] = (
        ObservableType.IP,
        ObservableType.DOMAIN,
        ObservableType.URL,
        ObservableType.HASH,
        ObservableType.GENERIC,
    )
    secrets: ClassVar[tuple[SecretSpec, ...]] = (
        SecretSpec(
            "base_url",
            "Management URL",
            help_text="The REST management port, for example https://splunk.internal:8089",
        ),
        SecretSpec(
            "api_token",
            "Authentication token",
            help_text="A Splunk token with read access to the lookups and the search role.",
        ),
    )
    options_schema: ClassVar[dict[str, Any]] = {
        "lookups": {
            "type": "string",
            "default": "",
            "label": (
                "Lookups to search, as lookup:field:verdict, comma-separated "
                "(verdict: clean, suspicious, malicious or unknown)"
            ),
        },
        "app": {
            "type": "string",
            "default": "search",
            "label": "Splunk app that holds the lookups",
        },
        "max_results": {
            "type": "integer",
            "default": _MAX_ROWS,
            "label": "Rows kept per lookup",
        },
        "allow_private_target": {
            "type": "boolean",
            "default": True,
            "label": "Allow the Splunk instance on a private network",
        },
    }
    provider = ProviderInfo(
        name="Splunk (self-hosted or Cloud)",
        url="https://www.splunk.com/",
        api_base_url="{management URL}/servicesNS/nobody/{app}/search/jobs",
        credential_url="",
        credential_hint="Settings, Tokens, create a token for a user that can read the lookups.",
        free_tier="Commercial platform; the search quota is set by your licence.",
        rate_limit="Set by your Splunk concurrency limits.",
        notes=(
            "One exact-match search per configured lookup. Nothing is indexed or written; the "
            "search is read-only."
        ),
        self_hosted=True,
    )
    max_tlp = Tlp.AMBER
    default_timeout = 60
    default_cache_ttl = 3600
    documentation_url = "https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTsearch"
    maturity = "alpha"

    def _base_url(self) -> str:
        base = str(self.secret("base_url") or "").strip().rstrip("/")
        if not base:
            raise PluginConfigurationError("Set the management URL of your Splunk instance.")
        return base

    def _app(self) -> str:
        app = str(self.option("app", "search") or "search").strip()
        return app if _APP.match(app) else "search"

    def _limit(self) -> int:
        try:
            return max(1, min(int(self.option("max_results", _MAX_ROWS)), 50))
        except (TypeError, ValueError):
            return _MAX_ROWS

    async def _search(self, base: str, spl: str) -> http_client.HttpResult:
        return await http_client.post(
            f"{base}/servicesNS/nobody/{self._app()}/search/jobs",
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.secret('api_token')}",
            },
            data={
                "search": spl,
                "exec_mode": "oneshot",
                "output_mode": "json",
                "count": self._limit(),
            },
            timeout=self.timeout,
            allow_private=bool(self.option("allow_private_target", True)),
        )

    async def run(self, observable: Observable) -> PluginResult:
        base = self._base_url()
        lookups = parse_lookups(str(self.option("lookups", "") or ""))
        if not lookups:
            raise PluginConfigurationError(
                "Set at least one lookup in the form lookup:field:verdict."
            )
        value = observable.value
        if any(ch in value for ch in "\r\n\x00"):
            return self.failed("The observable holds characters Splunk cannot search for.")

        hits: list[dict[str, Any]] = []
        errors: list[str] = []
        for entry in lookups:
            spl = build_search(entry["name"], entry["field"], value, self._limit())
            response = await self._search(base, spl)
            if response.status_code in (401, 403):
                raise PluginQuotaError("Splunk rejected the authentication token.")
            if response.status_code == 429:
                raise PluginQuotaError("Splunk returned HTTP 429.")
            if not response.ok:
                errors.append(f"{entry['name']}: HTTP {response.status_code}")
                continue
            body = response.json_body if isinstance(response.json_body, dict) else {}
            results = body.get("results")
            if not isinstance(results, list):
                errors.append(f"{entry['name']}: unreadable answer")
                continue
            columns, rows = _rows(results)
            if not rows:
                continue
            hits.append(
                {
                    "lookup": entry["name"],
                    "field": entry["field"],
                    "verdict": entry["verdict"],
                    "matches": len(results),
                    "columns": columns,
                    "rows": rows,
                }
            )

        if not hits and errors and len(errors) == len(lookups):
            return self.failed("Splunk could not search any lookup: " + "; ".join(errors)[:300])

        raw = {"value": value, "hits": hits, "errors": errors}
        if not hits:
            return self.not_found("No configured Splunk lookup holds this observable.")

        verdict = Verdict(max((hit["verdict"] for hit in hits), key=_SEVERITY.__getitem__))
        names = ", ".join(hit["lookup"] for hit in hits[:3])
        more = f" and {len(hits) - 3} more" if len(hits) > 3 else ""
        return self.ok(
            raw,
            PluginSummary(
                verdict=verdict,
                headline=(
                    f"Found in {len(hits)} lookup{'s' if len(hits) > 1 else ''}: {names}{more}"
                ),
                extra={"hits": hits, "errors": errors},
            ),
        )
