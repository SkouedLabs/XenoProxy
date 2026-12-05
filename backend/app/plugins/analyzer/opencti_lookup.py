"""OpenCTI lookup: what the threat-intelligence platform already knows about an observable.

The analyzer searches the OpenCTI platform for the observable and reads the score and
the confidence its analysts recorded. A match with a high score is Malicious, a
middling one Suspicious, and a low one takes the `low_score_verdict` option (Clean by
default). No match is Unknown.

Two fields are kept side by side because they answer different questions:
`x_opencti_score` is the 0-100 maliciousness score the verdict is derived from, and
`confidence` is OpenCTI's own 0-100 confidence in the record. Both are returned.

Loop guard: the OpenCTI export connector writes XenoProxy's own verdicts back into the
platform, labelled `xenoproxy` and `xenoproxy-verdict-*`. Those records are skipped,
otherwise a verdict would be read back as independent evidence for the next analysis.

Contract note: exercised against mocks only, following OpenCTI's GraphQL
`stixCyberObservables` query. Not yet checked against a live platform.
"""

from __future__ import annotations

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

_MAX_RESULTS = 5
_LOOP_LABEL = "xenoproxy"
_LOOP_PREFIX = "xenoproxy-verdict-"
_ALLOWED_LOW = {"clean", "unknown"}

# The filter key that holds the value depends on the observable's STIX type.
_HASH_KEYS = {32: "hashes.MD5", 40: "hashes.SHA-1", 64: "hashes.SHA-256"}

_QUERY = """
query XenoProxyLookup($filters: FilterGroup, $first: Int) {
  stixCyberObservables(filters: $filters, first: $first) {
    edges {
      node {
        id
        entity_type
        observable_value
        x_opencti_score
        confidence
        created_at
        objectLabel { value }
        createdBy { name }
      }
    }
  }
}
"""


def _score(value: Any) -> int | None:
    """A 0-100 score as an int, or None when OpenCTI holds none."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return max(0, min(value, 100))


def _labels(node: dict[str, Any]) -> list[str]:
    return [
        str(item.get("value"))
        for item in (node.get("objectLabel") or [])
        if isinstance(item, dict) and item.get("value")
    ]


def _is_own_export(labels: list[str]) -> bool:
    return any(label == _LOOP_LABEL or label.startswith(_LOOP_PREFIX) for label in labels)


def _filters(observable: Observable) -> dict[str, Any]:
    """A FilterGroup matching the observable's value, under the key that OpenCTI indexes."""
    key = "observable_value"
    if observable.type is ObservableType.HASH:
        key = _HASH_KEYS.get(len(observable.value), "hashes.SHA-256")
    return {
        "mode": "and",
        "filters": [{"key": [key], "values": [observable.value], "operator": "eq"}],
        "filterGroups": [],
    }


@register
class OpenCtiLookupAnalyzer(BaseAnalyzer):
    """Look the observable up in an OpenCTI platform and read its recorded score."""

    name = "opencti_lookup"
    label = "OpenCTI lookup"
    description = "What your OpenCTI platform already records about this observable."
    supported_types: ClassVar[tuple[ObservableType, ...]] = (
        ObservableType.IP,
        ObservableType.DOMAIN,
        ObservableType.URL,
        ObservableType.HASH,
        ObservableType.GENERIC,
    )
    secrets: ClassVar[tuple[SecretSpec, ...]] = (
        SecretSpec("base_url", "Platform URL", help_text="For example https://opencti.example.com"),
        SecretSpec("api_token", "API token", help_text="OpenCTI user or connector token."),
    )
    options_schema: ClassVar[dict[str, Any]] = {
        "malicious_score": {
            "type": "integer",
            "default": 70,
            "label": "Score from which a record counts as Malicious (0-100)",
        },
        "suspicious_score": {
            "type": "integer",
            "default": 40,
            "label": "Score from which a record counts as Suspicious (0-100)",
        },
        "low_score_verdict": {
            "type": "string",
            "default": "clean",
            "enum": ["clean", "unknown"],
            "label": "Verdict for a record scored below the suspicious threshold",
        },
        "max_results": {
            "type": "integer",
            "default": _MAX_RESULTS,
            "label": "Records to read per observable",
        },
        "allow_private_target": {
            "type": "boolean",
            "default": True,
            "label": "Allow an OpenCTI platform on the internal network",
        },
    }
    provider = ProviderInfo(
        name="OpenCTI",
        url="https://filigran.io/solutions/open-cti/",
        api_base_url="{your platform}/graphql",
        credential_url="",
        credential_hint=(
            "Your platform: Settings, Security, Users, the token of a user or connector account"
        ),
        free_tier="Open source and self-hosted.",
        rate_limit="None set by OpenCTI; bounded by your instance.",
        notes=(
            "Reads the score and confidence of the matching observables. Records written by "
            "the XenoProxy export connector are skipped."
        ),
        self_hosted=True,
    )
    max_tlp = Tlp.AMBER
    default_timeout = 30
    default_cache_ttl = 3600
    documentation_url = "https://docs.opencti.io/latest/reference/api/"
    maturity = "alpha"

    def _base_url(self) -> str:
        base = str(self.secret("base_url") or "").strip().rstrip("/")
        if not base:
            raise PluginConfigurationError("Set the platform URL of your OpenCTI instance.")
        return base

    def _thresholds(self) -> tuple[int, int]:
        try:
            malicious = int(self.option("malicious_score", 70))
            suspicious = int(self.option("suspicious_score", 40))
        except (TypeError, ValueError):
            malicious, suspicious = 70, 40
        malicious = max(0, min(malicious, 100))
        suspicious = max(0, min(suspicious, malicious))
        return malicious, suspicious

    async def run(self, observable: Observable) -> PluginResult:
        base = self._base_url()
        malicious_at, suspicious_at = self._thresholds()
        low_name = str(self.option("low_score_verdict", "clean") or "clean").lower()
        low_verdict = Verdict(low_name if low_name in _ALLOWED_LOW else "clean")
        try:
            first = max(1, min(int(self.option("max_results", _MAX_RESULTS)), 50))
        except (TypeError, ValueError):
            first = _MAX_RESULTS

        response = await http_client.post(
            f"{base}/graphql",
            headers={
                "Authorization": f"Bearer {self.secret('api_token')}",
                "Content-Type": "application/json",
            },
            json={
                "query": _QUERY,
                "variables": {"filters": _filters(observable), "first": first},
            },
            timeout=self.timeout,
            allow_private=bool(self.option("allow_private_target", True)),
        )
        if response.status_code in (401, 403):
            raise PluginQuotaError("OpenCTI rejected the API token.")
        if not response.ok:
            return self.provider_http_error(response.status_code)

        body = response.json_body if isinstance(response.json_body, dict) else {}
        if body.get("errors"):
            message = str((body["errors"][0] or {}).get("message") or "unknown error")[:300]
            return self.failed(f"OpenCTI rejected the lookup: {message}")
        edges = ((body.get("data") or {}).get("stixCyberObservables") or {}).get("edges")
        if not isinstance(edges, list):
            return self.failed("OpenCTI returned an unreadable answer.")

        matches: list[dict[str, Any]] = []
        for edge in edges:
            node = edge.get("node") if isinstance(edge, dict) else None
            if not isinstance(node, dict) or not node.get("id"):
                continue
            labels = _labels(node)
            if _is_own_export(labels):
                continue
            creator = node.get("createdBy")
            matches.append(
                {
                    "id": str(node["id"]),
                    "entity_type": node.get("entity_type"),
                    "observable_value": node.get("observable_value"),
                    "score": _score(node.get("x_opencti_score")),
                    "confidence": _score(node.get("confidence")),
                    "labels": labels,
                    "created_by": creator.get("name") if isinstance(creator, dict) else None,
                    "created_at": node.get("created_at"),
                    "url": f"{base}/dashboard/observations/observables/{node['id']}",
                }
            )

        raw = {"value": observable.value, "matches": matches}
        if not matches:
            return self.not_found("OpenCTI holds no record of this observable.")

        scored = [match["score"] for match in matches if match["score"] is not None]
        best = max(scored) if scored else None
        if best is None:
            verdict = Verdict.UNKNOWN
            headline = "Known to OpenCTI, without a score."
        elif best >= malicious_at:
            verdict = Verdict.MALICIOUS
            headline = f"Scored {best}/100 in OpenCTI: malicious."
        elif best >= suspicious_at:
            verdict = Verdict.SUSPICIOUS
            headline = f"Scored {best}/100 in OpenCTI: suspicious."
        else:
            verdict = low_verdict
            headline = f"Scored {best}/100 in OpenCTI: low risk."

        confidences = [m["confidence"] for m in matches if m["confidence"] is not None]
        tags = sorted({label for match in matches for label in match["labels"]})[:40]
        return self.ok(
            raw,
            PluginSummary(
                verdict=verdict,
                score=best,
                tags=tags,
                headline=(
                    f"{headline} Confidence {max(confidences)}/100." if confidences else headline
                ),
                links=[
                    {"label": f"Open record {index + 1}", "url": match["url"]}
                    for index, match in enumerate(matches[:3])
                ],
                extra={"matches": matches},
            ),
        )
