"""Skouedlabs RDAP Proxy: registration data from your own RDAP/WHOIS proxy.

The proxy answers RDAP and WHOIS together on `GET /api/v1/lookup?q=`, and each half
carries its own `ok` flag: one protocol can fail while the other still answers. It
classifies the query itself (IP, CIDR range, AS number or domain), so the analyzer
only chooses what to send.

The token is optional. A proxy started without authentication answers anyone; one
started with `AUTH_ENABLED` wants `Authorization: Bearer rdp_...`.

Registration data says who holds a resource, not whether it is hostile, so the verdict
is Unknown. The one exception mirrors the `rdap` analyzer: a domain registered fewer
than `recent_days` days ago is flagged, with the verdict the operator chose.

Contract note: exercised against mocks shaped like the proxy's documented responses.
Not yet checked against a live instance.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, ClassVar
from urllib.parse import quote

from app.core import http_client
from app.models.job import ObservableType, Tlp, Verdict
from app.plugins.analyzer.dns_records import _age_in_days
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
from app.services.observables import Observable, hostname_of

_ASN = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
_MAX_QUERY = 255
_MAX_DOMAIN_ATTEMPTS = 4
_MAX_ENTITIES = 20
_MAX_STRING = 300

# WHOIS keys differ per registry; the first one present wins.
_WHOIS_ORG = ("orgname", "org-name", "organization", "registrant_organization", "owner", "descr")
_WHOIS_NETNAME = ("netname", "net-name", "as-name", "asname")
_WHOIS_COUNTRY = ("country", "registrant_country")
_WHOIS_ABUSE = (
    "orgabuseemail",
    "abuse-mailbox",
    "registrar_abuse_contact_email",
    "abuse_email",
    "orgtechemail",
)
_WHOIS_REGISTRAR = ("registrar", "sponsoring_registrar")
_WHOIS_CREATED = ("creation_date", "created", "regdate", "registered")


def query_for(observable: Observable) -> str | None:
    """What to send to the proxy, or None when the observable is not something it serves."""
    if observable.type is ObservableType.IP:
        return observable.value
    if observable.type in (ObservableType.DOMAIN, ObservableType.URL):
        host = (hostname_of(observable) or "").strip().rstrip(".").lower()
        return host or None
    if observable.type is ObservableType.GENERIC:
        value = observable.value.strip()
        if _ASN.match(value):
            return value.upper() if value[:2].lower() == "as" else f"AS{value}"
        if "/" in value:
            try:
                return str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                return None
    return None


def _text(value: Any) -> str | None:
    if isinstance(value, list):
        value = ", ".join(str(part) for part in value if part not in (None, ""))
    if value in (None, ""):
        return None
    text = str(value).strip()
    if not text:
        return None
    return text if len(text) <= _MAX_STRING else text[: _MAX_STRING - 1] + "…"


def _first(parsed: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        found = _text(parsed.get(key))
        if found:
            return found
    return None


def _walk_entities(entities: Any, depth: int = 0) -> list[dict[str, Any]]:
    """Flatten the entity tree the proxy summarised, depth-first and bounded."""
    flat: list[dict[str, Any]] = []
    if not isinstance(entities, list) or depth > 4:
        return flat
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        flat.append(entity)
        flat.extend(_walk_entities(entity.get("entities"), depth + 1))
        if len(flat) >= _MAX_ENTITIES:
            break
    return flat[:_MAX_ENTITIES]


def _block(body: dict[str, Any], name: str) -> tuple[bool, dict[str, Any], str | None]:
    """One protocol half: (answered, result, error)."""
    part = body.get(name)
    if not isinstance(part, dict):
        return False, {}, "missing from the answer"
    if part.get("ok") is True and isinstance(part.get("result"), dict):
        return True, part["result"], None
    return False, {}, _text(part.get("error")) or "no answer"


def summarise(body: dict[str, Any]) -> dict[str, Any]:
    """The fields an analyst reads first, from both protocols, RDAP first."""
    rdap_ok, rdap, rdap_error = _block(body, "rdap")
    whois_ok, whois, whois_error = _block(body, "whois")

    summary = rdap.get("summary") if isinstance(rdap.get("summary"), dict) else {}
    parsed = whois.get("parsed") if isinstance(whois.get("parsed"), dict) else {}

    events: dict[str, str] = {}
    for event in summary.get("events") or []:
        if isinstance(event, dict) and event.get("action") and event.get("date"):
            events.setdefault(str(event["action"]), str(event["date"]))

    entities = _walk_entities(summary.get("entities"))
    registrant = registrar = abuse_email = None
    contacts: list[dict[str, Any]] = []
    for entity in entities:
        roles = [str(role) for role in entity.get("roles") or []]
        name = _text(entity.get("org")) or _text(entity.get("name"))
        if "registrant" in roles and name and not registrant:
            registrant = name
        if "registrar" in roles and name and not registrar:
            registrar = name
        if "abuse" in roles and not abuse_email:
            abuse_email = _text(entity.get("email"))
        contacts.append(
            {
                "handle": _text(entity.get("handle")),
                "roles": roles,
                "name": name,
                "email": _text(entity.get("email")),
            }
        )

    start, end = summary.get("start_address"), summary.get("end_address")
    return {
        "query": _text(body.get("query")),
        "type": _text(body.get("type")),
        "rdap_ok": rdap_ok,
        "whois_ok": whois_ok,
        "rdap_error": rdap_error,
        "whois_error": whois_error,
        "rdap_server": _text(rdap.get("rdap_server")),
        "whois_servers": [str(s) for s in whois.get("servers") or [] if s][:5],
        "handle": _text(summary.get("handle")),
        "name": _text(summary.get("name")) or _first(parsed, _WHOIS_NETNAME),
        "network_type": _text(summary.get("type")),
        "status": [str(s) for s in summary.get("status") or []][:10],
        "range": f"{start} - {end}" if start and end else None,
        "cidr": _text(parsed.get("cidr")) or _text(parsed.get("route")),
        "parent_handle": _text(summary.get("parent_handle")),
        "registrant": registrant or _first(parsed, _WHOIS_ORG),
        "registrar": registrar or _first(parsed, _WHOIS_REGISTRAR),
        "abuse_email": abuse_email or _first(parsed, _WHOIS_ABUSE),
        "country": _text(summary.get("country")) or _first(parsed, _WHOIS_COUNTRY),
        "nameservers": [str(ns) for ns in summary.get("nameservers") or [] if ns][:10],
        "registered": events.get("registration") or _first(parsed, _WHOIS_CREATED),
        "last_changed": events.get("last changed"),
        "expires": events.get("expiration"),
        "contacts": contacts,
    }


@register
class SkouedlabsRdapAnalyzer(BaseAnalyzer):
    """RDAP and WHOIS through the Skouedlabs RDAP Proxy."""

    name = "skouedlabs_rdap"
    label = "Skouedlabs - RDAP Proxy"
    description = (
        "RDAP and WHOIS together through your own RDAP proxy: holder, network range, "
        "registrar, registration dates and abuse contact."
    )
    supported_types: ClassVar[tuple[ObservableType, ...]] = (
        ObservableType.IP,
        ObservableType.DOMAIN,
        ObservableType.URL,
        ObservableType.GENERIC,
    )
    secrets: ClassVar[tuple[SecretSpec, ...]] = (
        SecretSpec(
            "base_url",
            "Proxy URL",
            help_text="The base URL of your RDAP proxy, for example https://rdap.internal",
            placeholder="https://rdap.internal",
        ),
        SecretSpec(
            "api_token",
            "Token (optional)",
            required=False,
            help_text="Only if the proxy runs with authentication on. Created with its CLI.",
            placeholder="rdp_...",
        ),
    )
    options_schema: ClassVar[dict[str, Any]] = {
        "recent_days": {
            "type": "integer",
            "default": 30,
            "label": "A domain registered fewer than this many days ago is flagged as recent",
        },
        "recent_verdict": {
            "type": "string",
            "enum": ["suspicious", "malicious"],
            "default": "suspicious",
            "label": "Verdict given to a recently registered domain",
        },
        "allow_private_target": {
            "type": "boolean",
            "default": True,
            "label": "Allow the proxy on a private network",
        },
    }
    provider = ProviderInfo(
        name="Skouedlabs RDAP Proxy (self-hosted)",
        url="",
        api_base_url="{proxy URL}/api/v1/lookup?q={value}",
        credential_url="",
        credential_hint=(
            "Optional. When the proxy has authentication on, create a token with its CLI."
        ),
        free_tier="Self-hosted; the limit is the one set on your proxy.",
        rate_limit="60 requests a minute per address or token by default, set on the proxy.",
        notes=(
            "One request per observable; the proxy queries RDAP and WHOIS in parallel. The "
            "proxy itself asks the public registries, so the value leaves your network."
        ),
        self_hosted=True,
    )
    max_tlp = Tlp.AMBER
    default_timeout = 45
    default_cache_ttl = 86400
    maturity = "alpha"

    def _base_url(self) -> str:
        base = str(self.secret("base_url") or "").strip().rstrip("/")
        if not base:
            raise PluginConfigurationError("Set the URL of your RDAP proxy.")
        return base

    def _recent_days(self) -> int:
        try:
            return min(3650, max(1, int(self.option("recent_days", 30))))
        except (TypeError, ValueError):
            return 30

    def _recent_verdict(self) -> Verdict:
        return (
            Verdict.MALICIOUS
            if self.option("recent_verdict") == "malicious"
            else Verdict.SUSPICIOUS
        )

    async def _lookup(self, base: str, query: str) -> http_client.HttpResult:
        headers = {"Accept": "application/json"}
        token = self.optional_secret("api_token")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return await http_client.get(
            f"{base}/api/v1/lookup?q={quote(query, safe='')}",
            headers=headers,
            timeout=self.timeout,
            allow_private=bool(self.option("allow_private_target", True)),
        )

    def _check(self, response: http_client.HttpResult) -> PluginResult | None:
        """Turn an HTTP error into a result, or None to read the body."""
        if response.status_code == 401:
            hint = (
                "rejected the token"
                if self.optional_secret("api_token")
                else "requires a token; set one in Admin, Plugins & keys"
            )
            return self.failed(f"The RDAP proxy {hint} (HTTP 401).")
        if response.status_code == 429:
            raise PluginQuotaError("The RDAP proxy returned HTTP 429.")
        if response.status_code == 400:
            return self.skipped("The RDAP proxy does not accept this value as a query.")
        if not response.ok:
            return self.provider_http_error(response.status_code)
        if not isinstance(response.json_body, dict):
            return self.failed("The RDAP proxy returned an unreadable answer.")
        return None

    async def run(self, observable: Observable) -> PluginResult:
        query = query_for(observable)
        if not query:
            return self.skipped("Only IP addresses, ranges, AS numbers and domains are looked up.")
        if len(query) > _MAX_QUERY:
            return self.skipped("The value is too long for an RDAP query.")
        base = self._base_url()

        # A registry holds the registered domain, not every name under it, and the
        # proxy does not walk up by itself: try the parents until one answers.
        candidates = [query]
        if observable.type in (ObservableType.DOMAIN, ObservableType.URL):
            labels = query.split(".")
            candidates = [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))]
            candidates = candidates[:_MAX_DOMAIN_ATTEMPTS]

        body: dict[str, Any] = {}
        facts: dict[str, Any] = {}
        for candidate in candidates:
            response = await self._lookup(base, candidate)
            problem = self._check(response)
            if problem is not None:
                return problem
            body = response.json_body
            facts = summarise(body)
            if facts["rdap_ok"] or facts["whois_ok"]:
                break

        if not (facts.get("rdap_ok") or facts.get("whois_ok")):
            reasons = "; ".join(
                f"{name}: {facts.get(f'{name}_error')}"
                for name in ("rdap", "whois")
                if facts.get(f"{name}_error")
            )
            return self.not_found(
                f"Neither RDAP nor WHOIS has a record for this value ({reasons})."[:300]
                if reasons
                else "Neither RDAP nor WHOIS has a record for this value."
            )

        is_domain = facts.get("type") == "domain"
        age_days = _age_in_days(facts.get("registered")) if is_domain else None
        recent_days = self._recent_days()
        is_recent = age_days is not None and age_days < recent_days

        tags = list(facts["status"])
        if is_recent:
            tags.append("recently-registered")
        if not facts["rdap_ok"]:
            tags.append("whois-only")
        elif not facts["whois_ok"]:
            tags.append("rdap-only")

        holder = facts["registrar"] if is_domain else facts["registrant"]
        if is_domain and facts["registered"] and age_days is not None:
            headline = f"{facts['query']} registered {facts['registered']} ({age_days} day(s) ago)"
            if holder:
                headline += f" via {holder}"
        else:
            parts = [facts["name"] or facts["handle"] or facts["query"]]
            if facts["range"] or facts["cidr"]:
                parts.append(facts["cidr"] or facts["range"])
            if facts["registrant"]:
                parts.append(facts["registrant"])
            headline = ", ".join(str(part) for part in parts if part)

        extra = {key: value for key, value in facts.items() if value not in (None, "", [])}
        extra["age_days"] = age_days
        extra["recent_days"] = recent_days

        return self.ok(
            body,
            PluginSummary(
                verdict=self._recent_verdict() if is_recent else Verdict.UNKNOWN,
                tags=tags,
                country=facts["country"],
                asn=facts["query"] if facts.get("type") == "asn" else None,
                organisation=holder or facts["registrant"],
                hostnames=facts["nameservers"],
                headline=headline[:300],
                extra=extra,
            ),
        )
