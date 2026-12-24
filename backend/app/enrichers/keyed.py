"""Enrichers that need an account: WHOIS history, breach search, fraud score, webhook.

Their keys live in Settings > Investigations. Written from each provider's public
documentation and tested on mocked answers only: no key was available to run them live.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote, urlencode

from app.enrichers.base import Context, EnricherError, clean, enricher, fetch_json
from app.services.investigation_scanners import Interaction

MAX_RECORDS = 30
MAX_DOMAINS = 100
MAX_ENTITIES = 200
_KIND = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_RELATION = re.compile(r"[^a-z0-9_]+")
# What registrars write instead of the holder once a record is hidden.
_HIDDEN = re.compile(
    r"redacted|privacy|private|protected|proxy|withheld|not disclosed|gdpr|masked|"
    r"statutory|^n/?a$|^none$|^-+$",
    re.IGNORECASE,
)


def visible(value: object) -> str:
    """The value, or nothing when the registrar replaced it with a placeholder."""
    text = clean(value)
    return "" if _HIDDEN.search(text) else text


def _holder(
    ctx: Context, parent: str | None, role: str, contact: Any, names: dict[str, str]
) -> None:
    """Relate the person, organisation, address and number of one WHOIS contact."""
    if not isinstance(contact, dict):
        return
    read = {field: visible(contact.get(source)) for field, source in names.items()}
    place = ", ".join(p for p in (read.get("city", ""), read.get("country", "")) if p)
    person = ctx.add("person", read.get("person"), role, parent=parent, location=place)
    company = ctx.add("organization", read.get("company"), role, parent=parent, location=place)
    if person and company:
        ctx.graph.link(person, company, "works_for", ctx.name)
    owner = person or company or parent
    email = read.get("email", "")
    if "@" in email:
        ctx.add("email", email.lower(), "uses_email", parent=owner)
    ctx.add("phone", read.get("phone"), "uses_phone", parent=owner)


# --------------------------------------------------------------------------
# Whoxy
# --------------------------------------------------------------------------

_WHOXY = {
    "person": "full_name",
    "company": "company_name",
    "email": "email_address",
    "phone": "phone_number",
    "city": "city_name",
    "country": "country_name",
}


async def _whoxy(ctx: Context, **query: str) -> dict[str, Any]:
    params = urlencode({"key": ctx.config["whoxy_key"], **query})
    body = await fetch_json(f"https://api.whoxy.com/?{params}")
    if not isinstance(body, dict) or body.get("status") != 1:
        reason = clean(body.get("status_reason")) if isinstance(body, dict) else ""
        raise EnricherError(f"Whoxy: {reason or 'the request was refused'}")
    return body


@enricher(
    "whoxy_history",
    "WHOIS history (Whoxy)",
    f"Past holders of a domain, {MAX_RECORDS} records at most. Uses Whoxy credits.",
    kinds={"domain"},
    needs=("whoxy_key",),
)
async def whoxy_history(ctx: Context) -> None:
    body = await _whoxy(ctx, history=ctx.value)
    records = [r for r in body.get("whois_records") or [] if isinstance(r, dict)]
    for record in records[:MAX_RECORDS]:
        _holder(ctx, None, "registered_by", record.get("registrant_contact"), _WHOXY)
        _holder(ctx, None, "administered_by", record.get("administrative_contact"), _WHOXY)
        _holder(ctx, None, "technical_contact", record.get("technical_contact"), _WHOXY)
        registrar = record.get("domain_registrar")
        if isinstance(registrar, dict):
            ctx.add("registrar", registrar.get("registrar_name"), "registered_with")
    ctx.headline = f"{len(records)} WHOIS record(s) read"


async def _whoxy_reverse(ctx: Context, field: str) -> None:
    body = await _whoxy(ctx, reverse="whois", **{field: ctx.value})
    records = [r for r in body.get("search_result") or [] if isinstance(r, dict)]
    for record in records[:MAX_DOMAINS]:
        ctx.add(
            "domain",
            clean(record.get("domain_name")).lower(),
            "registered",
            created=clean(record.get("create_date")),
            expires=clean(record.get("expiry_date")),
        )
    total = body.get("total_results") or len(records)
    ctx.headline = f"{total} domain(s) known, {min(len(records), MAX_DOMAINS)} shown"


@enricher(
    "whoxy_email",
    "Domains registered with an email (Whoxy)",
    "Reverse WHOIS on an email address. The address is sent. Uses Whoxy credits.",
    kinds={"email"},
    needs=("whoxy_key",),
)
async def whoxy_email(ctx: Context) -> None:
    await _whoxy_reverse(ctx, "email")


@enricher(
    "whoxy_person",
    "Domains registered by a person (Whoxy)",
    "Reverse WHOIS on a full name: homonyms are not told apart. Uses Whoxy credits.",
    kinds={"person"},
    needs=("whoxy_key",),
)
async def whoxy_person(ctx: Context) -> None:
    await _whoxy_reverse(ctx, "name")


@enricher(
    "whoxy_organization",
    "Domains registered by an organisation (Whoxy)",
    "Reverse WHOIS on a company name. Uses Whoxy credits.",
    kinds={"organization"},
    needs=("whoxy_key",),
)
async def whoxy_organization(ctx: Context) -> None:
    await _whoxy_reverse(ctx, "company")


# --------------------------------------------------------------------------
# WhoisXML
# --------------------------------------------------------------------------

_WHOISXML = {
    "person": "name",
    "company": "organization",
    "email": "email",
    "phone": "telephone",
    "city": "city",
    "country": "country",
}


@enricher(
    "whoisxml_history",
    "WHOIS history (WhoisXML)",
    f"Past holders of a domain, {MAX_RECORDS} records at most. Uses WhoisXML credits.",
    kinds={"domain"},
    needs=("whoisxml_key",),
)
async def whoisxml_history(ctx: Context) -> None:
    body = await fetch_json(
        "https://whois-history.whoisxmlapi.com/api/v1",
        method="POST",
        json={
            "apiKey": ctx.config["whoisxml_key"],
            "domainName": ctx.value,
            "mode": "purchase",
        },
    )
    rows = body.get("records") if isinstance(body, dict) else None
    records = [r for r in rows or [] if isinstance(r, dict)]
    for record in records[:MAX_RECORDS]:
        _holder(ctx, None, "registered_by", record.get("registrantContact"), _WHOISXML)
        _holder(ctx, None, "administered_by", record.get("administrativeContact"), _WHOISXML)
        _holder(ctx, None, "technical_contact", record.get("technicalContact"), _WHOISXML)
        ctx.add("registrar", record.get("registrarName"), "registered_with")
    ctx.headline = f"{len(records)} WHOIS record(s) read"


# --------------------------------------------------------------------------
# DeHashed
# --------------------------------------------------------------------------

_DEHASHED = {"domain": "domain", "ip": "ip_address", "username": "username", "phone": "phone"}


def _texts(value: Any) -> list[str]:
    return [clean(v) for v in (value if isinstance(value, list) else [value]) if clean(v)]


@enricher(
    "dehashed_search",
    "Leaked accounts (DeHashed)",
    "Accounts of breached databases that mention this value: addresses, names and the "
    "database. Passwords are discarded on receipt. Uses DeHashed credits.",
    kinds={"domain", "ip", "username", "phone"},
    needs=("dehashed_key",),
)
async def dehashed_search(ctx: Context) -> None:
    value = ctx.value.lstrip("@").replace('"', "")
    body = await fetch_json(
        "https://api.dehashed.com/v2/search",
        method="POST",
        headers={"Dehashed-Api-Key": ctx.config["dehashed_key"]},
        json={"query": f'{_DEHASHED[ctx.kind]}:"{value}"', "page": 1, "size": 100},
    )
    rows = body.get("entries") if isinstance(body, dict) else None
    entries = [e for e in rows or [] if isinstance(e, dict)]
    databases: set[str] = set()
    for entry in entries:
        found = _texts(entry.get("database_name"))
        source = next(iter(found), "")
        databases.update(found)
        for email in _texts(entry.get("email"))[:3]:
            if "@" in email and email.lower() != value.lower():
                ctx.add("email", email.lower(), "leaked_account", database=source)
        for name in _texts(entry.get("username"))[:3]:
            if name.lower() != value.lower() and "@" not in name:
                ctx.add("username", f"@{name}", "leaked_account", database=source)
    ctx.facts["breached_databases"] = sorted(databases)[:40]
    ctx.headline = f"{len(entries)} leaked record(s) in {len(databases)} database(s)"


# --------------------------------------------------------------------------
# Scamalytics
# --------------------------------------------------------------------------


@enricher(
    "scamalytics_ip",
    "Fraud score of an address (Scamalytics)",
    "Fraud score, and whether the address is a VPN, proxy, Tor exit or server.",
    kinds={"ip"},
    needs=("scamalytics_user", "scamalytics_key", "scamalytics_host"),
)
async def scamalytics_ip(ctx: Context) -> None:
    cfg = ctx.config
    query = urlencode({"key": cfg["scamalytics_key"], "ip": ctx.value})
    user = quote(cfg["scamalytics_user"], safe="")
    body = await fetch_json(f"https://{cfg['scamalytics_host']}.scamalytics.com/v3/{user}/?{query}")
    data = body.get("scamalytics") if isinstance(body, dict) else None
    if not isinstance(data, dict) or data.get("status") != "ok":
        reason = clean(data.get("error")) if isinstance(data, dict) else ""
        raise EnricherError(f"Scamalytics: {reason or 'the request was refused'}")
    score, risk = data.get("scamalytics_score"), clean(data.get("scamalytics_risk"))
    ctx.facts.update(fraud_score=score, fraud_risk=risk)
    flags = data.get("scamalytics_proxy")
    for name, value in (flags if isinstance(flags, dict) else {}).items():
        if value is True:
            ctx.add("tag", name.removeprefix("is_").replace("_", " "), "flagged_as")
    ctx.headline = f"Fraud score {score}/100 ({risk or 'unknown'} risk)"


# --------------------------------------------------------------------------
# Workflow webhook (n8n and the like)
# --------------------------------------------------------------------------


@enricher(
    "workflow_webhook",
    "Workflow webhook (n8n)",
    "Sends the node to the workflow URL set by the administrator and adds the entities it "
    "answers. What the workflow does with the value is not known here, so it counts as active.",
    kinds={
        "ip", "domain", "url", "hash", "email", "username", "account", "person",
        "organization", "location", "asn", "prefix", "phone", "crypto",
    },
    interaction=Interaction.ACTIVE,
    needs=("webhook_url",),
    uses=("webhook_token", "webhook_allow_private"),
)  # fmt: skip
async def workflow_webhook(ctx: Context) -> None:
    token = ctx.config.get("webhook_token")
    body = await fetch_json(
        ctx.config["webhook_url"],
        method="POST",
        timeout=120,
        allow_private=bool(ctx.config.get("webhook_allow_private")),
        headers={"Authorization": f"Bearer {token}"} if token else {},
        json={"type": ctx.kind, "inputs": [{"kind": ctx.kind, "value": ctx.value}]},
    )
    if isinstance(body, dict):
        body = next((body[key] for key in ("entities", "results", "output") if key in body), [body])
    entities = [e for e in body if isinstance(e, dict)] if isinstance(body, list) else []
    added = 0
    for entity in entities[:MAX_ENTITIES]:
        kind = clean(entity.get("kind") or entity.get("type")).lower()
        if not _KIND.match(kind):
            continue
        relation = _RELATION.sub("_", clean(entity.get("relation")).lower()).strip("_")[:64]
        data = entity.get("data")
        facts: dict[str, Any] = {
            _RELATION.sub("_", str(key).lower())[:48]: clean(value)
            for key, value in (data.items() if isinstance(data, dict) else [])
            if clean(value)
        }
        # `findings` holds a source's verdict: a workflow must not write one.
        added += bool(
            ctx.add(
                kind,
                entity.get("value") or entity.get("label"),
                relation or "related_to",
                **{f"x_{k}" if k in _RESERVED else k: v for k, v in facts.items()},
            )
        )
    ctx.headline = f"{added} entity(ies) answered by the workflow"


_RESERVED = {"parent", "reverse", "kind", "value", "relation", "key", "label", "self", "findings"}
