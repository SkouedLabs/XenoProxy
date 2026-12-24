"""Addresses, prefixes and autonomous systems, read from public registries' data."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from app.enrichers.base import Context, EnricherError, clean, enricher, fetch_json

MAX_PREFIXES = 60
_RIPESTAT = "https://stat.ripe.net/data"
# Asked for by RIPEstat so it can tell heavy users apart. It names the software only.
_SOURCE = "sourceapp=xenoproxy"


async def _ripestat(call: str, resource: str) -> dict[str, Any]:
    url = f"{_RIPESTAT}/{call}/data.json?resource={quote(resource, safe='')}&{_SOURCE}"
    body = await fetch_json(url)
    data = body.get("data") if isinstance(body, dict) else None
    return data if isinstance(data, dict) else {}


def as_number(value: str) -> str:
    """`AS16276 OVH, FR` and `16276` are both AS16276."""
    match = re.match(r"^\s*(?:AS)?(\d{1,10})\b", value, re.IGNORECASE)
    if match is None:
        raise EnricherError("not an AS number")
    return f"AS{int(match.group(1))}"


@enricher(
    "asn_overview",
    "AS holder",
    "Names the organisation that holds the autonomous system (RIPEstat).",
    kinds={"asn"},
)
async def asn_overview(ctx: Context) -> None:
    data = await _ripestat("as-overview", as_number(ctx.value))
    holder = clean(data.get("holder"))
    ctx.facts.update(holder=holder, announced=str(bool(data.get("announced"))).lower())
    # "OVH - OVH SAS": the registry handle, then the organisation.
    ctx.add("organization", holder.split(" - ", 1)[-1], "held_by")


@enricher(
    "asn_prefixes",
    "AS to prefixes",
    f"Lists the prefixes the autonomous system announces, {MAX_PREFIXES} at most (RIPEstat).",
    kinds={"asn"},
)
async def asn_prefixes(ctx: Context) -> None:
    data = await _ripestat("announced-prefixes", as_number(ctx.value))
    prefixes = [p.get("prefix") for p in data.get("prefixes") or [] if isinstance(p, dict)]
    for prefix in prefixes[:MAX_PREFIXES]:
        ctx.add("prefix", prefix, "announces")
    ctx.headline = f"{len(prefixes)} announced prefix(es), {min(len(prefixes), MAX_PREFIXES)} shown"


@enricher(
    "ip_network",
    "Address to prefix and AS",
    "Finds the announced prefix and the AS behind an address (RIPEstat).",
    kinds={"ip"},
)
async def ip_network(ctx: Context) -> None:
    data = await _ripestat("network-info", ctx.value)
    prefix = ctx.add("prefix", data.get("prefix"), "in_prefix")
    for number in (data.get("asns") or [])[:5]:
        ctx.add("asn", f"AS{number}", "announced_by", parent=prefix)


@enricher(
    "ip_location",
    "Address location",
    "Approximate location of an address, placed on the map (ipwho.is).",
    kinds={"ip"},
)
async def ip_location(ctx: Context) -> None:
    body = await fetch_json(f"https://ipwho.is/{quote(ctx.value, safe=':.')}")
    if not isinstance(body, dict) or not body.get("success"):
        reason = body.get("message") if isinstance(body, dict) else None
        raise EnricherError(f"ipwho.is: {clean(reason) or 'no answer'}")
    ctx.facts.update(lat=body.get("latitude"), lon=body.get("longitude"))
    country = clean(body.get("country_code")).upper()
    place = ", ".join(p for p in (clean(body.get("city")), clean(body.get("region")), country) if p)
    ctx.add("city", place, "located_in", lat=body.get("latitude"), lon=body.get("longitude"))
    ctx.headline = place
    connection = body.get("connection") or {}
    if isinstance(connection, dict) and connection.get("asn"):
        ctx.add("asn", f"AS{connection['asn']}", "announced_by")


@enricher(
    "domain_archive",
    "Archived pages",
    "Pages of the domain kept by the Internet Archive, 40 at most.",
    kinds={"domain"},
)
async def domain_archive(ctx: Context) -> None:
    rows = await fetch_json(
        "https://web.archive.org/cdx/search/cdx?output=json&fl=original,timestamp"
        f"&collapse=urlkey&filter=statuscode:200&filter=mimetype:text/html&limit=40"
        f"&url={quote(ctx.value, safe='')}"
        "&matchType=domain"
    )
    pages = [row for row in rows[1:] if isinstance(row, list) and len(row) == 2]
    for original, stamp in pages:
        ctx.add("url", original, "archived_page", first_archived=clean(stamp)[:8])


@enricher(
    "organization_asns",
    "Organisation to AS",
    "Autonomous systems whose name matches the organisation (RIPEstat). A name search: "
    "check the match.",
    kinds={"organization"},
)
async def organization_asns(ctx: Context) -> None:
    data = await _ripestat("searchcomplete", ctx.value)
    found = 0
    for group in data.get("categories") or []:
        if not isinstance(group, dict) or clean(group.get("category")) != "ASNs":
            continue
        for item in (group.get("suggestions") or [])[:20]:
            number = clean(item.get("value"))
            if re.match(r"^AS\d+$", number):
                ctx.add("asn", number, "holds_as", holder=clean(item.get("description")))
                found += 1
    ctx.headline = f"{found} matching AS"


@enricher(
    "domain_asns",
    "Domain to AS",
    "Resolves the domain through a public resolver, then names the AS of each address "
    "(Google DNS, RIPEstat).",
    kinds={"domain"},
)
async def domain_asns(ctx: Context) -> None:
    addresses: list[str] = []
    for record in ("A", "AAAA"):
        body = await fetch_json(
            f"https://dns.google/resolve?name={quote(ctx.value, safe='')}&type={record}"
        )
        wanted = {"A": 1, "AAAA": 28}[record]
        addresses += [
            clean(answer.get("data"))
            for answer in (body.get("Answer") or [])
            if isinstance(answer, dict) and answer.get("type") == wanted
        ]
    for address in addresses[:6]:
        data = await _ripestat("network-info", address)
        node = ctx.add("ip", address, "resolves_to")
        for number in (data.get("asns") or [])[:3]:
            ctx.add("asn", f"AS{number}", "announced_by", parent=node)
    ctx.headline = f"{len(addresses)} address(es)"


@enricher(
    "domain_certspotter",
    "Names in certificates (Cert Spotter)",
    "Sub-domains and sibling names seen in recent certificates, 100 at most.",
    kinds={"domain"},
)
async def domain_certspotter(ctx: Context) -> None:
    rows = await fetch_json(
        f"https://api.certspotter.com/v1/issuances?domain={quote(ctx.value, safe='')}"
        "&include_subdomains=true&expand=dns_names"
    )
    root = ctx.value.lower()
    names = {
        clean(name).lower().removeprefix("*.")
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict)
        for name in row.get("dns_names") or []
    } - {root}
    for name in sorted(names)[:100]:
        ctx.add("domain", name, "subdomain" if name.endswith(f".{root}") else "same_certificate")
    ctx.headline = f"{len(names)} other name(s) in certificates"
