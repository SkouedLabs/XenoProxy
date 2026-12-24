"""Enrichers that only read the value itself. Nothing leaves the server."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from app.enrichers.base import Context, EnricherError, enricher
from app.services.investigation_scanners import Interaction

MAX_CIDR_ADDRESSES = 256

# Second-level suffixes under which the public registers names. Not the public suffix
# list (which is not shipped with the instance): the usual registry ones, enough to
# avoid reading `co.uk` as a registered domain.
_SECOND_LEVEL = {
    "ac",
    "co",
    "com",
    "edu",
    "gob",
    "gouv",
    "gov",
    "govt",
    "mil",
    "ne",
    "net",
    "nom",
    "or",
    "org",
    "sch",
}


def registered_domain(host: str) -> str:
    """The name someone registered for this host, by the heuristic above."""
    labels = host.strip(".").lower().split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    keep = 3 if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


@enricher(
    "email_parts",
    "Email to domain and user name",
    "Splits the address into its domain and the user name before the @.",
    kinds={"email"},
    interaction=Interaction.LOCAL,
)
async def email_parts(ctx: Context) -> None:
    user, _, domain = ctx.value.strip().lower().rpartition("@")
    if not user:
        raise EnricherError("not an email address")
    ctx.add("domain", domain, "uses_domain")
    ctx.add("username", user.split("+", 1)[0], "has_username")


@enricher(
    "url_domain",
    "URL to domain",
    "Extracts the host name or address of the URL.",
    kinds={"url"},
    interaction=Interaction.LOCAL,
)
async def url_domain(ctx: Context) -> None:
    host = urlsplit(ctx.value).hostname
    if not host:
        raise EnricherError("the URL has no host")
    try:
        ctx.add("ip", str(ipaddress.ip_address(host)), "hosted_on")
    except ValueError:
        ctx.add("domain", host, "hosted_on")


@enricher(
    "root_domain",
    "Host to registered domain",
    "Finds the registered domain a sub-domain belongs to.",
    kinds={"domain"},
    interaction=Interaction.LOCAL,
)
async def root_domain(ctx: Context) -> None:
    parent = registered_domain(ctx.value)
    if parent == ctx.value.strip(".").lower():
        ctx.headline = "Already the registered domain"
        return
    ctx.add("domain", parent, "subdomain_of")


@enricher(
    "prefix_addresses",
    "Prefix to addresses",
    f"Lists the addresses of an IPv4 or IPv6 prefix of at most {MAX_CIDR_ADDRESSES} addresses.",
    kinds={"prefix"},
    interaction=Interaction.LOCAL,
)
async def prefix_addresses(ctx: Context) -> None:
    try:
        network = ipaddress.ip_network(ctx.value.strip(), strict=False)
    except ValueError as exc:
        raise EnricherError("not a network prefix") from exc
    if network.num_addresses > MAX_CIDR_ADDRESSES:
        raise EnricherError(
            f"{network} holds {network.num_addresses} addresses, the limit is {MAX_CIDR_ADDRESSES}"
        )
    for address in network:
        ctx.add("ip", str(address), "contains")
