"""The flows that come with XenoProxy.

They are declared here rather than stored, so an upgrade improves them everywhere and
nobody can break them: they are read-only, and an analyst who wants a variant copies one.
A step whose provider has no key, or whose interaction the case does not allow, is
refused on its own; the rest of the flow still runs.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from app.models.investigation import InvestigationFlow

AUTHOR = "XenoProxy"
_NAMESPACE = uuid.UUID("6f0f4c1e-6c0e-5a63-9d0b-3b0f7e0a51c4")
_SHIPPED = datetime(2026, 1, 1, tzinfo=UTC)

# A step is "scanner", or "scanner < parent scanner" to run on what the parent found.
_FLOWS: list[tuple[str, str, str, str, list[str]]] = [
    (
        "domain-overview",
        "Domain: overview",
        "Who holds the domain, where it points, its certificates and its past. Passive only.",
        "domain",
        [
            "rdap",
            "dns",
            "dns_identity",
            "domain_certspotter",
            "domain_archive",
            "ip_network < dns",
            "ip_location < dns",
        ],
    ),
    (
        "domain-subdomains",
        "Domain: sub-domains",
        "Sub-domains from four independent sources, then the addresses they resolve to.",
        "domain",
        [
            "crtsh",
            "certificate_history",
            "host_search",
            "common_subdomains",
            "dns < common_subdomains",
        ],
    ),
    (
        "domain-pivots",
        "Domain: sites of the same operator",
        "Favicon, title, trackers and certificate of the site, then other sites sharing them. "
        "Visits the site.",
        "domain",
        [
            "favicon",
            "favicon_sites < favicon",
            "page_fingerprints",
            "title_sites < page_fingerprints",
            "website_trackers",
            "tracker_sites < website_trackers",
            "tls_certificate",
            "certificate_names < tls_certificate",
            "certificate_same_key < tls_certificate",
        ],
    ),
    (
        "domain-infrastructure",
        "Domain: shared infrastructure",
        "Past and present addresses, the domains beside it on them, and its name servers.",
        "domain",
        [
            "passive_dns",
            "nameserver_domains",
            "dns",
            "reverse_ip < dns",
            "shodan_internetdb < dns",
            "ip_network < dns",
        ],
    ),
    (
        "domain-lookalikes",
        "Domain: look-alikes",
        "Registered domains that imitate this one, and who registered them.",
        "domain",
        ["lookalike_domains", "sibling_tlds", "rdap < lookalike_domains"],
    ),
    (
        "website-anatomy",
        "Website: anatomy",
        "Redirects, technologies, links, contacts, published files and mobile applications. "
        "Visits the site.",
        "domain",
        [
            "website",
            "redirect_chain",
            "website_technologies",
            "website_links",
            "website_text",
            "website_trackers",
            "site_files",
            "mobile_apps",
        ],
    ),
    (
        "domain-reputation",
        "Domain: reputation",
        "What threat intelligence sources say about the domain and its addresses.",
        "domain",
        [
            "urlhaus",
            "threatfox",
            "otx",
            "virustotal",
            "google_safebrowsing",
            "dns",
            "abuseipdb < dns",
            "dnsbl < dns",
        ],
    ),
    (
        "ip-profile",
        "IP address: profile",
        "Network, location, open ports, reputation and anonymiser status of an address.",
        "ip",
        [
            "ip_network",
            "ip_location",
            "rdap",
            "shodan_internetdb",
            "abuseipdb",
            "greynoise",
            "dnsbl",
            "tor_exit",
            "asn_overview < ip_network",
        ],
    ),
    (
        "ip-neighbours",
        "IP address: who else is there",
        "Domains hosted on the address now and before, and the sites seen on it.",
        "ip",
        ["reverse_ip", "passive_dns", "ip_sites", "shodan_fingerprints", "tls_certificate"],
    ),
    (
        "url-triage",
        "URL: triage",
        "Where a link really leads, what the page is, and whether it is already known.",
        "url",
        [
            "redirect_chain",
            "website",
            "urlhaus",
            "urlscan",
            "google_safebrowsing",
            "url_domain",
            "rdap < url_domain",
            "dns < url_domain",
        ],
    ),
    (
        "email-footprint",
        "E-mail: footprint",
        "Public profile, known breaches and reputation of an address, and its domain.",
        "email",
        [
            "email_parts",
            "gravatar",
            "emailrep",
            "hibp",
            "hudsonrock_email",
            "username_accounts < email_parts",
            "dns_identity < email_parts",
        ],
    ),
    (
        "username-footprint",
        "Username: footprint",
        "Accounts using the name on public sites, and infostealer exposure.",
        "username",
        ["username_accounts", "hudsonrock_username"],
    ),
    (
        "organization-assets",
        "Organization: assets",
        "Register entry, networks and certificates of an organization, then its prefixes.",
        "organization",
        [
            "sirene_company",
            "organization_asns",
            "organization_certificates",
            "asn_prefixes < organization_asns",
        ],
    ),
    (
        "hash-triage",
        "File hash: triage",
        "Whether the file is known, to which family it belongs, and where it was seen.",
        "hash",
        ["virustotal", "malwarebazaar", "circl_hashlookup", "yaraify", "threatfox", "otx"],
    ),
]


def _steps(chain: list[str]) -> list[dict[str, Any]]:
    # A flow names each scanner once, so the scanner is a stable step identifier.
    steps = []
    for item in chain:
        scanner, _, parent = item.partition(" < ")
        steps.append({"id": scanner, "scanner": scanner, "parent": parent or None})
    return steps


def _build(
    slug: str, name: str, description: str, kind: str, chain: list[str]
) -> InvestigationFlow:
    return InvestigationFlow(
        id=uuid.uuid5(_NAMESPACE, slug),
        name=name,
        description=description,
        input_kind=kind,
        steps=_steps(chain),
        created_by_id=None,
        created_by=AUTHOR,
        updated_at=_SHIPPED,
    )


# Never added to a session: these objects have no row.
_BY_ID = {flow.id: flow for flow in (_build(*entry) for entry in _FLOWS)}


def list_all() -> list[InvestigationFlow]:
    return list(_BY_ID.values())


def get(flow_id: uuid.UUID) -> InvestigationFlow | None:
    return _BY_ID.get(flow_id)


def is_built_in(flow: InvestigationFlow) -> bool:
    return flow.id in _BY_ID
