"""Pivots: from one shared trait to the other assets that carry it.

A favicon, a certificate, an analytics account, a name server or an address used by two
sites relates them. These enrichers ask public indexes, never the target. Sharing is a
lead and not a proof: a shared hosting address or a popular icon relates strangers, so
the answers are capped and say how many there were.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlencode

from app.enrichers.base import (
    Context,
    EnricherError,
    check_status,
    clean,
    enricher,
    fetch,
    fetch_json,
)
from app.enrichers.local import registered_domain

MAX_SITES = 60
MAX_CERTIFICATES = 40
_HOST = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SHODAN = "https://api.shodan.io"


def _host(value: object) -> str:
    text = clean(value).lower().rstrip(".").removeprefix("*.")
    return text if _HOST.fullmatch(text) else ""


def _quoted(value: str) -> str:
    """A phrase of a search language. Quotes and backslashes would end it."""
    return '"' + value.replace("\\", " ").replace('"', " ").strip() + '"'


def _day(milliseconds: object) -> str:
    if not isinstance(milliseconds, int | float) or milliseconds <= 0:
        return ""
    try:
        return datetime.fromtimestamp(milliseconds / 1000, UTC).date().isoformat()
    except (ValueError, OverflowError, OSError):
        return ""


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# --------------------------------------------------------------------------
# urlscan.io
# --------------------------------------------------------------------------


async def _urlscan(ctx: Context, query: str, relation: str) -> int:
    """Relate the sites of the public scans matching `query`."""
    key = ctx.config.get("urlscan_key")
    body = await fetch_json(
        f"https://urlscan.io/api/v1/search/?{urlencode({'q': query, 'size': 100})}",
        headers={"API-Key": key} if key else {},
    )
    rows = body.get("results") if isinstance(body, dict) else None
    seen: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        page = row.get("page") if isinstance(row, dict) else None
        if not isinstance(page, dict):
            continue
        host = _host(page.get("domain"))
        if not host or host in seen or host == ctx.value.lower():
            continue
        if len(seen) >= MAX_SITES:
            break
        seen.add(host)
        node = ctx.add(
            "domain",
            host,
            relation,
            reverse=True,
            page_title=clean(page.get("title"))[:200],
            server=page.get("server"),
        )
        address = clean(page.get("ip"))
        if ctx.kind != "ip" and _is_ip(address):
            ctx.add("ip", address, "resolves_to", parent=node, as_name=page.get("asnname"))
    ctx.headline = f"{len(seen)} site(s) in the public scans of urlscan.io"
    return len(seen)


@enricher(
    "favicon_sites",
    "Sites with the same favicon",
    "Searches the public scans of urlscan.io for the icon's hash.",
    kinds={"favicon"},
    uses=("urlscan_key",),
)
async def favicon_sites(ctx: Context) -> None:
    digest = ctx.value.strip().lower()
    if not _SHA256.fullmatch(digest):
        raise EnricherError("a favicon node holds the SHA-256 of the icon")
    await _urlscan(ctx, f"hash:{digest}", "has_favicon")


@enricher(
    "title_sites",
    "Sites with the same page title",
    "Searches the public scans of urlscan.io for the exact title.",
    kinds={"fingerprint"},
    uses=("urlscan_key",),
)
async def title_sites(ctx: Context) -> None:
    prefix, _, title = ctx.value.partition(":")
    if prefix.lower() != "title" or len(title.strip()) < 4:
        raise EnricherError("only a fingerprint written title:<page title> can be searched")
    await _urlscan(ctx, f"page.title:{_quoted(title)}", "has_title")


@enricher(
    "ip_sites",
    "Sites scanned on this address",
    "Searches the public scans of urlscan.io for pages served by the address.",
    kinds={"ip"},
    uses=("urlscan_key",),
)
async def ip_sites(ctx: Context) -> None:
    await _urlscan(ctx, f"page.ip:{_quoted(ctx.value)}", "resolves_to")


# --------------------------------------------------------------------------
# HackerTarget
# --------------------------------------------------------------------------


async def _hackertarget(tool: str, query: str) -> list[str]:
    """The lines of an answer. Errors come as text, with status 200."""
    url = f"https://api.hackertarget.com/{tool}/?{urlencode({'q': query})}"
    result = await fetch(url, headers={"Accept": "text/plain"})
    check_status(url, result)
    lines = [line.strip() for line in result.text.splitlines() if line.strip()]
    first = lines[0].lower() if lines else ""
    if "api count exceeded" in first:
        raise EnricherError("api.hackertarget.com refused the request: daily quota reached")
    if first.startswith(("no ", "error")):
        return []
    return lines


def _relate_hosts(ctx: Context, lines: list[str], relation: str) -> int:
    hosts = dict.fromkeys(h for h in (_host(re.split(r"[\s,]", x)[0]) for x in lines) if h)
    hosts.pop(ctx.value.lower(), None)
    for host in list(hosts)[:MAX_SITES]:
        ctx.add("domain", host, relation, reverse=True)
    return len(hosts)


def _count(total: int, what: str) -> str:
    return f"{total} {what}" + (f", {MAX_SITES} kept" if total > MAX_SITES else "")


@enricher(
    "tracker_sites",
    "Sites with the same analytics account",
    "Finds the sites carrying the identifier, with HackerTarget and then urlscan.io.",
    kinds={"tracker"},
    uses=("urlscan_key",),
)
async def tracker_sites(ctx: Context) -> None:
    identifier = ctx.value.strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{6,64}", identifier):
        raise EnricherError("this identifier is too short to be searched")
    if re.match(r"(?i)(ua-|(ca-)?pub-)", identifier):
        # The last number of a UA identifier is the property: the account is what is shared.
        account = re.sub(r"(?i)^(ua-\d+)-\d+$", r"\1", identifier)
        lines = await _hackertarget("analyticslookup", account.removeprefix("ca-"))
        total = _relate_hosts(ctx, lines, "tracked_by")
        ctx.headline = _count(total, "site(s) with this account")
        return
    await _urlscan(ctx, f"filename:{_quoted(identifier)}", "tracked_by")


@enricher(
    "reverse_ip",
    "Domains hosted on this address",
    f"Host names known to point at the address (HackerTarget), {MAX_SITES} at most.",
    kinds={"ip"},
)
async def reverse_ip(ctx: Context) -> None:
    total = _relate_hosts(ctx, await _hackertarget("reverseiplookup", ctx.value), "resolves_to")
    ctx.headline = _count(total, "domain(s) on this address")


@enricher(
    "nameserver_domains",
    "Domains using this name server",
    f"Start from the name server's own host name (HackerTarget), {MAX_SITES} at most.",
    kinds={"domain"},
)
async def nameserver_domains(ctx: Context) -> None:
    total = _relate_hosts(ctx, await _hackertarget("findshareddns", ctx.value), "name_server")
    ctx.headline = _count(total, "domain(s) using it as a name server")


@enricher(
    "host_search",
    "Known hosts of the domain",
    f"Sub-domains with their address, from HackerTarget's index, {MAX_SITES} at most.",
    kinds={"domain"},
)
async def host_search(ctx: Context) -> None:
    lines = await _hackertarget("hostsearch", ctx.value)
    for line in lines[:MAX_SITES]:
        name, _, address = line.partition(",")
        host = _host(name)
        if not host:
            continue
        node = ctx.root if host == ctx.value.lower() else ctx.add("domain", host, "subdomain")
        if _is_ip(address.strip()):
            ctx.add("ip", address.strip(), "resolves_to", parent=node)
    ctx.headline = _count(len(lines), "host(s)")


# --------------------------------------------------------------------------
# Passive DNS
# --------------------------------------------------------------------------

_DNS_RELATIONS = {
    "a": ("ip", "resolved_to"),
    "aaaa": ("ip", "resolved_to"),
    "cname": ("domain", "alias_of"),
    "ns": ("domain", "name_server"),
    "mx": ("domain", "mail_server"),
}


@enricher(
    "passive_dns",
    "Past resolutions (passive DNS)",
    "What the name pointed at, or which names pointed at the address, with the dates they "
    "were seen (Mnemonic).",
    kinds={"domain", "ip"},
)
async def passive_dns(ctx: Context) -> None:
    body = await fetch_json(
        f"https://api.mnemonic.no/pdns/v3/{quote(ctx.value, safe='')}?limit=200", missing_ok=True
    )
    rows = body.get("data") if isinstance(body, dict) else None
    known: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or len(known) >= MAX_SITES:
            continue
        kind, relation = _DNS_RELATIONS.get(clean(row.get("rrtype")).lower(), ("", ""))
        query, answer = clean(row.get("query")).lower(), clean(row.get("answer")).lower()
        backwards = answer.rstrip(".") == ctx.value.lower()
        other = query if backwards else answer
        if backwards:
            kind = "domain" if kind else ""
        value = other if kind == "ip" and _is_ip(other) else _host(other) if kind else ""
        if not value or value == ctx.value.lower() or value in known:
            continue
        known.add(value)
        ctx.add(
            kind,
            value,
            relation,
            reverse=backwards,
            first_seen=_day(row.get("firstSeenTimestamp")),
            last_seen=_day(row.get("lastSeenTimestamp")),
        )
    ctx.headline = f"{len(known)} past relation(s)"


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------


async def resolve(name: str, record: str) -> list[str]:
    """Records of a name, over HTTPS. An unknown name has none."""
    query = urlencode({"name": name, "type": record})
    body = await fetch_json(f"https://dns.google/resolve?{query}", timeout=10)
    answers = body.get("Answer") if isinstance(body, dict) else None
    return [
        clean(str(item["data"]).replace('" "', "").strip('"'))
        for item in (answers if isinstance(answers, list) else [])
        if isinstance(item, dict) and item.get("data")
    ]


async def resolve_many(names: list[str], record: str = "A") -> dict[str, list[str]]:
    """The names that answer. A lookup that fails counts as no answer, unless all fail."""
    gate = asyncio.Semaphore(8)
    failures: list[EnricherError] = []

    async def one(name: str) -> tuple[str, list[str]]:
        async with gate:
            try:
                return name, await resolve(name, record)
            except EnricherError as exc:
                failures.append(exc)
                return name, []

    found = dict(await asyncio.gather(*(one(name) for name in names)))
    if names and len(failures) == len(names):
        raise failures[0]
    return {name: answers for name, answers in found.items() if answers}


# Ownership proofs left in TXT records: the account behind one is often shared.
_TXT_TOKENS: tuple[tuple[str, str], ...] = (
    ("google-site-verification=", "Google Search Console"),
    ("ms=", "Microsoft 365"),
    ("facebook-domain-verification=", "Meta Business"),
    ("apple-domain-verification=", "Apple"),
    ("atlassian-domain-verification=", "Atlassian"),
    ("adobe-idp-site-verification=", "Adobe"),
    ("docusign=", "DocuSign"),
    ("stripe-verification=", "Stripe"),
    ("yandex-verification:", "Yandex"),
    ("openai-domain-verification=", "OpenAI"),
    ("zoho-verification=", "Zoho"),
    ("have-i-been-pwned-verification=", "Have I Been Pwned"),
)
_REPORT_ADDRESS = re.compile(r"mailto:([^\s,;!@]{1,64}@[^\s,;!]{3,253})", re.IGNORECASE)


@enricher(
    "dns_identity",
    "Accounts and senders in DNS",
    "Reads SPF, DMARC, SOA and TXT records: allowed senders, report addresses and the "
    "accounts of the services that verified the domain.",
    kinds={"domain"},
)
async def dns_identity(ctx: Context) -> None:
    txt, dmarc, soa = await asyncio.gather(
        resolve(ctx.value, "TXT"), resolve(f"_dmarc.{ctx.value}", "TXT"), resolve(ctx.value, "SOA")
    )
    services = 0
    for record in txt[:60]:
        lowered = record.lower()
        if lowered.startswith("v=spf1"):
            ctx.facts["spf"] = record[:500]
            _senders(ctx, record)
            continue
        for prefix, service in _TXT_TOKENS:
            if lowered.startswith(prefix):
                token = record[len(prefix) :].strip()
                services += bool(ctx.add("tracker", token, "verified_with", service=service))
                break
    for record in dmarc[:3]:
        if not record.lower().startswith("v=dmarc1"):
            continue
        ctx.facts["dmarc"] = record[:500]
        for address in dict.fromkeys(_REPORT_ADDRESS.findall(record)):
            ctx.add("email", address.lower(), "reports_to")
    if soa:
        # The second field is the zone's contact, its first dot standing for the @.
        fields = soa[0].split()
        contact = fields[1].rstrip(".") if len(fields) > 1 else ""
        user, _, host = re.sub(r"\\\.", "\0", contact).partition(".")
        if user and _host(host):
            ctx.add("email", f"{user}@{host}".replace("\0", ".").lower(), "zone_contact")
    ctx.headline = f"{services} verified service(s), DMARC {'set' if dmarc else 'missing'}"


def _senders(ctx: Context, record: str) -> None:
    for term in record.split()[1:40]:
        name, _, value = term.lstrip("+-~?").partition(":")
        if name.lower() in {"ip4", "ip6"} and value:
            ctx.add("prefix" if "/" in value else "ip", value, "sends_from")
        elif name.lower() == "include":
            ctx.add("domain", _host(value), "sends_through")
    redirect = re.search(r"\bredirect=(\S+)", record)
    if redirect:
        ctx.add("domain", _host(redirect[1]), "sends_through")


_COMMON_NAMES = (  # noqa: SIM905
    "www mail webmail smtp imap pop mx autodiscover autoconfig ftp sftp ssh vpn remote rdp "
    "gateway portal intranet extranet admin administration panel cpanel plesk login sso auth "
    "id accounts api api2 app apps mobile m dev test staging stage preprod uat qa demo beta "
    "old new backup db sql git gitlab jenkins ci jira wiki docs help support status monitor "
    "grafana blog news shop store pay cdn static assets media img files cloud nextcloud "
    "owncloud exchange owa ns1 ns2 dns proxy crm erp hr"
).split()


@enricher(
    "common_subdomains",
    "Usual sub-domains",
    f"Resolves {len(_COMMON_NAMES)} usual names under the domain, over public DNS.",
    kinds={"domain"},
)
async def common_subdomains(ctx: Context) -> None:
    root = ctx.value.strip(".").lower()
    # A zone with a wildcard answers for every name, including one nobody would create.
    probe = f"xn0-{len(root)}-no-such-host.{root}"
    found = await resolve_many([probe, *(f"{name}.{root}" for name in _COMMON_NAMES)])
    wildcard = set(found.pop(probe, []))
    if wildcard:
        found = {name: seen for name, seen in found.items() if not wildcard & set(seen)}
        ctx.facts["wildcard_dns"] = True
    for name, answers in found.items():
        node = ctx.add("domain", name, "subdomain")
        for address in [a for a in answers if _is_ip(a)][:4]:
            ctx.add("ip", address, "resolves_to", parent=node)
    ctx.headline = f"{len(found)} name(s) exist" + (", wildcard zone" if wildcard else "")


_TLDS = (  # noqa: SIM905
    "com net org info biz eu fr de uk co.uk es it nl be ch at pl pt se io co app dev shop "
    "online site xyz top me tv cc us ca ru cn in com.br com.au"
).split()


@enricher(
    "sibling_tlds",
    "Same name under other extensions",
    f"Checks {len(_TLDS)} extensions for the same name. Another holder may own them.",
    kinds={"domain"},
)
async def sibling_tlds(ctx: Context) -> None:
    root = registered_domain(ctx.value)
    label = root.split(".", 1)[0]
    found = await resolve_many([n for t in _TLDS if (n := f"{label}.{t}") != root], "NS")
    for name, servers in found.items():
        ctx.add("domain", name, "same_name_as", reverse=True, name_servers=servers[:4])
    ctx.headline = f"{len(found)} other extension(s) registered"


_SWAPS = {"o": "0", "0": "o", "l": "1", "1": "l", "i": "1", "e": "3", "a": "4", "s": "5"}
_LURES = ("login", "secure", "support", "account", "mail", "online")
_NEAR = {
    "a": "qz", "b": "vn", "c": "xv", "d": "sf", "e": "wr", "f": "dg", "g": "fh", "h": "gj",
    "i": "uo", "j": "hk", "k": "jl", "l": "km", "m": "n", "n": "bm", "o": "ip", "p": "o",
    "q": "wa", "r": "et", "s": "ad", "t": "ry", "u": "yi", "v": "cb", "w": "qe", "x": "zc",
    "y": "tu", "z": "ax",
}  # fmt: skip


def lookalikes(domain: str, limit: int = 150) -> list[str]:
    """Names a victim could mistake for this one, the most deceptive techniques first."""
    root = registered_domain(domain)
    label, _, suffix = root.partition(".")
    out: dict[str, None] = {}
    size = range(len(label))
    out.update(
        {label[:i] + _SWAPS[label[i]] + label[i + 1 :]: None for i in size if label[i] in _SWAPS}
    )
    for old, new in (("m", "rn"), ("rn", "m"), ("w", "vv"), ("cl", "d"), ("d", "cl")):
        if old in label:
            out[label.replace(old, new, 1)] = None
    out.update({f"{label}-{word}": None for word in _LURES})
    out.update({label[:i] + label[i + 1 :]: None for i in size})
    out.update({label[:i] + label[i + 1] + label[i] + label[i + 2 :]: None for i in size[:-1]})
    out.update({label[:i] + label[i] + label[i:]: None for i in size})
    out.update({label[:i] + "-" + label[i:]: None for i in size[1:]})
    out.update(
        {label[:i] + n + label[i + 1 :]: None for i in size for n in _NEAR.get(label[i], "")}
    )
    valid = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$")
    return [f"{n}.{suffix}" for n in out if n != label and valid.fullmatch(n)][:limit]


@enricher(
    "lookalike_domains",
    "Look-alike domains",
    "Builds up to 150 typos and imitations of the name and keeps the registered ones.",
    kinds={"domain"},
)
async def lookalike_domains(ctx: Context) -> None:
    names = lookalikes(ctx.value.strip(".").lower())
    if not names:
        raise EnricherError("the name is too short to imitate")
    found = await resolve_many(names, "NS")
    for name, servers in found.items():
        ctx.add("domain", name, "looks_like", reverse=True, name_servers=servers[:4])
    ctx.headline = f"{len(found)} registered out of {len(names)} look-alikes"


# --------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------


@enricher(
    "certificate_history",
    "Certificates of the domain",
    "Certificates issued for the name in the public logs, with the names they cover and "
    "their key (Cert Spotter).",
    kinds={"domain"},
)
async def certificate_history(ctx: Context) -> None:
    rows = await fetch_json(
        f"https://api.certspotter.com/v1/issuances?domain={quote(ctx.value, safe='')}"
        "&include_subdomains=true&expand=dns_names&expand=issuer"
    )
    kept = [r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict)]
    keys: set[str] = set()
    for row in kept[-MAX_CERTIFICATES:]:
        issuer = _dict(row, "issuer")
        key = clean(row.get("pubkey_sha256")).lower()
        keys.add(key)
        node = ctx.add(
            "certificate",
            clean(row.get("cert_sha256")).lower(),
            "certified_by",
            valid_from=clean(row.get("not_before"))[:10],
            valid_until=clean(row.get("not_after"))[:10],
            public_key_sha256=key,
            issuer=issuer.get("friendly_name") or issuer.get("name"),
        )
        for name in (row.get("dns_names") or [])[:20] if node else []:
            host = _host(name)
            if host and host != ctx.value.lower():
                ctx.add("domain", host, "covers", parent=node)
    ctx.headline = f"{len(kept)} certificate(s), {len(keys)} key(s)"


async def _crtsh(ctx: Context, query: dict[str, str], relation: str) -> int:
    """Relate the names of the certificates crt.sh finds."""
    rows = await fetch_json(
        f"https://crt.sh/?{urlencode({**query, 'output': 'json'})}", missing_ok=True, timeout=60
    )
    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        text = f"{row.get('common_name') or ''}\n{row.get('name_value') or ''}"
        for name in text.splitlines():
            host = _host(name)
            if not host or host in names or len(names) >= MAX_SITES:
                continue
            names.add(host)
            ctx.add("domain", host, relation, issued=clean(row.get("not_before"))[:10])
    ctx.headline = f"{len(names)} name(s) in the certificate logs"
    return len(names)


@enricher(
    "certificate_names",
    "Names covered by the certificate",
    "Looks the certificate up in the public logs (crt.sh) by its serial number, or by its "
    "fingerprint when the serial is unknown.",
    kinds={"certificate"},
)
async def certificate_names(ctx: Context) -> None:
    serial = clean(ctx.data.get("serial")).lower()
    digest = ctx.value.strip().lower()
    if re.fullmatch(r"[0-9a-f]{8,40}", serial):
        await _crtsh(ctx, {"serial": serial.zfill(len(serial) + len(serial) % 2)}, "covers")
    elif _SHA256.fullmatch(digest):
        await _crtsh(ctx, {"q": digest}, "covers")
    else:
        raise EnricherError("a certificate node holds the SHA-256 of the certificate")


@enricher(
    "certificate_same_key",
    "Names using the same private key",
    "Finds other certificates issued for the same key pair (crt.sh). Two sites sharing a key "
    "share an operator.",
    kinds={"certificate"},
)
async def certificate_same_key(ctx: Context) -> None:
    key = clean(ctx.data.get("public_key_sha256")).lower()
    if not _SHA256.fullmatch(key):
        raise EnricherError(
            "the key of this certificate is unknown: get the certificate from its site or from "
            "the domain's certificates first"
        )
    await _crtsh(ctx, {"spkisha256": key}, "same_key_as")


@enricher(
    "organization_certificates",
    "Certificates issued to the organization",
    "Names in certificates whose subject is this organization (crt.sh).",
    kinds={"organization"},
)
async def organization_certificates(ctx: Context) -> None:
    await _crtsh(ctx, {"O": ctx.value}, "certified_domain")


# --------------------------------------------------------------------------
# Shodan
# --------------------------------------------------------------------------

# Prefix of a fingerprint node to the Shodan filter that searches it.
_FILTERS = {
    "jarm": "ssl.jarm",
    "ja3s": "ssl.ja3s",
    "title": "http.title",
    "html": "http.html_hash",
    "favicon": "http.favicon.hash",
    "ssh": "",
    "etag": "",
}


def shodan_query(kind: str, value: str, data: dict[str, Any]) -> str:
    """The search for a node. Raises when the node has nothing Shodan indexes."""
    if kind == "favicon":
        number = clean(data.get("favicon_hash"))
        if not re.fullmatch(r"-?\d{1,10}", number):
            raise EnricherError("the Shodan hash of this icon is unknown: scan its site first")
        return f"http.favicon.hash:{number}"
    if kind == "certificate":
        return f"ssl.cert.fingerprint:{_quoted(value)}"
    if kind == "tracker":
        return f"http.html:{_quoted(value)}"
    prefix, _, rest = value.partition(":")
    name = _FILTERS.get(prefix.lower())
    if name is None or not rest.strip():
        raise EnricherError(f"Shodan does not index a {prefix[:20]} fingerprint")
    return f"{name}:{_quoted(rest)}" if name else _quoted(rest)


@enricher(
    "shodan_search",
    "Servers with the same trait (Shodan)",
    "Finds the servers showing the same icon, certificate, tracker, JARM, title or SSH key.",
    kinds={"favicon", "fingerprint", "certificate", "tracker"},
    needs=("shodan_key",),
)
async def shodan_search(ctx: Context) -> None:
    query = shodan_query(ctx.kind, ctx.value, ctx.data)
    parameters = urlencode({"key": ctx.config["shodan_key"], "query": query})
    body = await fetch_json(f"{_SHODAN}/shodan/host/search?{parameters}")
    rows = body.get("matches") if isinstance(body, dict) else None
    addresses: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        address = clean(row.get("ip_str")) if isinstance(row, dict) else ""
        if not _is_ip(address) or address in addresses:
            continue
        addresses.add(address)
        node = ctx.add(
            "ip", address, "shares", reverse=True, port=row.get("port"), owner=row.get("org")
        )
        for name in (row.get("hostnames") or [])[:5]:
            ctx.add("domain", _host(name), "resolves_to", parent=node, reverse=True)
    total = body.get("total") if isinstance(body, dict) else 0
    ctx.headline = f"{total or len(addresses)} service(s), {len(addresses)} address(es) kept"


@enricher(
    "shodan_fingerprints",
    "Fingerprints of the server (Shodan)",
    "Favicon, certificate, JARM, title and SSH key Shodan recorded for the address, as nodes "
    "to pivot on.",
    kinds={"ip"},
    needs=("shodan_key",),
)
async def shodan_fingerprints(ctx: Context) -> None:
    body = await fetch_json(
        f"{_SHODAN}/shodan/host/{quote(ctx.value, safe='')}?"
        f"{urlencode({'key': ctx.config['shodan_key']})}",
        missing_ok=True,
    )
    found = 0
    for row in (body.get("data") or [])[:60] if isinstance(body, dict) else []:
        if not isinstance(row, dict):
            continue
        web, tls, ssh = (_dict(row, name) for name in ("http", "ssl", "ssh"))
        traits = {
            "favicon": _dict(web, "favicon").get("hash"),
            "html": web.get("html_hash"),
            "title": web.get("title"),
            "jarm": tls.get("jarm"),
            "ja3s": tls.get("ja3s"),
            "ssh": ssh.get("fingerprint"),
        }
        for prefix, trait in traits.items():
            text = clean(trait)[:200]
            # An empty JARM is all zeros: every closed handshake shares it.
            if text and text.strip("0"):
                found += bool(
                    ctx.add(
                        "fingerprint", f"{prefix}:{text}", f"has_{prefix}", port=row.get("port")
                    )
                )
        certificate = _dict(tls, "cert")
        ctx.add(
            "certificate",
            clean(_dict(certificate, "fingerprint").get("sha256")).lower(),
            "presented",
            subject=_dict(certificate, "subject").get("CN"),
        )
    ctx.headline = f"{found} fingerprint(s)" if body else "Unknown to Shodan"


def _dict(row: dict[str, Any], name: str) -> dict[str, Any]:
    value = row.get(name)
    return value if isinstance(value, dict) else {}
