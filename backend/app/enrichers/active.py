"""Enrichers that reach the target itself: its site, its certificate, its ports.

All are marked active: the target can see and log the requests. They only run when an
administrator allowed active scans, and every destination passes the same checks as the
rest of the instance (no private address, no metadata endpoint).
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from collections import deque
from datetime import UTC
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtensionOID, NameOID

from app.core import http_client
from app.enrichers import web
from app.enrichers.base import Context, EnricherError, clean, enricher
from app.enrichers.local import registered_domain
from app.services.investigation_scanners import Interaction

MAX_LINKS = 40
MAX_CRAWL = 10
_SITE = {"domain", "url"}
_ACTIVE = Interaction.ACTIVE

# The usual exposed services. A short list on purpose: this says what is open, it is
# not a port scanner.
PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    9200: "elasticsearch",
    27017: "mongodb",
}


def _domain_facts(ctx: Context, page: web.Page, document: web.Document) -> None:
    ctx.facts.update(
        page_title=clean(document.title)[:200],
        http_status=page.status,
        page_description=clean(document.meta.get("description"))[:300],
    )


@enricher(
    "website",
    "Website",
    "Loads the home page (or the URL) and follows its redirects.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def website(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    document = web.parse(page)
    if ctx.kind == "url" and page.url == ctx.value:
        _domain_facts(ctx, page, document)
    else:
        ctx.add(
            "url",
            page.url,
            "redirects_to" if ctx.kind == "url" else "serves",
            page_title=clean(document.title)[:200],
            http_status=page.status,
            page_description=clean(document.meta.get("description"))[:300],
            server=clean(page.headers.get("server")),
            redirects=len(page.redirects),
        )
    ctx.headline = f"HTTP {page.status}: {clean(document.title)[:120] or 'no title'}"


@enricher(
    "website_links",
    "Outgoing links",
    f"Other domains the page links to or loads resources from, {MAX_LINKS} at most.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def website_links(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    document = web.parse(page)
    own = registered_domain(urlsplit(page.url).hostname or "")
    kept: set[str] = set()
    for relation, urls in (("links_to", document.links), ("loads_from", document.resources)):
        for url in urls:
            host = http_client.url_host(url)
            if not host or registered_domain(host) == own or host in kept:
                continue
            if len(kept) >= MAX_LINKS:
                break
            kept.add(host)
            ctx.add("domain", host, relation)
    ctx.headline = f"{len(kept)} external domain(s) on the page"


@enricher(
    "website_crawl",
    "Crawl for contacts",
    f"Reads up to {MAX_CRAWL} pages of the site, one at a time, and collects email "
    "addresses, phone links and social accounts.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def website_crawl(ctx: Context) -> None:
    first = await web.fetch_site(ctx.kind, ctx.value)
    host = urlsplit(first.url).hostname
    queue: deque[str] = deque()
    seen = {first.url.rstrip("/")}
    read = 0
    page: web.Page | None = first
    while page is not None:
        read += 1
        document = web.parse(page)
        for address in web.emails(document):
            ctx.add("email", address, "contact_email", found_on=page.url)
        for number in web.phones(document):
            ctx.add("phone", number, "contact_phone", found_on=page.url)
        for link in document.links:
            try:
                target = urlsplit(link)
            except ValueError:
                continue
            if registered_domain(target.hostname or "") in _SOCIAL and target.path.strip("/"):
                # A share button points at the network, not at an account of the site.
                sharing = "share" in link or "intent" in link
                ctx.add("account", None if sharing else link.split("?", 1)[0], "social_account")
            elif (
                target.hostname == host
                and link.rstrip("/") not in seen
                and not target.path.lower().endswith(_BINARY)
            ):
                seen.add(link.rstrip("/"))
                # Contact and legal pages are where addresses are: read them first.
                hot = any(word in target.path.lower() for word in _CONTACT_WORDS)
                (queue.appendleft if hot else queue.append)(link)
        page = None
        while queue and read < MAX_CRAWL and page is None:
            await asyncio.sleep(0.5)
            with contextlib.suppress(EnricherError):
                candidate = await web.fetch(queue.popleft())
                if urlsplit(candidate.url).hostname == host:
                    page = candidate
    ctx.headline = f"{read} page(s) read, {len(ctx.graph.nodes) - 1} contact(s) found"


_SOCIAL = {
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "tiktok.com",
    "pinterest.com",
    "pinterest.fr",
    "github.com",
    "t.me",
    "bsky.app",
}
_BINARY = (".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".zip", ".mp4", ".svg", ".docx")
_CONTACT_WORDS = ("contact", "mention", "legal", "about", "propos", "equipe", "team", "privacy")


@enricher(
    "website_trackers",
    "Analytics identifiers",
    "Analytics and advertising identifiers in the page. The same one on two sites means "
    "the same account.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def website_trackers(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    for service, identifier in web.trackers(page.text):
        ctx.add("tracker", identifier, "tracked_by", service=service)


@enricher(
    "website_technologies",
    "Technologies",
    "Server, CMS, frameworks and libraries recognised from headers, cookies and markup.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def website_technologies(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    for name, sign in web.technologies(page, web.parse(page)).items():
        ctx.add("technology", name, "uses", detected_by=sign)


@enricher(
    "website_text",
    "Page text",
    "Keeps the visible text of the page in the node's details.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def website_text(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    document = web.parse(page)
    _domain_facts(ctx, page, document)
    ctx.facts["page_text"] = document.text[:4000]
    ctx.headline = f"{len(document.text)} characters of text"


def _addresses(host: str) -> str:
    """One checked address of the host. Connecting to it, not to the name, means the
    address that was checked is the address that is reached."""
    try:
        http_client.validate_destination(f"https://{f'[{host}]' if ':' in host else host}/")
        addresses = http_client._resolve(host)
    except http_client.OutboundRequestError as exc:
        raise EnricherError(str(exc)) from exc
    allowed = [a for a in addresses if not http_client.is_private_address(a)]
    if not allowed:
        raise EnricherError("no public address to connect to")
    return min(allowed, key=lambda a: ":" in a)  # IPv4 first: containers rarely have IPv6


def _refuse_behind_proxy(ctx: Context) -> None:
    """A raw connection cannot go through an HTTP proxy, so it must not go around one."""
    try:
        proxied = http_client.current_route().proxy or http_client._chosen_profile()
    except http_client.OutboundRequestError as exc:
        raise EnricherError(str(exc)) from exc
    if proxied:
        raise EnricherError(
            "this instance sends its traffic through a proxy, which a direct "
            "connection would bypass"
        )


@enricher(
    "tls_certificate",
    "TLS certificate",
    "Connects on port 443 and reads the certificate: issuer, dates and other names covered.",
    kinds={"domain", "ip"},
    interaction=_ACTIVE,
)
async def tls_certificate(ctx: Context) -> None:
    _refuse_behind_proxy(ctx)
    host = ctx.value.strip().rstrip(".")
    address = await asyncio.to_thread(_addresses, host)
    tls = ssl.create_default_context()
    # The certificate is what is being examined, so an invalid one is read, not refused.
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    name = host if ctx.kind == "domain" else None
    try:
        async with asyncio.timeout(10):
            _, writer = await asyncio.open_connection(
                address, 443, ssl=tls, server_hostname=name or ""
            )
    except (OSError, TimeoutError, ValueError) as exc:
        raise EnricherError(f"no TLS service on {address}:443 ({type(exc).__name__})") from exc
    try:
        channel = writer.get_extra_info("ssl_object")
        der, version = channel.getpeercert(binary_form=True), channel.version()
    finally:
        writer.close()
    if not der:
        raise EnricherError("the server presented no certificate")
    _describe_certificate(ctx, der, version or "")


def _describe_certificate(ctx: Context, der: bytes, version: str) -> None:
    cert = x509.load_der_x509_certificate(der)

    def attribute(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
        values = name.get_attributes_for_oid(oid)
        return clean(values[0].value) if values else ""

    # Kept when a certificate is renewed with the same key: a pivot of its own.
    key = hashes.Hash(hashes.SHA256())
    key.update(cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
    until = cert.not_valid_after_utc.astimezone(UTC).date().isoformat()
    node = ctx.add(
        "certificate",
        cert.fingerprint(hashes.SHA256()).hex(),
        "presented",
        subject=attribute(cert.subject, NameOID.COMMON_NAME),
        valid_from=cert.not_valid_before_utc.date().isoformat(),
        valid_until=until,
        serial=f"{cert.serial_number:x}",
        public_key_sha256=key.finalize().hex(),
        tls_version=version,
    )
    issuer = attribute(cert.issuer, NameOID.ORGANIZATION_NAME)
    ctx.add(
        "issuer", issuer or attribute(cert.issuer, NameOID.COMMON_NAME), "issued_by", parent=node
    )
    ctx.add(
        "organization", attribute(cert.subject, NameOID.ORGANIZATION_NAME), "issued_to", parent=node
    )
    try:
        names = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value.get_values_for_type(x509.DNSName)  # type: ignore[attr-defined]
    except x509.ExtensionNotFound:
        names = []
    for covered in names[:50]:
        ctx.add("domain", covered.removeprefix("*.").lower(), "covers", parent=node)
    ctx.headline = f"{issuer or 'Unknown issuer'}, valid until {until}, {len(names)} name(s)"


@enricher(
    "tcp_ports",
    "Open TCP ports",
    f"Tries {len(PORTS)} usual ports with a plain connection. Only on hosts you are "
    "authorised to test.",
    kinds={"ip", "domain"},
    interaction=_ACTIVE,
)
async def tcp_ports(ctx: Context) -> None:
    _refuse_behind_proxy(ctx)
    address = await asyncio.to_thread(_addresses, ctx.value.strip().rstrip("."))
    gate = asyncio.Semaphore(8)

    async def probe(port: int) -> int | None:
        async with gate:
            try:
                async with asyncio.timeout(3):
                    _, writer = await asyncio.open_connection(address, port)
            except (OSError, TimeoutError):
                return None
            writer.close()
            return port

    opened = [p for p in await asyncio.gather(*(probe(p) for p in PORTS)) if p]
    for port in opened:
        ctx.add("service", f"{address}:{port}", "exposes", port=port, service=PORTS[port])
    ctx.headline = f"{len(opened)} of {len(PORTS)} ports open on {address}"
