"""Fingerprints read from the target: favicon, page, published files, redirects.

A fingerprint is a value two servers share because the same hands set them up. Each one
becomes a node of its own, which the pivots of `pivots.py` then look up elsewhere.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from app.core.http_client import url_host
from app.enrichers import web
from app.enrichers.base import Context, EnricherError, clean, enricher
from app.services.investigation_scanners import Interaction

MAX_ICON_BYTES = 1_000_000
MAX_FILE_LINES = 2000
_SITE = {"domain", "url"}
_ACTIVE = Interaction.ACTIVE
_IMAGE_SIGNS = (
    b"\x00\x00\x01\x00",
    b"\x89PNG",
    b"GIF8",
    b"\xff\xd8\xff",
    b"RIFF",
    b"BM",
)


def murmur3(data: bytes) -> int:
    """MurmurHash3 x86 32-bit, signed: the favicon hash Shodan and FOFA index."""
    mask = 0xFFFFFFFF

    def mix(k: int) -> int:
        k = (k * 0xCC9E2D51) & mask
        k = ((k << 15) | (k >> 17)) & mask
        return (k * 0x1B873593) & mask

    h, whole = 0, len(data) // 4 * 4
    for i in range(0, whole, 4):
        h ^= mix(int.from_bytes(data[i : i + 4], "little"))
        h = ((h << 13) | (h >> 19)) & mask
        h = (h * 5 + 0xE6546B64) & mask
    if data[whole:]:
        h ^= mix(int.from_bytes(data[whole:], "little"))
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & mask
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & mask
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


def favicon_hash(icon: bytes) -> int:
    """Shodan hashes the base64 text of the file, line breaks included."""
    return murmur3(base64.encodebytes(icon))


def _is_image(content: bytes) -> bool:
    return content.startswith(_IMAGE_SIGNS) or b"<svg" in content[:1000].lower()


@enricher(
    "favicon",
    "Favicon",
    "Downloads the icon of the site and computes its hashes, to find other sites using it.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def favicon(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    declared = web.parse(page).icons[:3]
    found = 0
    for address in dict.fromkeys([*declared, urljoin(page.url, "/favicon.ico")]):
        try:
            answer, content = await web.download(address, limit=MAX_ICON_BYTES)
        except EnricherError:
            continue
        # Many sites answer their HTML error page with status 200.
        if answer.status != 200 or not _is_image(content) or len(content) >= MAX_ICON_BYTES:
            continue
        found += 1
        ctx.add(
            "favicon",
            hashlib.sha256(content).hexdigest(),
            "has_favicon",
            favicon_hash=favicon_hash(content),
            md5=hashlib.md5(content, usedforsecurity=False).hexdigest(),
            address=address,
            size=len(content),
        )
    ctx.headline = f"{found} icon(s)" if found else "No favicon"


@enricher(
    "page_fingerprints",
    "Page fingerprints",
    "Turns the title, the content hash and the ETag of the page into nodes to pivot on.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def page_fingerprints(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    title = clean(web.parse(page).title)[:200]
    if title:
        ctx.add("fingerprint", f"title:{title}", "has_title")
    if page.text:
        digest = hashlib.sha256(page.text.encode()).hexdigest()
        ctx.add("fingerprint", f"page:{digest}", "has_content", size=len(page.text))
    etag = clean(page.headers.get("etag")).removeprefix("W/").strip('"')
    if etag:
        ctx.add("fingerprint", f"etag:{etag[:120]}", "has_etag")
    # The order of the headers comes from the server and its configuration.
    order = ",".join(page.headers)
    ctx.facts.update(page_title=title, header_order=order[:600])
    ctx.headline = title or f"HTTP {page.status}"


@enricher(
    "redirect_chain",
    "Redirect chain",
    "Follows the redirects one by one and relates every address on the way.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def redirect_chain(ctx: Context) -> None:
    page = await web.fetch_site(ctx.kind, ctx.value)
    parent: str | None = None
    hops = [*page.redirects, page.url]
    for number, address in enumerate(hops):
        if number == 0 and ctx.kind == "url" and address == ctx.value:
            continue
        relation = "redirects_to" if number or ctx.kind == "url" else "serves"
        parent = ctx.add("url", address, relation, parent=parent) or parent
    ctx.headline = f"{len(page.redirects)} redirect(s), ends on {url_host(page.url)}"


async def _site_file(ctx: Context, path: str) -> str:
    """A text file of the site, or nothing. A page served in its place does not count."""
    if ctx.kind == "url":
        parts = urlsplit(ctx.value)
        origin = f"{parts.scheme}://{parts.netloc}"
    else:
        origin = f"https://{ctx.value}"
    try:
        page = await web.fetch(f"{origin}{path}")
    except EnricherError:
        return ""
    if page.status != 200 or page.text.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
        return ""
    return page.text


@enricher(
    "site_files",
    "robots.txt, security.txt and ads.txt",
    "Reads the files a site publishes about itself: hidden paths, sitemaps, security "
    "contacts and advertising accounts.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def site_files(ctx: Context) -> None:
    robots = await _site_file(ctx, "/robots.txt")
    security = await _site_file(ctx, "/.well-known/security.txt")
    ads = await _site_file(ctx, "/ads.txt")

    paths: list[str] = []
    for name, value in _fields(robots):
        if name == "disallow" and len(value) > 1 and value not in paths:
            paths.append(value[:200])
        elif name == "sitemap" and value.startswith(("http://", "https://")):
            ctx.add("url", value, "has_sitemap")
    for name, value in _fields(security):
        if name == "contact" and "@" in value:
            ctx.add("email", value.removeprefix("mailto:").lower(), "security_contact")
        elif name in {"contact", "policy", "canonical"} and value.startswith("https://"):
            ctx.add("url", value, f"security_{name}")
    sellers = 0
    for line in ads.splitlines()[:MAX_FILE_LINES]:
        parts = [part.strip() for part in line.split("#", 1)[0].split(",")]
        # A reseller line is copied by thousands of sites: only a direct account identifies.
        if len(parts) < 3 or parts[2].upper() != "DIRECT" or not re.search(r"\d", parts[1]):
            continue
        if sellers >= 30:
            break
        sellers += 1
        service = "Google AdSense" if parts[0].lower() == "google.com" else parts[0].lower()
        ctx.add("tracker", parts[1], "sells_ads_as", service=service[:80])
    ctx.facts["robots_paths"] = paths[:60]
    files = [n for n, t in (("robots", robots), ("security", security), ("ads", ads)) if t]
    ctx.headline = f"Published: {', '.join(files)}" if files else "None of these files"


def _fields(text: str) -> list[tuple[str, str]]:
    """The `Name: value` lines of a file, comments left out."""
    out = []
    for line in text.splitlines()[:MAX_FILE_LINES]:
        name, sep, value = line.split("#", 1)[0].partition(":")
        if sep and value.strip():
            out.append((name.strip().lower(), clean(value)))
    return out


def _json(text: str) -> Any:
    try:
        return json.loads(text) if text else None
    except (ValueError, RecursionError):
        return None


@enricher(
    "mobile_apps",
    "Mobile applications of the site",
    "Reads the Android and iOS association files: package names, developer teams and the "
    "certificate that signs the application.",
    kinds=_SITE,
    interaction=_ACTIVE,
)
async def mobile_apps(ctx: Context) -> None:
    names: set[str] = set()
    android = _json(await _site_file(ctx, "/.well-known/assetlinks.json"))
    for entry in (android if isinstance(android, list) else [])[:30]:
        target = entry.get("target") if isinstance(entry, dict) else None
        if not isinstance(target, dict) or target.get("namespace") != "android_app":
            continue
        package = clean(target.get("package_name"))
        node = ctx.add("generic", f"android:{package}" if package else "", "has_application")
        if node is None:
            continue
        names.add(package)
        signatures = target.get("sha256_cert_fingerprints")
        for signature in (signatures if isinstance(signatures, list) else [])[:5]:
            digest = clean(signature).replace(":", "").lower()
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                ctx.add("certificate", digest, "signed_with", parent=node, usage="Android signing")
    apple = _json(await _site_file(ctx, "/.well-known/apple-app-site-association"))
    links = apple.get("applinks") if isinstance(apple, dict) else None
    details = links.get("details") if isinstance(links, dict) else None
    for entry in (details if isinstance(details, list) else [])[:30]:
        if not isinstance(entry, dict):
            continue
        listed = entry.get("appIDs")
        for value in [entry.get("appID"), *(listed if isinstance(listed, list) else [])]:
            team, _, bundle = clean(value).partition(".")
            if not bundle or bundle in names:
                continue
            names.add(bundle)
            node = ctx.add("generic", f"ios:{bundle}", "has_application")
            ctx.add("fingerprint", f"appleteam:{team}", "published_by", parent=node)
    ctx.headline = f"{len(names)} application(s)" if names else "No application declared"
