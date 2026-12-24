"""Reading a page of the target: a bounded fetch and what its HTML refers to."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.http_client import (
    OutboundRequestError,
    stream_client,
    url_host,
    validate_destination,
)
from app.enrichers.base import EnricherError

MAX_BYTES = 1_500_000
MAX_REDIRECTS = 5
_HTML_ACCEPT = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"


@dataclass
class Page:
    url: str
    status: int
    headers: dict[str, str]
    cookies: list[str]
    text: str
    redirects: list[str] = field(default_factory=list)


async def fetch(url: str) -> Page:
    """GET a page. Every hop is checked against the SSRF rules before it is followed."""
    return (await download(url))[0]


async def download(url: str, *, limit: int = MAX_BYTES) -> tuple[Page, bytes]:
    """`fetch`, with the body as it was received, cut at `limit` bytes."""
    target, hops = url, []
    for _ in range(MAX_REDIRECTS + 1):
        try:
            validate_destination(target)
            async with (
                stream_client(20.0, target) as client,
                client.stream("GET", target, headers={"Accept": _HTML_ACCEPT}) as response,
            ):
                location = response.headers.get("location")
                if response.is_redirect and location:
                    hops.append(target)
                    target = str(response.url.join(location))
                    continue
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) >= limit:
                        break
                kind = response.headers.get("content-type", "")
                readable = "html" in kind or "text" in kind or "xml" in kind or not kind
                encoding = response.charset_encoding or "utf-8"
                raw = bytes(body[:limit])
                try:
                    text = raw.decode(encoding, "replace") if readable else ""
                except LookupError:
                    text = raw.decode("utf-8", "replace")
                page = Page(
                    url=target,
                    status=response.status_code,
                    headers={k.lower(): v for k, v in response.headers.items()},
                    cookies=[c.split("=", 1)[0] for c in response.headers.get_list("set-cookie")],
                    text=text,
                    redirects=hops,
                )
                return page, raw
        except OutboundRequestError as exc:
            raise EnricherError(str(exc)) from exc
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            host = url_host(target) or target
            raise EnricherError(f"{host} could not be read ({type(exc).__name__})") from exc
    raise EnricherError(f"more than {MAX_REDIRECTS} redirects")


async def fetch_site(kind: str, value: str) -> Page:
    """The page of a URL node, or the home page of a domain node (HTTPS, then HTTP)."""
    if kind == "url":
        return await fetch(value)
    try:
        return await fetch(f"https://{value}/")
    except EnricherError as first:
        try:
            return await fetch(f"http://{value}/")
        except EnricherError:
            raise first from None


class Document(HTMLParser):
    """Links, resources, metadata and visible text of a page."""

    _HIDDEN = frozenset({"script", "style", "noscript", "template", "svg"})

    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links: list[str] = []
        self.resources: list[str] = []
        self.icons: list[str] = []
        self.meta: dict[str, str] = {}
        self.title = ""
        self.scripts = ""
        self._text: list[str] = []
        self._inside: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "base" and values.get("href"):
            self.base = self._absolute(values["href"]) or self.base
        elif tag == "a" and values.get("href"):
            self._keep(self.links, values["href"])
        elif tag in {"script", "img", "iframe", "source"} and values.get("src"):
            self._keep(self.resources, values["src"])
        elif tag == "link" and values.get("href"):
            self._keep(self.resources, values["href"])
            if "icon" in values.get("rel", "").lower().split():
                self._keep(self.icons, values["href"])
        elif tag == "meta" and values.get("content"):
            name = (values.get("name") or values.get("property") or "").lower()
            if name:
                self.meta.setdefault(name, values["content"][:500])
        if tag in self._HIDDEN or tag == "title":
            self._inside.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in self._inside:
            while self._inside and self._inside.pop() != tag:
                pass

    def handle_data(self, data: str) -> None:
        inside = self._inside[-1] if self._inside else ""
        if inside == "title":
            self.title += data
        elif inside == "script":
            self.scripts += data
        elif not inside and data.strip():
            self._text.append(data.strip())

    @property
    def text(self) -> str:
        return " ".join(" ".join(self._text).split())

    def _absolute(self, href: str) -> str | None:
        try:
            url = urljoin(self.base, href.strip())
            return url.split("#", 1)[0] if urlsplit(url).hostname else None
        except ValueError:
            return None

    def _keep(self, into: list[str], href: str) -> None:
        lowered = href.strip().lower()
        if lowered.startswith(("mailto:", "tel:")):
            into.append(href.strip().split("?", 1)[0])
            return
        url = self._absolute(href)
        if url and url.startswith(("http://", "https://")) and url not in into:
            into.append(url)


def parse(page: Page) -> Document:
    document = Document(page.url)
    document.feed(page.text)
    return document


# What a page's own code gives away. (label, pattern, group holding the account's id)
_TRACKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Google Tag Manager", re.compile(r"\b(GTM-[A-Z0-9]{4,10})\b")),
    ("Google Analytics 4", re.compile(r"['\"=](G-[A-Z0-9]{8,12})\b")),
    ("Google Analytics", re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")),
    ("Google Ads", re.compile(r"\b(AW-\d{8,12})\b")),
    ("Google AdSense", re.compile(r"\b((?:ca-)?pub-\d{16})\b")),
    ("Meta Pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")),
    ("Hotjar", re.compile(r"hjid\s*:\s*(\d{4,10})")),
    ("Microsoft Clarity", re.compile(r"clarity\.ms/tag/([a-z0-9]{6,14})")),
    ("Yandex Metrica", re.compile(r"\bym\(\s*(\d{5,10})\s*,\s*['\"]init")),
    ("Matomo", re.compile(r"setSiteId['\"]\s*,\s*['\"]?(\d{1,6})")),
    ("TikTok Pixel", re.compile(r"ttq\.load\(\s*['\"]([A-Z0-9]{16,24})['\"]")),
    ("LinkedIn Insight", re.compile(r"_linkedin_partner_id\s*=\s*['\"](\d{4,10})['\"]")),
)


def trackers(html: str) -> list[tuple[str, str]]:
    """(service, identifier) pairs. Two sites with the same identifier share an account."""
    found: list[tuple[str, str]] = []
    for service, pattern in _TRACKERS:
        for identifier in dict.fromkeys(pattern.findall(html)):
            if service == "Google AdSense":
                identifier = "pub-" + identifier.rsplit("pub-", 1)[-1]
            if (service, identifier) not in found:
                found.append((service, identifier))
    return found


_MARKUP_SIGNS: tuple[tuple[str, str], ...] = (
    ("WordPress", r"/wp-(?:content|includes)/"),
    ("WooCommerce", r"/plugins/woocommerce/"),
    ("Elementor", r"/plugins/elementor/"),
    ("Drupal", r"drupal-settings-json|/sites/default/files/"),
    ("Joomla", r"/media/jui/|com_content"),
    ("PrestaShop", r"var prestashop|/themes/[^\"']+/assets/.*prestashop"),
    ("Shopify", r"cdn\.shopify\.com"),
    ("Magento", r"/static/version\d+/frontend/|Magento_"),
    ("Wix", r"static\.wixstatic\.com|static\.parastorage\.com"),
    ("Squarespace", r"static1\.squarespace\.com"),
    ("Webflow", r"data-wf-site"),
    ("Next.js", r"/_next/static/"),
    ("Nuxt", r"/_nuxt/"),
    ("Angular", r"ng-version="),
    ("React", r"data-reactroot|react-dom"),
    ("Vue.js", r"data-v-[0-9a-f]{8}|vue(?:\.runtime)?(?:\.global)?(?:\.min)?\.js"),
    ("jQuery", r"jquery[.-][^\"']*\.js"),
    ("Bootstrap", r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)"),
    ("Google Fonts", r"fonts\.googleapis\.com"),
    ("reCAPTCHA", r"google\.com/recaptcha"),
    ("Cloudflare Turnstile", r"challenges\.cloudflare\.com/turnstile"),
    ("Stripe", r"js\.stripe\.com"),
)
_COOKIE_SIGNS = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "__cf_bm": "Cloudflare",
}


def technologies(page: Page, document: Document) -> dict[str, str]:
    """Technology name to the sign that gave it away."""
    found: dict[str, str] = {}
    for header in ("server", "x-powered-by", "x-generator"):
        for part in page.headers.get(header, "").split(","):
            if part.strip():
                found.setdefault(part.strip()[:80], f"{header} header")
    if document.meta.get("generator"):
        found.setdefault(document.meta["generator"][:80], "generator tag")
    if "cf-ray" in page.headers:
        found.setdefault("Cloudflare", "cf-ray header")
    for cookie in page.cookies:
        name = _COOKIE_SIGNS.get(cookie.strip().lower())
        if name:
            found.setdefault(name, f"{cookie} cookie")
    known = " ".join(found).lower()
    for name, pattern in _MARKUP_SIGNS:
        if name.lower() not in known and re.search(pattern, page.text, re.IGNORECASE):
            found.setdefault(name, "page markup")
    return found


_EMAIL = re.compile(
    r"\b[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}\b", re.IGNORECASE
)
_NOT_EMAIL = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".css", ".js")


def emails(document: Document) -> list[str]:
    found = [link[7:] for link in document.links if link.lower().startswith("mailto:")]
    found += _EMAIL.findall(document.text)
    cleaned = (item.strip().lower() for item in found)
    return list(
        dict.fromkeys(e for e in cleaned if _EMAIL.fullmatch(e) and not e.endswith(_NOT_EMAIL))
    )[:30]


def phones(document: Document) -> list[str]:
    """Only `tel:` links: digits in running text are too often something else."""
    found = [
        re.sub(r"[^\d+]", "", link[4:])
        for link in document.links
        if link.lower().startswith("tel:")
    ]
    return list(dict.fromkeys(p for p in found if len(p) >= 8))[:15]
