"""User names and email addresses: public profiles and known credential exposure.

Only documented public APIs are asked, one request each. Nothing signs in, creates an
account, or uses a password-reset form to find out whether an address is registered.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from app.core.http_client import url_host
from app.enrichers.base import Context, EnricherError, clean, enricher, fetch_json

_USERNAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_HUDSON = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"


@dataclass(frozen=True)
class Platform:
    name: str
    api: str
    profile: str
    # Reads the answer: the profile's facts, or None when no such account exists.
    read: Callable[[Any], dict[str, Any] | None]


def _fields(**names: str) -> Callable[[Any], dict[str, Any] | None]:
    def read(body: Any) -> dict[str, Any] | None:
        if not isinstance(body, dict) or not body:
            return None
        return {label: body.get(source) for label, source in names.items()}

    return read


def _first(body: Any) -> dict[str, Any] | None:
    if isinstance(body, list) and body and isinstance(body[0], dict):
        return {"full_name": body[0].get("name")}
    return None


def _keybase(body: Any) -> dict[str, Any] | None:
    them = body.get("them") if isinstance(body, dict) else None
    if not isinstance(them, list) or not them or not them[0]:
        return None
    profile = them[0].get("profile") or {}
    return {
        "full_name": profile.get("full_name"),
        "bio": profile.get("bio"),
        "location": profile.get("location"),
    }


def _wikipedia(body: Any) -> dict[str, Any] | None:
    users = ((body or {}).get("query") or {}).get("users") or [{}]
    return {"created": users[0].get("registration")} if users[0].get("userid") else None


_GITEA = _fields(
    full_name="full_name",
    bio="description",
    location="location",
    website="website",
    created="created",
)

PLATFORMS: tuple[Platform, ...] = (
    Platform(
        "GitHub",
        "https://api.github.com/users/{u}",
        "https://github.com/{u}",
        _fields(
            full_name="name",
            bio="bio",
            location="location",
            company="company",
            website="blog",
            email="email",
            created="created_at",
        ),
    ),
    Platform(
        "GitLab", "https://gitlab.com/api/v4/users?username={u}", "https://gitlab.com/{u}", _first
    ),
    Platform(
        "Codeberg", "https://codeberg.org/api/v1/users/{u}", "https://codeberg.org/{u}", _GITEA
    ),
    Platform(
        "Docker Hub",
        "https://hub.docker.com/v2/users/{u}/",
        "https://hub.docker.com/u/{u}",
        _fields(
            full_name="full_name", location="location", company="company", created="date_joined"
        ),
    ),
    Platform(
        "Keybase",
        "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}",
        "https://keybase.io/{u}",
        _keybase,
    ),
    Platform(
        "Hacker News",
        "https://hacker-news.firebaseio.com/v0/user/{u}.json",
        "https://news.ycombinator.com/user?id={u}",
        _fields(bio="about", karma="karma"),
    ),
    Platform(
        "DEV",
        "https://dev.to/api/users/by_username?url={u}",
        "https://dev.to/{u}",
        _fields(
            full_name="name",
            bio="summary",
            location="location",
            website="website_url",
            created="joined_at",
        ),
    ),
    Platform(
        "Lichess",
        "https://lichess.org/api/user/{u}",
        "https://lichess.org/@/{u}",
        _fields(created="createdAt"),
    ),
    Platform(
        "Chess.com",
        "https://api.chess.com/pub/player/{u}",
        "https://www.chess.com/member/{u}",
        _fields(full_name="name", location="location"),
    ),
    Platform(
        "Bluesky",
        "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social",
        "https://bsky.app/profile/{u}.bsky.social",
        _fields(full_name="displayName", bio="description", created="createdAt"),
    ),
    Platform(
        "Mastodon (mastodon.social)",
        "https://mastodon.social/api/v1/accounts/lookup?acct={u}",
        "https://mastodon.social/@{u}",
        _fields(full_name="display_name", created="created_at"),
    ),
    Platform(
        "Wikipedia",
        "https://en.wikipedia.org/w/api.php?action=query&list=users&format=json"
        "&usprop=registration&ususers={u}",
        "https://en.wikipedia.org/wiki/User:{u}",
        _wikipedia,
    ),
)


def _username(value: str) -> str:
    text = value.strip().lstrip("@")
    if not _USERNAME.match(text):
        raise EnricherError("a user name is 1 to 64 letters, digits, dots, dashes or underscores")
    return text


@enricher(
    "username_accounts",
    "User name to public accounts",
    f"Looks the name up on {len(PLATFORMS)} platforms with a public API: "
    + ", ".join(p.name for p in PLATFORMS)
    + ". The same name on two sites is not proof of the same person.",
    kinds={"username"},
)
async def username_accounts(ctx: Context) -> None:
    user = _username(ctx.value)

    async def look(platform: Platform) -> tuple[Platform, dict[str, Any] | None, str | None]:
        # Hacker News keys are case sensitive; every other service folds the case.
        try:
            body = await fetch_json(platform.api.format(u=quote(user, safe="")), missing_ok=True)
            return platform, platform.read(body), None
        except EnricherError as exc:
            # Bluesky answers 400 for a handle nobody holds.
            if platform.name == "Bluesky" and "HTTP 400" in str(exc):
                return platform, None, None
            return platform, None, str(exc)

    results = await asyncio.gather(*(look(p) for p in PLATFORMS))
    failed: list[str] = []
    found = 0
    for platform, profile, error in results:
        if error:
            failed.append(platform.name)
        if profile is None:
            continue
        found += 1
        facts: dict[str, Any] = {key: clean(val) for key, val in profile.items() if clean(val)}
        account = ctx.add(
            "account",
            platform.profile.format(u=user),
            "has_account",
            platform=platform.name,
            **facts,
        )
        if clean(profile.get("email")):
            ctx.add("email", clean(profile["email"]).lower(), "contact_email", parent=account)
        website = clean(profile.get("website"))
        if website:
            url = website if "://" in website else f"https://{website}"
            if url_host(url):
                ctx.add("url", url, "links_to", parent=account)
    if len(failed) == len(PLATFORMS):
        raise EnricherError("no platform could be reached")
    ctx.headline = f"{found} account(s) on {len(PLATFORMS) - len(failed)} platforms checked"
    if failed:
        ctx.headline += f"; no answer from {', '.join(failed)}"


@enricher(
    "gravatar",
    "Email to Gravatar profile",
    "Public Gravatar profile of the address. Only its SHA-256 is sent.",
    kinds={"email"},
)
async def gravatar(ctx: Context) -> None:
    digest = hashlib.sha256(ctx.value.strip().lower().encode()).hexdigest()
    body = await fetch_json(f"https://api.gravatar.com/v3/profiles/{digest}", missing_ok=True)
    if not isinstance(body, dict):
        ctx.headline = "No Gravatar profile"
        return
    profile = ctx.add(
        "account",
        body.get("profile_url") or f"https://gravatar.com/{digest}",
        "has_account",
        platform="Gravatar",
        full_name=clean(body.get("display_name")),
        location=clean(body.get("location")),
        bio=clean(body.get("description")),
        company=clean(body.get("company")),
    )
    for account in (body.get("verified_accounts") or [])[:20]:
        if isinstance(account, dict):
            ctx.add(
                "account",
                account.get("url"),
                "verified_account",
                parent=profile,
                platform=clean(account.get("service_label")),
            )


def _stealers(ctx: Context, body: Any) -> None:
    stealers = body.get("stealers") if isinstance(body, dict) else None
    entries = [s for s in stealers or [] if isinstance(s, dict)]
    ctx.headline = (
        f"Seen in {len(entries)} infostealer log(s)"
        if entries
        else "Not in a known infostealer log"
    )
    ctx.facts["infostealer_logs"] = len(entries)
    for entry in entries[:15]:
        date = clean(entry.get("date_compromised"))[:10]
        family = clean(entry.get("stealer_family")) or "Infostealer"
        # Counts and system facts only: the log's (masked) passwords are never kept.
        ctx.add(
            "infection",
            f"{family} {date}".strip(),
            "compromised_by",
            operating_system=clean(entry.get("operating_system")),
            date=date,
            corporate_services=entry.get("total_corporate_services"),
            user_services=entry.get("total_user_services"),
            computer_name=clean(entry.get("computer_name")),
            address=clean(entry.get("ip")),
            antivirus=", ".join(clean(a) for a in antivirus if clean(a))[:200]
            if isinstance(antivirus := entry.get("antiviruses"), list)
            else clean(antivirus),
        )


@enricher(
    "hudsonrock_email",
    "Email in infostealer logs",
    "Whether a machine holding this address was infected (Hudson Rock, free API). "
    "The address is sent.",
    kinds={"email"},
)
async def hudsonrock_email(ctx: Context) -> None:
    _stealers(
        ctx,
        await fetch_json(
            f"{_HUDSON}/search-by-email?email={quote(ctx.value, safe='')}", missing_ok=True
        ),
    )


@enricher(
    "hudsonrock_username",
    "User name in infostealer logs",
    "Whether a machine using this name was infected (Hudson Rock, free API).",
    kinds={"username"},
)
async def hudsonrock_username(ctx: Context) -> None:
    name = quote(_username(ctx.value), safe="")
    _stealers(
        ctx, await fetch_json(f"{_HUDSON}/search-by-username?username={name}", missing_ok=True)
    )


@enricher(
    "hudsonrock_domain",
    "Domain in infostealer logs",
    "How many infected machines hold credentials for the domain (Hudson Rock, free API).",
    kinds={"domain"},
)
async def hudsonrock_domain(ctx: Context) -> None:
    body = await fetch_json(
        f"{_HUDSON}/search-by-domain?domain={quote(ctx.value, safe='')}", missing_ok=True
    )
    body = body if isinstance(body, dict) else {}
    employees, users = int(body.get("employees") or 0), int(body.get("users") or 0)
    ctx.facts.update(infected_employees=employees, infected_users=users)
    ctx.headline = f"{employees} employee and {users} user machine(s) in infostealer logs"


@enricher(
    "hudsonrock_phone",
    "Phone number in infostealer logs",
    "Whether a machine that used this number as a login was infected (Hudson Rock, free "
    "API). The number is sent.",
    kinds={"phone"},
)
async def hudsonrock_phone(ctx: Context) -> None:
    number = re.sub(r"[^\d+]", "", ctx.value)
    if len(number) < 6:
        raise EnricherError("not a phone number")
    _stealers(
        ctx,
        await fetch_json(
            f"{_HUDSON}/search-by-username?username={quote(number, safe='')}", missing_ok=True
        ),
    )
