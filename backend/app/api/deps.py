"""Request dependencies: session, identity and permission enforcement.

Authorization is deny by default: a route either declares a permission through
`require(...)` or is explicitly listed as public in `app.api.v1.public_routes`.
`tests/test_authorization.py` fails the build if a route declares neither.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Coroutine
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, Request, Security
from fastapi.security import APIKeyCookie, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.logging import actor_var, get_logger
from app.models.user import AuthSource, Role, User
from app.services import audit, auth, legal, mfa

logger = get_logger(__name__)

PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.ANALYST: frozenset(
        {
            "jobs:read",
            "jobs:write",
            "jobs:tag",
            "jobs:export",
            "analyzers:read",
            "playbooks:read",
            "keys:manage",
        }
    ),
    Role.ADMIN: frozenset(
        {
            "jobs:read",
            "jobs:write",
            "jobs:tag",
            "jobs:export",
            "analyzers:read",
            "analyzers:manage",
            "secrets:manage",
            "playbooks:read",
            "playbooks:manage",
            "users:manage",
            "groups:manage",
            "settings:manage",
            "plugins:manage",
            "audit:read",
            "stats:read",
            "keys:manage",
        }
    ),
}


# What a personal API key may do when its owner names no scope: everyday work,
# never administration, even for an administrator.
DEFAULT_KEY_SCOPES = PERMISSIONS[Role.ANALYST] - {"keys:manage"}


def permissions_for(role: Role) -> list[str]:
    return sorted(PERMISSIONS.get(role, frozenset()))


def grantable_scopes(role: Role) -> frozenset[str]:
    """The scopes an account may give to its own keys.

    `keys:manage` is never one of them: a leaked key must not be able to mint
    its own replacement.
    """
    return PERMISSIONS.get(role, frozenset()) - {"keys:manage"}


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield the request-scoped session, committing on a clean response."""
    factory = request.app.state.session_factory
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            try:
                await audit.keep_unsuccessful(session)
            except Exception as exc:
                logger.error("audit_entry_lost", error=type(exc).__name__)
            raise


DbSession = Annotated[AsyncSession, Depends(get_db)]


def client_ip(request: Request) -> str | None:
    """Resolve the client IP, trusting exactly `trusted_proxy_count` hops."""
    settings = get_settings()
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded and settings.trusted_proxy_count > 0:
        hops = [part.strip() for part in forwarded.split(",") if part.strip()]
        index = len(hops) - settings.trusted_proxy_count
        if 0 <= index < len(hops):
            return hops[index][:64]
        if hops:
            return hops[0][:64]
    return request.client.host if request.client else None


def accepted_credentials(
    _token: Annotated[
        Any,
        Security(
            HTTPBearer(
                scheme_name="bearerToken",
                description="A personal API token.",
                auto_error=False,
            )
        ),
    ],
    _session: Annotated[
        Any,
        Security(
            APIKeyCookie(
                name=auth.SESSION_COOKIE,
                scheme_name="sessionCookie",
                description="The session the sign-in opens.",
                auto_error=False,
            )
        ),
    ],
) -> None:
    """Declare the credentials in the OpenAPI document; `optional_user` checks them."""


async def optional_user(request: Request, session: DbSession) -> User | None:
    """Resolve the caller from a session cookie, an API key or proxy headers."""
    settings = get_settings()
    request.state.api_scopes = None
    user: User | None

    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        resolved = await auth.resolve_api_key(session, authorization[7:].strip())
        if resolved is not None:
            user, request.state.api_scopes = resolved
            actor_var.set(user.username)
            return user

    cookie = request.cookies.get(auth.SESSION_COOKIE)
    if cookie:
        user = await auth.resolve_session(session, cookie)
        if user is not None:
            actor_var.set(user.username)
            return user

    if settings.proxy_auth_enabled:
        username = request.headers.get(settings.proxy_auth_user_header.lower())
        if username:
            groups_header = request.headers.get(settings.proxy_auth_groups_header.lower(), "")
            try:
                user = await auth.upsert_federated_user(
                    session,
                    username=username,
                    email=request.headers.get(settings.proxy_auth_email_header.lower()),
                    display_name=username,
                    groups=[group.strip() for group in groups_header.split(",") if group.strip()],
                    source=AuthSource.PROXY,
                    issuer=AuthSource.PROXY.value,
                    subject=username.strip().lower()[:128],
                )
            except UnauthorizedError:
                return None
            actor_var.set(user.username)
            return user

    return None


CurrentUserOptional = Annotated[User | None, Depends(optional_user)]


async def current_user(
    user: CurrentUserOptional, _declared: Annotated[None, Depends(accepted_credentials)]
) -> User:
    if user is None:
        raise UnauthorizedError("Authentication is required.")
    return user


CurrentUser = Annotated[User, Depends(current_user)]


def api_key_scopes(request: Request, _user: CurrentUserOptional) -> frozenset[str] | None:
    """The scopes of the API key in use, or `None` for an interactive session.

    Depends on the caller so that it is read after the credential was resolved.
    """
    scopes: frozenset[str] | None = request.state.api_scopes
    return scopes


KeyScopes = Annotated[frozenset[str] | None, Depends(api_key_scopes)]


async def session_user(user: CurrentUser, scopes: KeyScopes) -> User:
    """The caller, refused when it is a key: account security is a person's job."""
    if scopes is not None:
        raise ForbiddenError("An API key cannot change the security of its account.")
    return user


SessionUser = Annotated[User, Depends(session_user)]


def require(permission: str) -> Callable[..., Coroutine[Any, Any, User]]:
    """Build a dependency enforcing one permission.

    Beyond the permission itself, it blocks an account that still has to change
    its initial password or enrol an authenticator, so neither obligation can be
    skipped by calling the API directly. An API key is further limited to its
    own scopes, whatever its owner may do.
    """

    async def dependency(user: CurrentUser, session: DbSession, scopes: KeyScopes) -> User:
        if permission not in PERMISSIONS.get(user.role, frozenset()):
            raise ForbiddenError("You are not allowed to perform this action.")
        if scopes is not None and permission not in scopes:
            raise ForbiddenError(f"This API key does not have the '{permission}' scope.")

        if user.must_change_password:
            raise ForbiddenError(
                "The initial password must be changed before using the platform.",
                code="PASSWORD_CHANGE_REQUIRED",
            )
        if await mfa.enrolment_pending(session, user):
            raise ForbiddenError(
                "Two-factor authentication must be enrolled before using the platform.",
                code="MFA_ENROLMENT_REQUIRED",
            )
        if await legal.pending_for(session, user):
            raise ForbiddenError(
                "The legal notice must be accepted before using the platform.",
                code="LEGAL_NOTICE_REQUIRED",
            )
        return user

    dependency.__xenoproxy_permission__ = permission  # type: ignore[attr-defined]
    return dependency


async def require_confirmation(request: Request, session: AsyncSession, user: User) -> None:
    """Refuse a sensitive action unless its author proved who they are just now.

    An open session is not enough: it may have been left open or stolen.
    """
    if request.state.api_scopes is not None:
        raise ForbiddenError("An API key cannot do this; sign in and confirm it yourself.")
    token = request.cookies.get(auth.SESSION_COOKIE)
    record = await auth.current_session(session, token) if token else None
    if record is None:
        # Behind an authenticating proxy there is no session to confirm, and the
        # account has no credential here: the proxy owns the sign-in.
        if user.auth_source is AuthSource.PROXY:
            return
        raise UnauthorizedError("Authentication is required.")
    limit = datetime.now(UTC) - auth.CONFIRMATION_WINDOW
    if record.confirmed_at is not None and record.confirmed_at > limit:
        return
    if auth.has_password(user) or user.mfa_enabled:
        raise ForbiddenError(
            "Confirm your identity to continue.",
            code="CONFIRMATION_REQUIRED",
        )
    if record.created_at <= limit:
        raise ForbiddenError(
            "Sign out and sign in again to continue: this action needs a recent sign-in.",
            code="SIGN_IN_AGAIN",
        )


async def confirmed(request: Request, session: DbSession, user: CurrentUser) -> None:
    await require_confirmation(request, session, user)


Confirmed = Depends(confirmed)
