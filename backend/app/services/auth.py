"""Authentication: local sessions, personal API keys and reverse-proxy delegation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core import http_client
from app.core.config import ConfigurationError, get_settings
from app.core.crypto import hash_password, new_token, token_fingerprint, verify_password
from app.core.errors import UnauthorizedError, ValidationFailedError
from app.core.logging import get_logger
from app.models.user import ApiKey, AuthSource, MfaRecoveryCode, Role, Session, User
from app.services import app_settings, audit, group_mapping, settings_probe
from app.services.directory import DirectoryError
from app.services.directory import authenticate as directory_authenticate
from app.services.password_policy import assert_acceptable

logger = get_logger(__name__)

SESSION_COOKIE = "__Host-session"
API_KEY_PREFIX = "xenoproxy_"


async def authenticate_local(session: AsyncSession, username: str, password: str) -> User | None:
    """Verify a local credential. The same work is done for unknown users."""
    user = (
        await session.execute(select(User).where(User.username == username.strip().lower()))
    ).scalar_one_or_none()

    usable = user is not None and user.is_active and user.auth_source is AuthSource.LOCAL
    if user is None or not user.password_hash or not usable:
        # Spend comparable time so a missing or disabled account is not distinguishable.
        verify_password(
            "$argon2id$v=19$m=65536,t=3,p=2$"
            "c29tZXNhbHRzb21lc2FsdA$0000000000000000000000000000000000000000000",
            password,
        )
        return None
    if not verify_password(user.password_hash, password):
        return None
    return user


async def authenticate_directory(
    session: AsyncSession, username: str, password: str
) -> User | None:
    """Verify a credential against the configured LDAP directory, when there is one.

    An account that already exists under another source is never taken over by
    a directory answer: a directory user named like a local administrator must
    not become that administrator.
    """
    ldap = settings_probe.with_environment("ldap", await app_settings.load(session, "ldap"))
    if not (ldap.enabled and ldap.server_url):
        return None

    network = await app_settings.load(session, "network")
    try:
        authorities = http_client.trusted_authorities(network)
        profile = await directory_authenticate(ldap, authorities, username, password)
    except DirectoryError as exc:
        logger.info("directory_sign_in_refused", reason=str(exc))
        return None
    except Exception as exc:
        logger.warning("directory_unreachable", error=type(exc).__name__)
        return None

    normalised = str(profile["username"]).strip().lower()[:128]
    existing = (
        await session.execute(select(User).where(User.username == normalised))
    ).scalar_one_or_none()
    if existing is not None and (
        existing.auth_source is not AuthSource.LDAP or not existing.is_active
    ):
        logger.info("directory_sign_in_refused", reason="account belongs to another source")
        return None
    if existing is None and not ldap.auto_provision:
        logger.info("directory_sign_in_refused", reason="no account, and creation is off")
        return None

    return await upsert_federated_user(
        session,
        username=normalised,
        email=profile["email"] or None,
        display_name=profile["display_name"] or None,
        groups=list(profile["groups"]),
        source=AuthSource.LDAP,
        issuer=AuthSource.LDAP.value,
        subject=normalised,
        admin_group=ldap.admin_group,
    )


def has_password(user: User) -> bool:
    return user.auth_source is AuthSource.LDAP or (
        user.auth_source is AuthSource.LOCAL and bool(user.password_hash)
    )


async def check_password(session: AsyncSession, user: User, password: str) -> bool:
    """Whether a password is this signed-in account's own, wherever it is kept."""
    if user.auth_source is AuthSource.LDAP:
        found = await authenticate_directory(session, user.username, password)
        return found is not None and found.id == user.id
    return has_password(user) and verify_password(str(user.password_hash), password)


# How long a password or a code typed again covers sensitive actions.
CONFIRMATION_WINDOW = timedelta(minutes=5)


async def open_session(
    session: AsyncSession, user: User, *, ip_address: str | None, user_agent: str | None
) -> tuple[Session, str]:
    """Create a server-side session and return it with its bearer token."""
    settings = get_settings()
    token = new_token(32)
    record = Session(
        token_hash=token_fingerprint(token),
        user_id=user.id,
        expires_at=datetime.now(UTC) + timedelta(hours=settings.session_absolute_hours),
        ip_address=ip_address,
        user_agent=(user_agent or "")[:512] or None,
    )
    session.add(record)
    user.last_login_at = datetime.now(UTC)
    await session.flush()
    return record, token


async def resolve_session(session: AsyncSession, token: str) -> User | None:
    """Validate a session token against idle and absolute expiry."""
    settings = get_settings()
    record = (
        await session.execute(select(Session).where(Session.token_hash == token_fingerprint(token)))
    ).scalar_one_or_none()
    if record is None or record.revoked:
        return None

    now = datetime.now(UTC)
    if record.expires_at <= now:
        record.revoked = True
        await session.flush()
        return None
    idle_limit = timedelta(minutes=settings.session_idle_minutes)
    if now - record.last_seen_at > idle_limit:
        record.revoked = True
        await session.flush()
        return None

    user = (
        await session.execute(select(User).where(User.id == record.user_id))
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        return None
    record.last_seen_at = now
    await session.flush()
    return user


async def current_session(session: AsyncSession, token: str) -> Session | None:
    """The live session behind a token, for what depends on that session only."""
    record = (
        await session.execute(select(Session).where(Session.token_hash == token_fingerprint(token)))
    ).scalar_one_or_none()
    return record if record is not None and not record.revoked else None


async def revoke_session(session: AsyncSession, token: str) -> None:
    record = (
        await session.execute(select(Session).where(Session.token_hash == token_fingerprint(token)))
    ).scalar_one_or_none()
    if record is not None:
        record.revoked = True
        await session.flush()


async def revoke_sessions(session: AsyncSession, user: User) -> int:
    """End every open session of an account and say how many there were."""
    return await _revoke_all(session, select(Session).where(Session.user_id == user.id))


async def revoke_api_keys(session: AsyncSession, user: User) -> int:
    """Revoke every live API key of an account and say how many there were."""
    return await _revoke_all(session, select(ApiKey).where(ApiKey.user_id == user.id))


async def _revoke_all(session: AsyncSession, owned: Select[Any]) -> int:
    live = [row for row in (await session.execute(owned)).scalars() if not row.revoked]
    for row in live:
        row.revoked = True
    await session.flush()
    return len(live)


async def create_api_key(
    session: AsyncSession, user: User, *, name: str, days_valid: int, scopes: list[str]
) -> tuple[ApiKey, str]:
    """Create a personal API key. The plaintext is returned once and never stored."""
    token = f"{API_KEY_PREFIX}{new_token(32)}"
    record = ApiKey(
        name=name[:128],
        prefix=token[: len(API_KEY_PREFIX) + 6],
        token_hash=token_fingerprint(token),
        user_id=user.id,
        scopes=scopes,
        expires_at=datetime.now(UTC) + timedelta(days=days_valid),
    )
    session.add(record)
    await session.flush()
    return record, token


async def resolve_api_key(session: AsyncSession, token: str) -> tuple[User, frozenset[str]] | None:
    """The owner of a live key, with the scopes that key is limited to."""
    record = (
        await session.execute(select(ApiKey).where(ApiKey.token_hash == token_fingerprint(token)))
    ).scalar_one_or_none()
    if record is None or record.revoked:
        return None
    if record.expires_at is not None and record.expires_at <= datetime.now(UTC):
        return None
    user = (
        await session.execute(select(User).where(User.id == record.user_id))
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        return None
    record.last_used_at = datetime.now(UTC)
    await session.flush()
    return user, frozenset(record.scopes or ())


async def _user_by_identity(session: AsyncSession, issuer: str, subject: str) -> User | None:
    return (
        await session.execute(
            select(User)
            .where(User.external_issuer == issuer, User.external_subject == subject)
            .options(selectinload(User.groups))
        )
    ).scalar_one_or_none()


async def _user_by_username(session: AsyncSession, username: str) -> User | None:
    return (
        await session.execute(
            select(User).where(User.username == username).options(selectinload(User.groups))
        )
    ).scalar_one_or_none()


async def upsert_federated_user(
    session: AsyncSession,
    *,
    username: str,
    email: str | None,
    display_name: str | None,
    groups: list[str],
    source: AuthSource,
    issuer: str,
    subject: str,
    admin_group: str | None = None,
    provision: bool = True,
) -> User:
    """Provision or refresh a user coming from the proxy or the identity provider.

    Membership and role are recomputed from the groups the provider reported on
    every sign-in, so the directory stays authoritative: removing somebody from
    a group upstream removes them here the next time they sign in, rather than
    leaving a membership nobody remembers granting.

    The account is found by issuer and subject. A provider that sends the name of
    an account it does not own is refused: names are not proof of identity. The one
    exception is an account of the same source that predates the binding, which is
    bound at its next sign-in.
    """
    settings = get_settings()
    normalised = username.strip().lower()[:128]
    if not normalised:
        raise UnauthorizedError("The identity provider supplied no username.")
    if not issuer or not subject or len(subject) > 512:
        raise UnauthorizedError("The identity provider supplied no usable subject.")

    user = await _user_by_identity(session, issuer, subject)
    if user is None:
        user = await _user_by_username(session, normalised)
        if user is not None:
            if user.auth_source is not source or user.external_subject is not None:
                logger.warning(
                    "federated_identity_refused", username=normalised, source=source.value
                )
                raise UnauthorizedError(
                    "This name already belongs to another account. Contact an administrator."
                )
            user.external_issuer = issuer
            user.external_subject = subject

    if user is None and not provision:
        logger.warning("federated_account_unknown", username=normalised, source=source.value)
        raise UnauthorizedError(
            "No account exists for this identity. Ask an administrator to create one."
        )
    if user is not None and not user.is_active:
        logger.warning("federated_account_disabled", username=normalised, source=source.value)
        raise UnauthorizedError("This account is disabled. Contact an administrator.")

    # The legacy single-group setting still grants administration when it
    # matches, so a deployment configured before the mapping keeps working.
    legacy_group = settings.oidc_admin_group if admin_group is None else admin_group
    legacy_admin = bool(legacy_group) and legacy_group in groups
    resolution = await group_mapping.resolve(
        session, groups, fallback_admin=legacy_admin, source=source.value
    )

    if user is None:
        user = User(
            username=normalised,
            email=email,
            display_name=display_name or normalised,
            role=resolution.role,
            auth_source=source,
            external_issuer=issuer,
            external_subject=subject,
            is_active=True,
            groups=[],
        )
        session.add(user)
    else:
        user.email = email or user.email
        user.display_name = display_name or user.display_name
        if user.role is not resolution.role:
            await revoke_sessions(session, user)
        user.role = resolution.role

    await session.flush()
    # An unmapped sign-in keeps whatever it already had: the account is not
    # emptied of its groups because nothing upstream matched yet.
    if not resolution.matched_by_default or not user.groups:
        user.groups = list(resolution.groups)
    await session.flush()

    logger.info(
        "federated_user_provisioned",
        username=user.username,
        source=source.value,
        role=user.role.value,
        groups=resolution.group_names(),
        unmatched=resolution.unmatched[:10],
    )
    return user


@dataclass(frozen=True)
class ResetOutcome:
    """What resetting the first administrator actually changed."""

    username: str
    sessions_revoked: int
    api_keys_revoked: int
    mfa_cleared: bool
    password_change_required: bool


async def ensure_bootstrap_admin(session: AsyncSession) -> None:
    """Create the first administrator from the generated bootstrap password."""
    settings = get_settings()
    username = settings.bootstrap_admin_username.strip().lower()
    existing = (
        await session.execute(select(User).where(User.username == username))
    ).scalar_one_or_none()
    if existing is not None:
        return

    administrator = await session.execute(select(User.id).where(User.role == Role.ADMIN).limit(1))
    if administrator.scalar_one_or_none() is not None:
        logger.info("bootstrap_admin_skipped", reason="another administrator exists")
        return

    password = settings.bootstrap_admin_password
    if not password:
        raise ConfigurationError(
            "No administrator exists and no bootstrap password is configured. Set "
            "BACKEND_BOOTSTRAP_ADMIN_PASSWORD or BACKEND_BOOTSTRAP_ADMIN_PASSWORD_FILE."
        )
    try:
        assert_acceptable(password, username=username)
    except ValidationFailedError as exc:
        raise ConfigurationError(f"The bootstrap password is refused. {exc}") from exc

    session.add(
        User(
            id=uuid.uuid4(),
            username=username,
            display_name="Administrator",
            role=Role.ADMIN,
            auth_source=AuthSource.LOCAL,
            password_hash=hash_password(password),
            must_change_password=True,
            is_active=True,
        )
    )
    await session.flush()
    logger.info("bootstrap_admin_created", username=username)


async def reset_bootstrap_admin(session: AsyncSession, password: str | None = None) -> ResetOutcome:
    """Reset the bootstrap administrator password and re-arm the forced change.

    This is the recovery path when the password is lost, when the authenticator
    is lost, or when the configured first-sign-in credential no longer matches
    because the account was already used. It is deliberately not reachable over
    the API: it runs as a one-shot container command, which requires access to
    the host.

    It clears the two-factor enrolment as well. Resetting only the password
    would leave an administrator who lost their authenticator locked out with no
    host-side recovery, which would defeat the purpose of the command.
    """
    settings = get_settings()
    username = settings.bootstrap_admin_username.strip().lower()
    secret = (password or settings.bootstrap_admin_password or "").strip()
    if not secret:
        raise ValueError(
            "No password is configured. Set XENOPROXY_ADMIN_PASSWORD in docker-compose.yml "
            "or pass one with --password-stdin."
        )
    assert_acceptable(secret, username=username)

    user = (
        await session.execute(select(User).where(User.username == username))
    ).scalar_one_or_none()

    if user is None:
        user = User(
            username=username,
            display_name="Administrator",
            role=Role.ADMIN,
            auth_source=AuthSource.LOCAL,
            is_active=True,
        )
        session.add(user)

    user.password_hash = hash_password(secret)
    user.must_change_password = True
    user.is_active = True
    user.role = Role.ADMIN
    user.auth_source = AuthSource.LOCAL

    # Drop the authenticator and its recovery codes. Where the instance requires
    # two-factor for administrators, the next sign-in enrols a fresh one.
    mfa_was_enabled = user.mfa_enabled
    user.mfa_enabled = False
    user.mfa_secret_ciphertext = None
    user.mfa_secret_wrapped_key = None
    user.mfa_confirmed_at = None
    user.mfa_last_counter = None
    await session.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    await session.flush()

    # Whatever was opened or issued under the lost password stops working too.
    revoked = await revoke_sessions(session, user)
    keys_revoked = await revoke_api_keys(session, user)

    await audit.record(
        session,
        action="user.password_reset",
        actor="system",
        target=username,
        details={
            "method": "reset-admin command",
            "sessions_revoked": revoked,
            "api_keys_revoked": keys_revoked,
            "mfa_cleared": mfa_was_enabled,
        },
    )
    logger.info(
        "bootstrap_admin_reset",
        username=username,
        sessions_revoked=revoked,
        api_keys_revoked=keys_revoked,
        mfa_cleared=mfa_was_enabled,
    )
    return ResetOutcome(
        username=username,
        sessions_revoked=revoked,
        api_keys_revoked=keys_revoked,
        mfa_cleared=mfa_was_enabled,
        password_change_required=user.must_change_password,
    )


MFA_CHALLENGE_TTL_SECONDS = 300


def issue_mfa_challenge(user: User) -> str:
    """Sign a short-lived token proving the password step already succeeded."""
    payload = json.dumps(
        {"sub": str(user.id), "ts": int(time.time())}, separators=(",", ":")
    ).encode()
    body = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    signature = hmac.new(
        get_settings().secret_key.encode("utf-8"), payload, hashlib.sha256
    ).hexdigest()
    return f"{body}.{signature}"


def open_mfa_challenge(token: str) -> uuid.UUID:
    """Validate a challenge token and return the user it was issued for."""
    try:
        body, signature = token.split(".", 1)
        payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (ValueError, TypeError) as exc:
        raise UnauthorizedError("The sign-in attempt is malformed; start again.") from exc

    expected = hmac.new(
        get_settings().secret_key.encode("utf-8"), payload, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise UnauthorizedError("The sign-in attempt could not be verified; start again.")

    data = json.loads(payload)
    if int(time.time()) - int(data.get("ts", 0)) > MFA_CHALLENGE_TTL_SECONDS:
        raise UnauthorizedError("The sign-in attempt expired; start again.")
    return uuid.UUID(str(data["sub"]))


async def load_user(session: AsyncSession, user_id: uuid.UUID) -> User | None:
    return (await session.execute(select(User).where(User.id == user_id))).scalar_one_or_none()


async def assign_default_groups(session: AsyncSession, user: User) -> None:
    """Put a user in every default group, so shared history works out of the box."""
    from app.models.group import Group

    if user.groups:
        return
    defaults = (await session.execute(select(Group).where(Group.is_default.is_(True)))).scalars()
    user.groups = list(defaults)
    await session.flush()
