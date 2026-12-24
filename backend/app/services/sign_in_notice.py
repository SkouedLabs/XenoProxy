"""Tells an administrator about a sign-in from an address or a browser not seen before.

The audit trail is the memory: no list of trusted places to maintain, and the
purge of old entries forgets old places with them.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import http_client
from app.core.logging import get_logger
from app.models.audit import AuditEvent
from app.models.user import Role, User
from app.services import app_settings, audit, mailer

logger = get_logger(__name__)

ACTION = "auth.new_sign_in"
#: Sign-ins compared with; beyond them a place counts as unknown again.
HISTORY = 200
#: How long the other sessions of the account show the notice.
SHOWN_FOR = timedelta(days=7)

_DIGITS = re.compile(r"\d+")
# asyncio keeps only weak references to tasks: an unreferenced one can vanish.
_pending: set[asyncio.Task[None]] = set()


def pending() -> list[asyncio.Task[None]]:
    """The messages still being sent."""
    return list(_pending)


def _browser(user_agent: str | None) -> str:
    """The user agent without its version numbers, so an update is not a new browser."""
    return _DIGITS.sub("#", (user_agent or "")[:512])


async def announce(
    session: AsyncSession,
    user: User,
    *,
    session_id: uuid.UUID,
    ip_address: str | None,
    user_agent: str | None,
) -> None:
    """Record and send the notice when this sign-in comes from an unknown place.

    Call it before the sign-in itself is recorded, or the place is already known.
    """
    if user.role != Role.ADMIN:
        return
    earlier = list(
        (
            await session.execute(
                select(AuditEvent)
                .where(
                    AuditEvent.action == "auth.login",
                    AuditEvent.outcome == "success",
                    AuditEvent.actor_id == user.id,
                )
                .order_by(AuditEvent.seq.desc())
                .limit(HISTORY)
            )
        ).scalars()
    )
    if not earlier:
        return
    new_address = ip_address not in {event.ip_address for event in earlier}
    new_browser = _browser(user_agent) not in {_browser(event.user_agent) for event in earlier}
    if not new_address and not new_browser:
        return

    await audit.record(
        session,
        action=ACTION,
        actor=user.username,
        actor_id=user.id,
        ip_address=ip_address,
        user_agent=user_agent,
        details={
            "session_id": str(session_id),
            "new_address": new_address,
            "new_browser": new_browser,
        },
    )
    if not user.email:
        return
    smtp = await app_settings.load(session, "smtp")
    if not smtp.configured:
        return
    network = await app_settings.load(session, "network")
    task = asyncio.create_task(
        _send(
            smtp,
            user.email,
            user.username,
            ip_address,
            user_agent,
            http_client.trusted_authorities(network),
        )
    )
    _pending.add(task)
    task.add_done_callback(_pending.discard)


async def _send(
    smtp: Any,
    recipient: str,
    username: str,
    ip_address: str | None,
    user_agent: str | None,
    ca_bundle: str,
) -> None:
    body = (
        f"The administrator account {username} signed in from a place not seen before.\n\n"
        f"Time: {datetime.now(UTC):%Y-%m-%d %H:%M:%S} UTC\n"
        f"Address: {ip_address or 'unknown'}\n"
        f"Browser: {(user_agent or 'unknown')[:300]}\n\n"
        "If this was you, there is nothing to do. Otherwise, end the session under "
        "My access, Sessions, then change the password.\n"
    )
    try:
        await mailer.send(
            smtp,
            [recipient],
            "[XenoProxy] New sign-in to an administrator account",
            body,
            ca_bundle=ca_bundle,
        )
    except Exception as error:  # the sign-in stands whatever the mail server does
        logger.warning("new_sign_in_mail_failed", error=type(error).__name__)


async def latest(
    session: AsyncSession, user: User, *, current: uuid.UUID | None
) -> AuditEvent | None:
    """The last recent notice opened by another session than the current one."""
    if user.role != Role.ADMIN:
        return None
    events = (
        await session.execute(
            select(AuditEvent)
            .where(
                AuditEvent.action == ACTION,
                AuditEvent.actor_id == user.id,
                AuditEvent.occurred_at > datetime.now(UTC) - SHOWN_FOR,
            )
            .order_by(AuditEvent.seq.desc())
            .limit(10)
        )
    ).scalars()
    return next(
        (event for event in events if (event.details or {}).get("session_id") != str(current)),
        None,
    )
