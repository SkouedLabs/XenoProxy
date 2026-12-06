"""Legal notices: the sign-in acceptance gate and the scan-page banners.

The acceptance is a fact about one analyst, so it lives on the user row, not in
the browser. It is stored with the version of the text that was shown and the
time it was given. A notice counts as accepted while the version still matches
and the acceptance is less than 24 hours old; after that the analyst is asked
again at the next request that needs the platform.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy.ext.asyncio import AsyncSession

from app.services import app_settings
from app.services.settings_sections import LegalSettings

if TYPE_CHECKING:
    from app.models.user import User

ACCEPTANCE_WINDOW = timedelta(hours=24)
LEGAL_SECTION = "legal"


def notice_version(settings: LegalSettings) -> str:
    """A short fingerprint of the sign-in text: any edit yields a new version."""
    digest = hashlib.sha256()
    digest.update(settings.login_title.strip().encode("utf-8"))
    digest.update(b"\n")
    digest.update(settings.login_body.strip().encode("utf-8"))
    return digest.hexdigest()[:32]


def login_notice_pending(settings: LegalSettings, user: User, now: datetime | None = None) -> bool:
    """True when the analyst has to accept, or accept again, the sign-in notice."""
    if not settings.login_enabled:
        return False
    if user.legal_notice_version != notice_version(settings):
        return True
    accepted_at = user.legal_notice_accepted_at
    if accepted_at is None:
        return True
    moment = now or datetime.now(UTC)
    if accepted_at.tzinfo is None:
        accepted_at = accepted_at.replace(tzinfo=UTC)
    return moment - accepted_at >= ACCEPTANCE_WINDOW


async def pending_for(session: AsyncSession, user: User) -> bool:
    settings = await app_settings.load(session, LEGAL_SECTION)
    return login_notice_pending(settings, user)


def record_acceptance(settings: LegalSettings, user: User, now: datetime | None = None) -> None:
    user.legal_notice_version = notice_version(settings)
    user.legal_notice_accepted_at = now or datetime.now(UTC)
