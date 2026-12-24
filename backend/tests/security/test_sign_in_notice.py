"""An administrator sign-in from an unknown place is recorded and announced."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from app.api.v1 import auth as auth_routes
from app.models.audit import AuditEvent
from app.models.user import Role, User
from app.services import app_settings, audit, legal, mailer, mfa, sign_in_notice
from tests.test_credential_changes import _Session, _user
from tests.test_own_sessions import _open, _request

FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
NEWER_FIREFOX = FIREFOX.replace("140.0", "141.0")
CHROME = "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0.0.0 Safari/537.36"


@pytest.fixture(autouse=True)
def audited(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []

    async def record(_session: Any, **entry: Any) -> None:
        entries.append(entry)

    monkeypatch.setattr(audit, "record", record)
    return entries


@pytest.fixture
def mailbox(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], str, str]]:
    sent: list[tuple[list[str], str, str]] = []

    async def load(_session: Any, name: str) -> Any:
        return SimpleNamespace(configured=True, ca_bundle="", section=name)

    async def send(
        _smtp: Any, recipients: list[str], subject: str, body: str, *, ca_bundle: str = ""
    ) -> None:
        sent.append((recipients, subject, body))

    monkeypatch.setattr(app_settings, "load", load)
    monkeypatch.setattr(mailer, "send", send)
    return sent


def _administrator() -> User:
    user = _user(role=Role.ADMIN)
    user.email = "admin@example.com"
    return user


def _login(user: User, ip: str, agent: str, *, action: str = "auth.login") -> AuditEvent:
    return AuditEvent(
        seq=1,
        occurred_at=datetime.now(UTC),
        action=action,
        outcome="success",
        actor=user.username,
        actor_id=user.id,
        ip_address=ip,
        user_agent=agent,
        details={"session_id": str(uuid.uuid4())},
    )


async def _announce(session: _Session, user: User, ip: str, agent: str | None) -> None:
    await sign_in_notice.announce(
        session,  # type: ignore[arg-type]
        user,
        session_id=uuid.uuid4(),
        ip_address=ip,
        user_agent=agent,
    )
    await asyncio.gather(*sign_in_notice.pending())


@pytest.mark.parametrize(
    ("ip", "agent"),
    [("198.51.100.7", FIREFOX), ("192.0.2.1", CHROME), ("192.0.2.1", None)],
)
async def test_an_unknown_address_or_browser_is_announced(
    ip: str, agent: str | None, audited: list[dict[str, Any]], mailbox: list[Any]
) -> None:
    user = _administrator()
    await _announce(_Session(_login(user, "192.0.2.1", FIREFOX)), user, ip, agent)
    assert [entry["action"] for entry in audited] == ["auth.new_sign_in"]
    assert audited[0]["ip_address"] == ip
    ((recipients, subject, body),) = mailbox
    assert recipients == ["admin@example.com"]
    assert "New sign-in" in subject
    assert ip in body


async def test_a_known_place_the_first_sign_in_and_an_analyst_are_not_announced(
    audited: list[dict[str, Any]], mailbox: list[Any]
) -> None:
    admin, analyst = _administrator(), _user()
    known = _login(admin, "192.0.2.1", FIREFOX)
    await _announce(_Session(known), admin, "192.0.2.1", NEWER_FIREFOX)
    await _announce(_Session(), admin, "192.0.2.1", FIREFOX)
    seen = _Session(_login(analyst, "192.0.2.1", FIREFOX))
    await _announce(seen, analyst, "198.51.100.7", CHROME)
    assert audited == []
    assert mailbox == []


async def test_a_mail_failure_does_not_stop_the_sign_in(
    monkeypatch: pytest.MonkeyPatch, audited: list[dict[str, Any]], mailbox: list[Any]
) -> None:
    async def refuse(*_args: Any, **_kwargs: Any) -> None:
        raise mailer.MailError("the server refused")

    monkeypatch.setattr(mailer, "send", refuse)
    user = _administrator()
    await _announce(_Session(_login(user, "192.0.2.1", FIREFOX)), user, "198.51.100.7", FIREFOX)
    assert len(audited) == 1


async def test_the_other_sessions_see_the_new_sign_in_and_its_own_does_not() -> None:
    user = _administrator()
    event = _login(user, "198.51.100.7", CHROME, action=sign_in_notice.ACTION)
    session = _Session(event)
    shown = await sign_in_notice.latest(session, user, current=uuid.uuid4())  # type: ignore[arg-type]
    assert shown is not None
    assert shown.ip_address == "198.51.100.7"
    own = uuid.UUID(event.details["session_id"])
    assert await sign_in_notice.latest(session, user, current=own) is None  # type: ignore[arg-type]


async def test_the_sign_in_is_announced_before_it_makes_its_place_known(
    monkeypatch: pytest.MonkeyPatch, audited: list[dict[str, Any]], mailbox: list[Any]
) -> None:
    user = _administrator()
    session = _Session(_login(user, "203.0.113.9", FIREFOX))
    await auth_routes._record_sign_in(
        session,  # type: ignore[arg-type]
        user,
        _request(),
        _open(user),
        {"method": "password"},
    )
    assert [entry["action"] for entry in audited] == ["auth.new_sign_in", "auth.login"]


@pytest.mark.parametrize("signed_in", [True, False])
async def test_the_current_user_carries_the_limits_of_its_session(
    signed_in: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def requirement(*_args: Any) -> Any:
        return SimpleNamespace(required=False, reason=None)

    async def pending_for(*_args: Any) -> bool:
        return False

    monkeypatch.setattr(mfa, "requirement", requirement)
    monkeypatch.setattr(legal, "pending_for", pending_for)
    user = _user()
    record = _open(user)
    session = _Session(record)
    in_use = await auth_routes._session_in_use(session, _request(cookie=signed_in))  # type: ignore[arg-type]
    shown = await auth_routes._current_user_payload(session, user, in_use)  # type: ignore[arg-type]
    assert shown.session_expires_at == (record.expires_at if signed_in else None)
    assert shown.session_idle_seconds == (3600 if signed_in else None)
