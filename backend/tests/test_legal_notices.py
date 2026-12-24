"""Legal notices: the 24-hour acceptance, its reset on edit, and the enforcement gate."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.api import deps
from app.core.errors import ForbiddenError
from app.models.user import Role
from app.services import legal, mfa
from app.services.settings_sections import SECRET_FIELDS, SECTIONS, LegalSettings

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


def _settings(**overrides: object) -> LegalSettings:
    values: dict[str, object] = {
        "login_enabled": True,
        "login_title": "Conditions d'usage",
        "login_body": "Vos actions sont journalisées.",
    }
    values.update(overrides)
    return LegalSettings(**values)  # type: ignore[arg-type]


def _user(**overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "id": uuid.uuid4(),
        "username": "analyst",
        "role": Role.ANALYST,
        "must_change_password": False,
        "mfa_enabled": True,
        "legal_notice_version": None,
        "legal_notice_accepted_at": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


# Section declaration


def test_legal_section_is_registered_without_secrets() -> None:
    assert SECTIONS["legal"] is LegalSettings
    assert SECRET_FIELDS["legal"] == ()


def test_the_notice_is_off_by_default() -> None:
    settings = LegalSettings()
    assert settings.login_enabled is False
    assert settings.scan_banner_enabled is False
    assert settings.public_banner_enabled is False


def test_an_enabled_notice_needs_a_body() -> None:
    with pytest.raises(ValidationError):
        _settings(login_body="   ")


def test_an_enabled_banner_needs_a_body() -> None:
    with pytest.raises(ValidationError):
        LegalSettings(scan_banner_enabled=True, scan_banner_text="")
    with pytest.raises(ValidationError):
        LegalSettings(public_banner_enabled=True, public_banner_text=" ")


def test_a_banner_is_a_single_line() -> None:
    with pytest.raises(ValidationError):
        LegalSettings(scan_banner_text="one\ntwo")
    with pytest.raises(ValidationError):
        LegalSettings(public_banner_text="one\r\ntwo")


def test_a_banner_text_is_bounded() -> None:
    with pytest.raises(ValidationError):
        LegalSettings(scan_banner_text="x" * 301)


def test_a_tone_outside_the_three_known_ones_is_refused() -> None:
    with pytest.raises(ValidationError):
        LegalSettings(scan_banner_tone="red")  # type: ignore[arg-type]


def test_body_length_is_bounded() -> None:
    with pytest.raises(ValidationError):
        _settings(login_body="x" * 8001)


# Version fingerprint


def test_the_version_is_stable_for_the_same_text() -> None:
    assert legal.notice_version(_settings()) == legal.notice_version(_settings())


def test_editing_the_text_changes_the_version() -> None:
    assert legal.notice_version(_settings()) != legal.notice_version(
        _settings(login_body="Autre texte.")
    )
    assert legal.notice_version(_settings()) != legal.notice_version(
        _settings(login_title="Autre titre")
    )


def test_banner_edits_do_not_change_the_login_version() -> None:
    base = _settings()
    changed = _settings(scan_banner_enabled=True, scan_banner_text="Bannière.")
    assert legal.notice_version(base) == legal.notice_version(changed)


# Acceptance window


def test_a_disabled_notice_is_never_pending() -> None:
    settings = _settings(login_enabled=False)
    assert legal.login_notice_pending(settings, _user(), NOW) is False


def test_a_new_analyst_must_accept() -> None:
    assert legal.login_notice_pending(_settings(), _user(), NOW) is True


def test_an_acceptance_holds_for_24_hours() -> None:
    settings = _settings()
    user = _user()
    legal.record_acceptance(settings, user, NOW)

    assert legal.login_notice_pending(settings, user, NOW + timedelta(hours=23)) is False


def test_an_acceptance_expires_after_24_hours() -> None:
    settings = _settings()
    user = _user()
    legal.record_acceptance(settings, user, NOW)

    assert legal.login_notice_pending(settings, user, NOW + timedelta(hours=24)) is True


def test_an_edited_notice_asks_again_even_inside_the_window() -> None:
    user = _user()
    legal.record_acceptance(_settings(), user, NOW)

    edited = _settings(login_body="Conditions révisées.")
    assert legal.login_notice_pending(edited, user, NOW + timedelta(minutes=5)) is True


def test_a_naive_timestamp_from_the_database_is_read_as_utc() -> None:
    settings = _settings()
    user = _user(
        legal_notice_version=legal.notice_version(settings),
        legal_notice_accepted_at=(NOW - timedelta(hours=1)).replace(tzinfo=None),
    )
    assert legal.login_notice_pending(settings, user, NOW) is False


# Enforcement in require()


@pytest.fixture
def gate(monkeypatch: pytest.MonkeyPatch) -> None:
    """Neutralise the password and MFA checks so only the notice gate is under test."""

    async def no_mfa_gap(session: object, user: object) -> bool:
        return False

    async def notice_pending(session: object, user: object) -> bool:
        return True

    monkeypatch.setattr(mfa, "enrolment_pending", no_mfa_gap)
    monkeypatch.setattr(legal, "pending_for", notice_pending)


@pytest.mark.asyncio
async def test_a_pending_notice_blocks_reads(gate: None) -> None:
    dependency = deps.require("jobs:read")
    with pytest.raises(ForbiddenError) as raised:
        await dependency(_user(), object(), None)  # type: ignore[arg-type]
    assert raised.value.code == "LEGAL_NOTICE_REQUIRED"


@pytest.mark.asyncio
async def test_a_pending_notice_blocks_writes(gate: None) -> None:
    dependency = deps.require("jobs:write")
    with pytest.raises(ForbiddenError) as raised:
        await dependency(_user(), object(), None)  # type: ignore[arg-type]
    assert raised.value.code == "LEGAL_NOTICE_REQUIRED"


@pytest.mark.asyncio
async def test_an_accepted_notice_lets_the_request_through(monkeypatch: pytest.MonkeyPatch) -> None:
    async def notice_accepted(session: object, user: object) -> bool:
        return False

    async def no_mfa_gap(session: object, user: object) -> bool:
        return False

    monkeypatch.setattr(legal, "pending_for", notice_accepted)
    monkeypatch.setattr(mfa, "enrolment_pending", no_mfa_gap)

    user = _user()
    dependency = deps.require("jobs:read")
    assert await dependency(user, object(), None) is user  # type: ignore[arg-type]
