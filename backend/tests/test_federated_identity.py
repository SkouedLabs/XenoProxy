"""A provider identity is recognised by issuer and subject, never by its name."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from app.core.errors import UnauthorizedError
from app.models.user import AuthSource, Role, User
from app.services import auth, group_mapping

ISSUER = "https://idp.example.com"


class _Session:
    def __init__(self) -> None:
        self.added: list[Any] = []

    def add(self, item: Any) -> None:
        self.added.append(item)

    async def flush(self) -> None:
        return None


@pytest.fixture
def accounts(monkeypatch: pytest.MonkeyPatch) -> list[User]:
    stored: list[User] = []

    async def by_identity(_session: Any, issuer: str, subject: str) -> User | None:
        return next(
            (u for u in stored if (u.external_issuer, u.external_subject) == (issuer, subject)),
            None,
        )

    async def by_username(_session: Any, username: str) -> User | None:
        return next((u for u in stored if u.username == username), None)

    async def resolve(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(
            role=Role.ANALYST,
            groups=[],
            matched_by_default=False,
            unmatched=[],
            group_names=lambda: [],
        )

    async def no_sessions(_session: Any, _user: User) -> int:
        return 0

    monkeypatch.setattr(auth, "revoke_sessions", no_sessions)
    monkeypatch.setattr(auth, "_user_by_identity", by_identity)
    monkeypatch.setattr(auth, "_user_by_username", by_username)
    monkeypatch.setattr(group_mapping, "resolve", resolve)
    return stored


def _account(username: str, source: AuthSource, **extra: Any) -> User:
    return User(
        id=uuid.uuid4(),
        username=username,
        role=Role.ADMIN,
        auth_source=source,
        is_active=True,
        groups=[],
        **extra,
    )


async def _sign_in(
    session: _Session, username: str = "admin", subject: str = "sub-1", provision: bool = True
) -> User:
    return await auth.upsert_federated_user(
        session,  # type: ignore[arg-type]
        username=username,
        email="someone@example.com",
        display_name="Someone",
        groups=[],
        source=AuthSource.OIDC,
        issuer=ISSUER,
        subject=subject,
        provision=provision,
    )


async def test_a_local_account_is_never_taken_over(accounts: list[User]) -> None:
    local = _account("admin", AuthSource.LOCAL)
    accounts.append(local)
    with pytest.raises(UnauthorizedError):
        await _sign_in(_Session())
    assert (local.auth_source, local.role, local.email) == (AuthSource.LOCAL, Role.ADMIN, None)


async def test_another_subject_with_the_same_name_is_refused(accounts: list[User]) -> None:
    accounts.append(
        _account("admin", AuthSource.OIDC, external_issuer=ISSUER, external_subject="sub-0")
    )
    with pytest.raises(UnauthorizedError):
        await _sign_in(_Session())


async def test_the_subject_wins_over_a_changed_name(accounts: list[User]) -> None:
    known = _account("old", AuthSource.OIDC, external_issuer=ISSUER, external_subject="sub-1")
    accounts.append(known)
    assert await _sign_in(_Session(), username="new") is known
    assert known.username == "old"


async def test_a_new_identity_is_bound_when_provisioned(accounts: list[User]) -> None:
    session = _Session()
    user = await _sign_in(session, username="Alice")
    assert session.added == [user]
    assert (user.username, user.external_issuer, user.external_subject) == (
        "alice",
        ISSUER,
        "sub-1",
    )


async def test_an_account_from_before_the_binding_is_bound_once(accounts: list[User]) -> None:
    legacy = _account("alice", AuthSource.OIDC)
    accounts.append(legacy)
    assert await _sign_in(_Session(), username="alice") is legacy
    assert legacy.external_subject == "sub-1"
    with pytest.raises(UnauthorizedError):
        await _sign_in(_Session(), username="alice", subject="sub-2")


async def test_an_identity_without_a_subject_is_refused(accounts: list[User]) -> None:
    with pytest.raises(UnauthorizedError):
        await _sign_in(_Session(), subject="")


async def test_a_disabled_account_stays_out_and_unchanged(accounts: list[User]) -> None:
    disabled = _account("bob", AuthSource.OIDC, external_issuer=ISSUER, external_subject="sub-1")
    disabled.is_active = False
    accounts.append(disabled)
    with pytest.raises(UnauthorizedError, match="disabled"):
        await _sign_in(_Session(), username="bob")
    assert (disabled.is_active, disabled.role) == (False, Role.ADMIN)


async def test_no_account_is_created_when_provisioning_is_off(accounts: list[User]) -> None:
    session = _Session()
    with pytest.raises(UnauthorizedError):
        await _sign_in(session, username="carol", provision=False)
    assert session.added == []
    known = _account("carol", AuthSource.OIDC, external_issuer=ISSUER, external_subject="sub-1")
    accounts.append(known)
    assert await _sign_in(session, username="carol", provision=False) is known
