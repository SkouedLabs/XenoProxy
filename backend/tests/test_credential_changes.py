"""Changing a credential or a role ends the access that rested on the old one."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import Response
from starlette.requests import Request

from app.api.v1 import auth as auth_routes
from app.api.v1 import identity as identity_routes
from app.core.crypto import hash_password
from app.models.user import ApiKey, AuthSource, Role, Session, User
from app.schemas.auth import PasswordChangeRequest
from app.schemas.identity import UserUpdate
from app.services import audit, auth, group_mapping, settings_store

OLD = "old-passphrase-for-tests"
NEW = "a-quite-new-passphrase-42"


class _Rows:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalars(self) -> Any:
        return iter(self._rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None


class _Session:
    """Answers a select with the stored rows of the entity it names."""

    def __init__(self, *rows: Any) -> None:
        self.rows = list(rows)

    async def execute(self, statement: Any) -> _Rows:
        if not getattr(statement, "is_select", False):
            return _Rows([])
        entity = statement.column_descriptions[0]["entity"]
        return _Rows([row for row in self.rows if isinstance(row, entity)])

    def add(self, item: Any) -> None:
        self.rows.append(item)

    async def flush(self) -> None:
        return None

    async def refresh(self, *_args: Any) -> None:
        return None

    def of(self, entity: type) -> list[Any]:
        return [row for row in self.rows if isinstance(row, entity)]


@pytest.fixture(autouse=True)
def audited(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []

    async def record(_session: Any, **entry: Any) -> None:
        entries.append(entry)

    async def setting(_session: Any, _key: str) -> bool:
        return False

    async def confirmed(*_args: Any) -> None:
        return None

    monkeypatch.setattr(identity_routes, "require_confirmation", confirmed)
    monkeypatch.setattr(audit, "record", record)
    monkeypatch.setattr(settings_store, "get", setting)
    return entries


def _user(role: Role = Role.ANALYST, source: AuthSource = AuthSource.LOCAL) -> User:
    from datetime import UTC, datetime

    return User(
        id=uuid.uuid4(),
        username="alice",
        role=role,
        auth_source=source,
        password_hash=hash_password(OLD),
        must_change_password=False,
        mfa_enabled=False,
        is_active=True,
        created_at=datetime.now(UTC),
        groups=[],
    )


def _open(user: User) -> Session:
    return Session(id=uuid.uuid4(), user_id=user.id, token_hash=uuid.uuid4().hex, revoked=False)


def _key(user: User) -> ApiKey:
    return ApiKey(id=uuid.uuid4(), user_id=user.id, name="k", scopes=[], revoked=False)


def _request() -> Request:
    return Request(
        {"type": "http", "method": "POST", "path": "/", "headers": [], "client": ("192.0.2.1", 1)}
    )


def _admin() -> User:
    admin = _user(Role.ADMIN)
    admin.username = "root"
    return admin


async def test_a_password_change_ends_the_other_sessions_and_rotates_this_one() -> None:
    user = _user()
    old = [_open(user), _open(user)]
    session = _Session(user, *old)
    response = Response()
    await auth_routes.change_password(
        PasswordChangeRequest(current_password=OLD, new_password=NEW),
        _request(),
        response,
        session,  # type: ignore[arg-type]
        user,
    )
    assert all(record.revoked for record in old)
    assert [bool(record.revoked) for record in session.of(Session)] == [True, True, False]
    assert auth.SESSION_COOKIE in response.headers["set-cookie"]


async def test_an_administrator_reset_ends_sessions_and_keys_and_forces_a_change() -> None:
    target = _user()
    opened, key = _open(target), _key(target)
    await identity_routes.reset_user_password(
        target.id,
        _request(),
        _Session(target, opened, key),  # type: ignore[arg-type]
        _admin(),
    )
    assert opened.revoked and key.revoked and target.must_change_password


async def test_a_role_change_ends_the_sessions(audited: list[dict[str, Any]]) -> None:
    target = _user()
    opened = _open(target)
    await identity_routes.update_user(
        target.id,
        UserUpdate(role=Role.ADMIN),
        _request(),
        _Session(target, opened),  # type: ignore[arg-type]
        _admin(),
    )
    assert opened.revoked
    assert audited[-1]["details"]["sessions_revoked"] == 1


async def test_an_unchanged_role_keeps_the_sessions() -> None:
    target = _user()
    opened = _open(target)
    await identity_routes.update_user(
        target.id,
        UserUpdate(role=Role.ANALYST),
        _request(),
        _Session(target, opened),  # type: ignore[arg-type]
        _admin(),
    )
    assert not opened.revoked


async def test_the_reset_command_ends_everything_and_forces_a_change() -> None:
    admin = _admin()
    opened, key = _open(admin), _key(admin)
    outcome = await auth.reset_bootstrap_admin(
        _Session(admin, opened, key),  # type: ignore[arg-type]
        NEW,
    )
    assert opened.revoked and key.revoked
    assert outcome.password_change_required


async def test_a_role_changed_by_the_provider_ends_the_sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def resolve(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(
            role=Role.ANALYST,
            groups=[],
            matched_by_default=False,
            unmatched=[],
            group_names=lambda: [],
        )

    monkeypatch.setattr(group_mapping, "resolve", resolve)
    user = _user(Role.ADMIN, AuthSource.OIDC)
    user.external_issuer, user.external_subject = "https://idp.example.com", "sub-1"
    opened = _open(user)
    await auth.upsert_federated_user(
        _Session(user, opened),  # type: ignore[arg-type]
        username="alice",
        email=None,
        display_name=None,
        groups=[],
        source=AuthSource.OIDC,
        issuer="https://idp.example.com",
        subject="sub-1",
    )
    assert user.role is Role.ANALYST and opened.revoked
