"""An account sees and ends its own sessions, and confirms sensitive actions."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.requests import Request

from app.api import deps
from app.api.v1 import auth as auth_routes
from app.api.v1 import identity as identity_routes
from app.core.errors import ForbiddenError, NotFoundError, UnauthorizedError
from app.models.user import AuthSource, Role, Session, User
from app.schemas.auth import ConfirmRequest
from app.schemas.identity import UserUpdate
from app.services import audit, auth, login_guard, mfa
from tests.test_credential_changes import OLD, _admin, _Session, _user

TOKEN = "session-token-for-tests"


@pytest.fixture(autouse=True)
def audited(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []

    async def record(_session: Any, **entry: Any) -> None:
        entries.append(entry)

    async def allowed(*_args: Any) -> None:
        return None

    monkeypatch.setattr(audit, "record", record)
    monkeypatch.setattr(login_guard, "attempt", allowed)
    monkeypatch.setattr(login_guard, "clear", allowed)
    return entries


def _open(user: User, *, age: timedelta = timedelta(0)) -> Session:
    now = datetime.now(UTC)
    return Session(
        id=uuid.uuid4(),
        user_id=user.id,
        token_hash=auth.token_fingerprint(TOKEN),
        created_at=now - age,
        last_seen_at=now,
        expires_at=now + timedelta(hours=1),
        ip_address="192.0.2.1",
        user_agent="tests",
        revoked=False,
    )


def _request(*, cookie: bool = True, scopes: frozenset[str] | None = None) -> Request:
    headers = [(b"cookie", f"{auth.SESSION_COOKIE}={TOKEN}".encode())] if cookie else []
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/",
            "headers": headers,
            "client": ("192.0.2.1", 1),
            "app": SimpleNamespace(state=SimpleNamespace(queue=None)),
        }
    )
    request.state.api_scopes = scopes
    return request


async def test_the_list_marks_the_session_in_use_and_hides_its_token() -> None:
    user = _user()
    current, other = _open(user), _open(user)
    other.token_hash = "f" * 64
    listed = await auth_routes.list_sessions(_request(), _Session(current, other), user)  # type: ignore[arg-type]
    assert [row.current for row in listed] == [True, False]
    assert "token_hash" not in listed[0].model_dump()


async def test_revoking_ends_the_session_and_an_unknown_one_is_not_found() -> None:
    user = _user()
    record = _open(user)
    await auth_routes.revoke_own_session(record.id, _request(), _Session(record), user)  # type: ignore[arg-type]
    assert record.revoked
    with pytest.raises(NotFoundError):
        await auth_routes.revoke_own_session(uuid.uuid4(), _request(), _Session(), user)  # type: ignore[arg-type]


async def test_a_fresh_sign_in_does_not_confirm_a_sensitive_action() -> None:
    admin = _admin()
    with pytest.raises(ForbiddenError) as refused:
        await deps.require_confirmation(_request(), _Session(_open(admin)), admin)  # type: ignore[arg-type]
    assert refused.value.code == "CONFIRMATION_REQUIRED"


async def test_the_password_opens_a_short_window(audited: list[dict[str, Any]]) -> None:
    admin = _admin()
    record = _open(admin)
    session: Any = _Session(record)
    with pytest.raises(UnauthorizedError):
        await auth_routes.confirm_identity(
            ConfirmRequest(password="not-the-password"), _request(), session, admin
        )
    assert record.confirmed_at is None
    assert audited[-1]["outcome"] == "failure"

    await auth_routes.confirm_identity(ConfirmRequest(password=OLD), _request(), session, admin)
    await deps.require_confirmation(_request(), session, admin)

    record.confirmed_at = datetime.now(UTC) - auth.CONFIRMATION_WINDOW - timedelta(seconds=1)
    with pytest.raises(ForbiddenError):
        await deps.require_confirmation(_request(), session, admin)


async def test_a_code_confirms_an_account_without_a_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin = _user(Role.ADMIN, AuthSource.OIDC)
    admin.password_hash = None
    admin.mfa_enabled = True
    record = _open(admin)
    monkeypatch.setattr(mfa, "verify_code", lambda _user, code: code == "123456")
    session: Any = _Session(record)
    await auth_routes.confirm_identity(ConfirmRequest(code="123456"), _request(), session, admin)
    assert record.confirmed_at is not None


async def test_without_password_or_code_only_a_recent_sign_in_counts() -> None:
    admin = _user(Role.ADMIN, AuthSource.OIDC)
    admin.password_hash = None
    await deps.require_confirmation(_request(), _Session(_open(admin)), admin)  # type: ignore[arg-type]
    old = _open(admin, age=timedelta(hours=1))
    with pytest.raises(ForbiddenError) as refused:
        await deps.require_confirmation(_request(), _Session(old), admin)  # type: ignore[arg-type]
    assert refused.value.code == "SIGN_IN_AGAIN"


async def test_an_api_key_cannot_confirm() -> None:
    admin = _admin()
    request = _request(scopes=frozenset({"users:manage"}))
    with pytest.raises(ForbiddenError):
        await deps.require_confirmation(request, _Session(_open(admin)), admin)  # type: ignore[arg-type]


async def test_a_role_change_and_a_deletion_ask_for_it() -> None:
    admin, target = _admin(), _user()
    session: Any = _Session(target, _open(admin))
    with pytest.raises(ForbiddenError):
        await identity_routes.update_user(
            target.id, UserUpdate(role=Role.ADMIN), _request(), session, admin
        )
    assert target.role is Role.ANALYST


def test_the_guarded_routes_declare_it() -> None:
    from app.main import create_app
    from tests.test_authorization import route_pairs

    expected = {
        ("DELETE", "/api/v1/admin/users/{user_id}"),
        ("GET", "/api/v1/admin/settings/export"),
        ("GET", "/api/v1/auth/me/export"),
    }
    guarded = {
        (method, path)
        for method, path, route in route_pairs(create_app())
        if deps.confirmed in {dependency.call for dependency in route.dependant.dependencies}
    }
    assert guarded == expected
