"""A personal API key does only what it was created for."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError
from starlette.requests import Request

from app.api import deps
from app.api.v1 import auth as auth_routes
from app.core.errors import ForbiddenError, ValidationFailedError
from app.main import create_app
from app.models.user import ApiKey, Role
from app.schemas.auth import ApiKeyCreate
from app.services import audit, auth, legal, mfa
from app.services.assistant import tools


def _user(role: Role = Role.ADMIN, **extra: Any) -> Any:
    return SimpleNamespace(
        id=uuid.uuid4(), username="root", role=role, **{"must_change_password": False, **extra}
    )


@pytest.fixture(autouse=True)
def ready(monkeypatch: pytest.MonkeyPatch) -> None:
    async def no(_session: object, _user: object) -> bool:
        return False

    async def record(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(mfa, "enrolment_pending", no)
    monkeypatch.setattr(legal, "pending_for", no)
    monkeypatch.setattr(audit, "record", record)


async def test_a_key_without_the_scope_is_refused_whatever_the_role() -> None:
    dependency = deps.require("users:manage")
    with pytest.raises(ForbiddenError):
        await dependency(_user(), object(), frozenset({"jobs:read"}))  # type: ignore[arg-type]


async def test_a_scope_never_exceeds_the_role() -> None:
    dependency = deps.require("users:manage")
    with pytest.raises(ForbiddenError):
        await dependency(
            _user(Role.ANALYST),
            object(),  # type: ignore[arg-type]
            frozenset({"users:manage"}),
        )


async def test_a_session_is_not_limited_by_scopes() -> None:
    user = _user()
    assert await deps.require("users:manage")(user, object(), None) is user  # type: ignore[arg-type]


async def test_the_scopes_of_the_key_reach_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    user = _user()

    async def resolve(_session: object, _token: str) -> Any:
        return user, frozenset({"jobs:read"})

    monkeypatch.setattr(auth, "resolve_api_key", resolve)
    request = Request(
        {"type": "http", "headers": [(b"authorization", b"Bearer xenoproxy_x")], "path": "/"}
    )
    assert await deps.optional_user(request, object()) is user  # type: ignore[arg-type]
    assert deps.api_key_scopes(request, user) == frozenset({"jobs:read"})
    with pytest.raises(ForbiddenError):
        await deps.session_user(user, deps.api_key_scopes(request, user))


def test_account_security_routes_refuse_a_key() -> None:
    expected = {
        ("POST", "/api/v1/auth/password"),
        ("POST", "/api/v1/auth/confirm"),
        ("GET", "/api/v1/auth/sessions"),
        ("DELETE", "/api/v1/auth/sessions/{session_id}"),
        ("DELETE", "/api/v1/auth/api-keys/{key_id}"),
        ("POST", "/api/v1/auth/mfa/enrol"),
        ("POST", "/api/v1/auth/mfa/confirm"),
        ("POST", "/api/v1/auth/mfa/recovery-codes"),
        ("POST", "/api/v1/auth/mfa/disable"),
    }
    from tests.test_authorization import route_pairs

    for method, path, route in route_pairs(create_app()):
        if (method, path) in expected:
            calls = {dependency.call for dependency in route.dependant.dependencies}
            assert deps.session_user in calls, f"{method} {path}"
            expected.discard((method, path))
    assert not expected


class _Session:
    def add(self, item: Any) -> None:
        item.id, item.created_at, item.revoked = uuid.uuid4(), datetime.now(UTC), False

    async def flush(self) -> None:
        return None


async def _create(user: Any, **payload: Any) -> Any:
    request = Request({"type": "http", "headers": [], "path": "/", "client": ("192.0.2.1", 1)})
    return await auth_routes.create_api_key(
        ApiKeyCreate(name="k", **payload),
        request,
        _Session(),  # type: ignore[arg-type]
        user,
    )


async def test_a_key_gets_no_administrative_scope_unless_asked() -> None:
    created = await _create(_user())
    assert "jobs:read" in created.scopes
    assert not {s for s in created.scopes if s.endswith(":manage")}
    assert created.expires_at is not None


async def test_an_explicit_administrative_scope_is_kept() -> None:
    assert (await _create(_user(), scopes=["stats:read"])).scopes == ["stats:read"]


@pytest.mark.parametrize("scope", ["users:manage", "keys:manage", "nonsense"])
async def test_a_scope_the_owner_may_not_give_is_refused(scope: str) -> None:
    with pytest.raises(ValidationFailedError):
        await _create(_user(Role.ANALYST), scopes=[scope])


@pytest.mark.parametrize("days", [None, 0, 366])
def test_a_key_always_expires_within_a_year(days: int | None) -> None:
    with pytest.raises(ValidationError):
        ApiKeyCreate(name="k", days_valid=days)


def test_creating_a_key_needs_a_permission_no_key_can_hold() -> None:
    assert "keys:manage" not in deps.grantable_scopes(Role.ADMIN)


def test_the_assistant_stays_within_the_scopes_of_the_key() -> None:
    context = tools.ToolContext(
        session=None,  # type: ignore[arg-type]
        user=_user(),
        scopes=frozenset({"jobs:read"}),
    )
    context.require("jobs:read")
    with pytest.raises(tools.ToolError):
        context.require("jobs:write")


def test_the_model_stores_scopes() -> None:
    assert ApiKey(scopes=["jobs:read"]).scopes == ["jobs:read"]
