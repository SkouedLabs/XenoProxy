"""Rows of the security test matrix that no feature test covers.

The others live beside the feature they protect: idempotency, body limits, sign-in
throttling, revocation, SSRF, archives, the audit chain and permission declarations.
The project has no honeytokens, so that row does not apply.
"""

from __future__ import annotations

import importlib
import sys
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pyotp
import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.api.v1 import auth as auth_routes
from app.core import errors
from app.core.config import Settings, get_settings
from app.core.errors import ValidationFailedError
from app.main import create_app
from app.models.user import AuthSource
from app.services import app_settings, mfa, settings_probe
from app.services import auth as auth_service
from app.services.settings_store import BY_KEY
from tests.routes import collect_routes
from tests.test_authorization import PUBLIC_ROUTES

AJAX = {"X-Requested-With": "XMLHttpRequest"}
ORIGIN = "https://testserver"


class _Rows:
    """A session whose every query answers the given row."""

    def __init__(self, *rows: Any) -> None:
        self.rows = list(rows)

    async def execute(self, _query: Any) -> Any:
        row = self.rows.pop(0) if self.rows else None
        return SimpleNamespace(scalar_one_or_none=lambda: row)

    async def flush(self) -> None:
        return None


@pytest.fixture(scope="module")
def app() -> FastAPI:
    application = create_app()

    async def no_database() -> AsyncIterator[_Rows]:
        yield _Rows()

    application.dependency_overrides[get_db] = no_database
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    # Not entered as a context manager: the lifespan needs a real database.
    yield TestClient(app, base_url=ORIGIN, raise_server_exceptions=False)


def _concrete(path: str) -> str:
    while "{" in path:
        start, end = path.index("{"), path.index("}")
        path = path[:start] + str(uuid.UUID(int=1)) + path[end + 1 :]
    return path


def test_every_private_route_answers_401_without_credentials(
    app: FastAPI, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # One address sends all of them, which is not what the limiter is asked about here.
    monkeypatch.setattr("app.api.middleware.limiter.consume", lambda *_: None)
    private = [route for route in collect_routes(app) if route not in PUBLIC_ROUTES]
    assert len(private) > 100
    opened = {
        (method, path): answer.status_code
        for method, path in private
        if (answer := client.request(method, _concrete(path), headers=AJAX)).status_code != 401
    }
    assert opened == {}


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {**AJAX, "Origin": "https://evil.example"},
        {**AJAX, "Sec-Fetch-Site": "cross-site"},
        {**AJAX, "Origin": "null"},
    ],
    ids=["no header", "foreign origin", "cross-site fetch", "opaque origin"],
)
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_a_cross_site_write_is_refused(
    client: TestClient, method: str, headers: dict[str, str]
) -> None:
    answer = client.request(method, "/api/v1/jobs", headers=headers)
    assert answer.status_code == 403
    assert answer.json()["error"]["code"] == "CSRF_REFUSED"


def test_a_same_origin_write_passes_the_guard(client: TestClient) -> None:
    answer = client.post("/api/v1/jobs", headers={**AJAX, "Origin": ORIGIN})
    assert answer.status_code == 401


def _user(**changes: Any) -> SimpleNamespace:
    known = {
        "id": uuid.uuid4(),
        "username": "analyst",
        "password_hash": "$argon2id$v=19$m=65536,t=3,p=2$known",
        "is_active": True,
        "auth_source": AuthSource.LOCAL,
    }
    return SimpleNamespace(**{**known, **changes})


@pytest.mark.parametrize(
    "found",
    [
        None,
        _user(),
        _user(is_active=False),
        _user(password_hash=None, auth_source=AuthSource.OIDC),
    ],
    ids=["unknown", "wrong password", "disabled", "single sign-on"],
)
async def test_a_refused_sign_in_always_costs_one_verification(
    found: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    spent: list[str] = []

    def verify(hashed: str, _password: str) -> bool:
        spent.append(hashed)
        return False

    monkeypatch.setattr(auth_service, "verify_password", verify)
    session: Any = _Rows(found)
    assert await auth_service.authenticate_local(session, "analyst", "wrong") is None
    assert len(spent) == 1


async def test_a_disabled_account_is_refused_with_the_right_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auth_service, "verify_password", lambda *_: True)
    session: Any = _Rows(_user(is_active=False))
    assert await auth_service.authenticate_local(session, "analyst", "right") is None


def test_the_session_cookie_is_locked_down() -> None:
    response = Response()
    auth_routes._set_session_cookie(response, "value")
    name, *attributes = response.headers["set-cookie"].split("; ")
    assert name.startswith("__Host-session=")
    assert {"HttpOnly", "Secure", "SameSite=lax", "Path=/"} <= set(attributes)
    assert not any(entry.startswith("Domain") for entry in attributes)


@pytest.mark.parametrize(
    ("idle_for", "expires_in", "revoked", "accepted"),
    [
        (timedelta(0), timedelta(hours=1), False, True),
        (None, timedelta(hours=1), False, False),
        (timedelta(0), timedelta(seconds=-1), False, False),
        (timedelta(0), timedelta(hours=1), True, False),
    ],
    ids=["live", "idle", "past its end", "revoked"],
)
async def test_a_session_ends(
    idle_for: timedelta | None, expires_in: timedelta, revoked: bool, accepted: bool
) -> None:
    now = datetime.now(UTC)
    idle = (
        idle_for
        if idle_for is not None
        else timedelta(minutes=get_settings().session_idle_minutes, seconds=1)
    )
    record = SimpleNamespace(
        user_id=uuid.uuid4(),
        last_seen_at=now - idle,
        expires_at=now + expires_in,
        revoked=revoked,
    )
    session: Any = _Rows(record, _user())
    assert (await auth_service.resolve_session(session, "token") is not None) is accepted
    assert record.revoked is not accepted


def test_a_session_lasts_one_working_day_at_most() -> None:
    assert Settings.model_fields["session_absolute_hours"].default == 8
    assert BY_KEY["session_absolute_hours"].default == 8


def test_a_one_time_code_serves_once() -> None:
    user: Any = SimpleNamespace(
        id=uuid.uuid4(), username="analyst", mfa_secret_ciphertext=None, mfa_last_counter=None
    )
    secret = pyotp.random_base32()
    mfa.store_secret(user, secret)
    at = 1_800_000_000.0
    code = pyotp.TOTP(secret).at(int(at))
    assert mfa.verify_code(user, code, at=at)
    assert not mfa.verify_code(user, code, at=at)


def test_the_reset_command_refuses_a_password_on_the_command_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).parents[2]))
    entrypoint = importlib.import_module("entrypoint")
    with pytest.raises(SystemExit) as stop:
        entrypoint._reset_admin(["Ferry-lantern-42"])
    assert stop.value.code not in (0, None)
    captured = capsys.readouterr()
    assert "Ferry-lantern-42" not in captured.out + captured.err
    sys.modules.pop("entrypoint", None)


def test_a_field_pinned_by_the_environment_cannot_be_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        settings_probe, "environment_overrides", lambda: {"oidc": ("client_secret",)}
    )
    settings_probe.assert_not_managed("oidc", {"label": "SSO"})
    with pytest.raises(ValidationFailedError, match="client_secret"):
        settings_probe.assert_not_managed("oidc", {"client_secret": "x"})


@pytest.mark.parametrize("section", sorted(app_settings.SECRET_FIELDS))
def test_a_stored_secret_never_reaches_the_browser(section: str) -> None:
    empty = app_settings.SECTIONS[section]()
    fields = app_settings.SECRET_FIELDS[section]
    filled = empty.model_copy(
        update={
            field: {"entry": "s3cret-value"}
            if isinstance(getattr(empty, field), dict)
            else "s3cret-value"
            for field in fields
        }
    )
    shown = app_settings.public(section, filled)
    assert "s3cret-value" not in str(shown)
    assert all(shown[f"{field}_set"] for field in fields)


def test_an_unexpected_failure_shows_no_detail() -> None:
    broken = FastAPI()
    errors.register_error_handlers(broken)

    @broken.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret detail")

    answer = TestClient(broken, raise_server_exceptions=False).get("/boom")
    assert answer.status_code == 500
    assert set(answer.json()["error"]) >= {"code", "message", "request_id"}
    assert "secret detail" not in answer.text
    assert "Traceback" not in answer.text


def test_every_answer_carries_the_protective_headers(client: TestClient) -> None:
    answer = client.get("/api/v1/jobs")
    assert answer.headers["x-content-type-options"] == "nosniff"
    assert answer.headers["cache-control"] == "no-store"
    assert answer.json()["error"]["request_id"] == answer.headers["x-request-id"]


def test_the_edge_sends_the_browser_policy() -> None:
    edge = (Path(__file__).parents[3] / "deploy/nginx/nginx.conf").read_text(encoding="utf-8")
    for expected in ("Content-Security-Policy", "frame-ancestors 'none'", "Permissions-Policy"):
        assert expected in edge


def test_page_sizes_are_bounded(app: FastAPI) -> None:
    unbounded = [
        (method, path, field.name)
        for (method, path), route in collect_routes(app).items()
        for field in route.dependant.query_params
        if field.name in {"limit", "page_size", "per_page"}
        and not any(hasattr(rule, "le") for rule in field.field_info.metadata)
    ]
    assert unbounded == []
