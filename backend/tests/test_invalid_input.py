"""Input the service cannot use is the caller's mistake: it answers 4xx, never 500."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import DBAPIError

from app.api.middleware import BodyLimitMiddleware
from app.api.v1.investigation_workspace import ImportPreview, NoteWrite, TaskCreate
from app.api.v1.investigations import InvestigationCreate, NodeCreate
from app.core.config import get_settings
from app.core.errors import ValidationFailedError, register_error_handlers
from app.core.http_client import OutboundRequestError, validate_destination
from app.models.job import ObservableType
from app.schemas.passwords import PasswordCheckRequest
from app.schemas.public import PublicSubmissionIn
from app.services import app_settings, captures, observables, oidc, tlp
from app.services.settings_sections import SmtpSettings

BROKEN_URLS = ["http://[", "http://[::1", "https://a]b/", "http://[zz]/"]


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    register_error_handlers(app)
    app.add_middleware(BodyLimitMiddleware)

    @app.api_route("/api/v1/echo", methods=["GET", "POST"])
    async def echo(request: Request) -> dict[str, int]:
        return {"size": len(await request.body())}

    @app.post("/api/v1/note")
    async def note(payload: NoteWrite) -> dict[str, str]:
        return {"title": payload.title}

    @app.get("/api/v1/database/{state}")
    async def database(state: str) -> None:
        raise DBAPIError("select", {}, SimpleNamespace(sqlstate=state))  # type: ignore[arg-type]

    return TestClient(app, raise_server_exceptions=False)


def _chunks(total: int) -> Iterator[bytes]:
    for _ in range(total // 65536 + 1):
        yield b"a" * 65536


def _code(response: Any) -> tuple[int, str]:
    return response.status_code, response.json()["error"]["code"]


def test_a_chunked_body_is_held_to_the_same_limit(client: TestClient) -> None:
    limit = get_settings().max_body_bytes
    assert client.post("/api/v1/echo", content=_chunks(limit // 2)).status_code == 200
    assert _code(client.post("/api/v1/echo", content=_chunks(limit * 2))) == (413, "BODY_TOO_LARGE")
    assert _code(client.post("/api/v1/note", content=_chunks(limit * 2))) == (413, "BODY_TOO_LARGE")


def test_a_declared_oversized_body_is_refused(client: TestClient) -> None:
    body = b"a" * (get_settings().max_body_bytes + 1)
    assert _code(client.post("/api/v1/echo", content=body)) == (413, "BODY_TOO_LARGE")


@pytest.mark.parametrize("path", ["/api/v1/echo?search=a%00b", "/api/v1/ec%00ho"])
def test_a_nul_in_the_address_is_refused(client: TestClient, path: str) -> None:
    assert _code(client.get(path)) == (422, "VALIDATION_FAILED")


def test_an_escaped_percent_is_not_a_nul(client: TestClient) -> None:
    assert client.get("/api/v1/echo?search=%2500").status_code == 200


def test_a_nul_in_a_body_is_refused(client: TestClient) -> None:
    assert _code(client.post("/api/v1/note", json={"title": "a\x00b"})) == (
        422,
        "VALIDATION_FAILED",
    )


def test_a_value_the_database_refuses_is_not_a_server_error(client: TestClient) -> None:
    assert _code(client.get("/api/v1/database/22021")) == (422, "VALIDATION_FAILED")
    assert _code(client.get("/api/v1/database/42P01")) == (500, "INTERNAL_ERROR")


@pytest.mark.parametrize("model", [NoteWrite, TaskCreate, InvestigationCreate])
def test_a_blank_title_is_refused(model: Any) -> None:
    with pytest.raises(ValidationError):
        model(title="   ")


def test_an_unknown_field_is_refused() -> None:
    with pytest.raises(ValidationError):
        NodeCreate(value="example.com", created_by="someone")  # type: ignore[call-arg]


def test_text_that_carries_layout_is_kept_as_written() -> None:
    assert NoteWrite(title="t", body="    code\n").body == "    code\n"
    assert ImportPreview(format="csv", content=";a\n").content == ";a\n"
    assert ImportPreview(format="csv", content="\ta\n").content == "\ta\n"


@pytest.mark.parametrize("url", BROKEN_URLS)
def test_a_url_that_cannot_be_parsed_is_not_an_observable(url: str) -> None:
    assert observables.classify(url).type is not ObservableType.URL


@pytest.mark.parametrize("url", BROKEN_URLS)
async def test_a_url_that_cannot_be_parsed_is_refused_everywhere(url: str) -> None:
    with pytest.raises(ValidationFailedError):
        captures.check_submitted_url(url)
    with pytest.raises(OutboundRequestError):
        validate_destination(url)
    assert await tlp.endpoint_is_internal(url) is False


@pytest.mark.parametrize(
    "path", ["/\t/evil.example", "/\n/evil.example", "/\\evil.example", "/ok\r\nX: y", "/a\x00"]
)
def test_a_return_path_browsers_would_rewrite_is_dropped(path: str) -> None:
    assert oidc.safe_next_path(path) == "/"


def test_an_ordinary_return_path_is_kept() -> None:
    assert oidc.safe_next_path("/scans?tag=a%20b#top") == "/scans?tag=a%20b#top"


def test_an_oversized_body_is_413_even_when_the_reader_hides_the_cause() -> None:
    app = FastAPI()
    register_error_handlers(app)

    @app.post("/api/v1/echo")
    async def echo(request: Request) -> Any:
        try:
            await request.body()
        except Exception:
            return JSONResponse({"detail": "There was an error parsing the body"}, 400)

    app.add_middleware(BodyLimitMiddleware)
    client = TestClient(app, raise_server_exceptions=False)
    answer = client.post("/api/v1/echo", content=_chunks(get_settings().max_body_bytes * 2))
    assert _code(answer) == (413, "BODY_TOO_LARGE")


@pytest.mark.parametrize("model", [PasswordCheckRequest, PublicSubmissionIn])
def test_public_bodies_refuse_unknown_fields(model: type[BaseModel]) -> None:
    known = {"password": "x"} if model is PasswordCheckRequest else {"value": "example.com"}
    model.model_validate(known)
    with pytest.raises(ValidationError):
        model.model_validate({**known, "is_admin": True})


def test_a_settings_section_refuses_a_field_it_does_not_have() -> None:
    current = SmtpSettings()
    echoed = app_settings.public("smtp", current)
    app_settings.merge_secrets("smtp", {**echoed, "password_clear": True}, current)
    for unknown in ("zz_unknown", "host_clear", "zz_set"):
        with pytest.raises(ValidationFailedError, match=unknown):
            app_settings.merge_secrets("smtp", {**echoed, unknown: 1}, current)
