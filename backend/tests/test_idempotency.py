"""A stored answer belongs to the caller, the method and the path that produced it."""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.api import deps
from app.api.middleware import IdempotencyMiddleware

ALICE, BOB = uuid.uuid4(), uuid.uuid4()
CALLERS = {"alice": ALICE, "alice-2": ALICE, "bob": BOB}


class _Session:
    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def rollback(self) -> None:
        return None


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    async def fake_user(request: Request, _session: Any) -> Any:
        bearer = request.headers.get("authorization", "")[7:]
        name = bearer or request.cookies.get("who", "")
        return SimpleNamespace(id=CALLERS[name]) if name in CALLERS else None

    monkeypatch.setattr(deps, "optional_user", fake_user)
    app = FastAPI()
    app.add_middleware(IdempotencyMiddleware)
    app.state.session_factory = _Session
    app.state.calls = 0

    async def handler(request: Request) -> dict[str, int]:
        app.state.calls += 1
        call = app.state.calls
        await asyncio.sleep(0.02)
        return {"call": call}

    for path in (
        "/api/v1/jobs",
        "/api/v1/tags",
        "/api/v1/auth/api-keys",
        "/api/v1/admin/users",
        "/api/v1/admin/users/{user_id}/reset-password",
    ):
        app.post(path)(handler)
    return TestClient(app)


def _post(client: TestClient, who: str | None, path: str = "/api/v1/jobs", **kwargs: Any) -> Any:
    headers = {"Idempotency-Key": "same-key"}
    if who:
        headers["Authorization"] = f"Bearer {who}"
    return client.post(path, headers=headers, **kwargs)


def test_same_caller_gets_the_stored_answer(client: TestClient) -> None:
    first, second = _post(client, "alice"), _post(client, "alice")
    assert first.json() == second.json() == {"call": 1}
    assert second.headers["Idempotent-Replay"] == "true"


def test_another_caller_does_not(client: TestClient) -> None:
    _post(client, "alice")
    assert _post(client, "bob").json() == {"call": 2}


def test_two_credentials_of_one_account_do_not_share(client: TestClient) -> None:
    """A narrower key must not read what a wider one received."""
    _post(client, "alice")
    assert _post(client, "alice-2").json() == {"call": 2}


@pytest.mark.parametrize("who", [None, "revoked"])
def test_no_valid_caller_means_no_replay(client: TestClient, who: str | None) -> None:
    _post(client, "alice")
    assert _post(client, who).json() == {"call": 2}
    assert _post(client, who).json() == {"call": 3}


def test_another_path_or_query_does_not_replay(client: TestClient) -> None:
    _post(client, "alice")
    assert _post(client, "alice", "/api/v1/tags").json() == {"call": 2}
    assert _post(client, "alice", "/api/v1/jobs?x=1").json() == {"call": 3}


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/auth/api-keys",
        "/api/v1/admin/users",
        f"/api/v1/admin/users/{ALICE}/reset-password",
    ],
)
def test_an_answer_that_holds_a_secret_is_never_kept(client: TestClient, path: str) -> None:
    assert _post(client, "alice", path).json() == {"call": 1}
    assert _post(client, "alice", path).json() == {"call": 2}


def test_same_key_with_another_body_is_refused(client: TestClient) -> None:
    _post(client, "alice", json={"a": 1})
    answer = _post(client, "alice", json={"a": 2})
    assert answer.status_code == 422
    assert answer.json()["error"]["code"] == "IDEMPOTENCY_KEY_REUSED"


async def test_simultaneous_requests_with_one_key_write_once(client: TestClient) -> None:
    headers = {"Idempotency-Key": "same-key", "Authorization": "Bearer alice"}
    transport = httpx.ASGITransport(app=client.app)  # type: ignore[arg-type]
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        answers = await asyncio.gather(
            *(http.post("/api/v1/jobs", headers=headers, json={}) for _ in range(6))
        )
    assert [answer.json() for answer in answers] == [{"call": 1}] * 6
