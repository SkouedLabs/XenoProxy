"""Guessing one account is slowed down whatever address the guesses come from."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.api.v1 import auth as routes
from app.core.errors import RateLimitedError, UnauthorizedError
from app.schemas.auth import LoginRequest, MfaLoginRequest
from app.services import login_guard


class FakeRedis:
    """The five commands the guard uses, with a clock the test moves."""

    def __init__(self) -> None:
        self.now = 0.0
        self.data: dict[str, tuple[int, float]] = {}

    def _live(self, key: str) -> tuple[int, float] | None:
        entry = self.data.get(key)
        return entry if entry and entry[1] > self.now else None

    async def incr(self, key: str) -> int:
        entry = self._live(key)
        value = (entry[0] if entry else 0) + 1
        self.data[key] = (value, entry[1] if entry else float("inf"))
        return value

    async def expire(self, key: str, seconds: int) -> None:
        self.data[key] = (self.data[key][0], self.now + seconds)

    async def set(self, key: str, value: int, *, ex: int, nx: bool = False) -> bool | None:
        if nx and self._live(key):
            return None
        self.data[key] = (value, self.now + ex)
        return True

    async def ttl(self, key: str) -> int:
        entry = self._live(key)
        return int(entry[1] - self.now) if entry else -2

    async def delete(self, *keys: str) -> None:
        for key in keys:
            self.data.pop(key, None)


async def _spend_free_attempts(redis: FakeRedis) -> None:
    for _ in range(login_guard.FREE_ATTEMPTS):
        await login_guard.attempt(redis, "password", "alice")


async def test_a_few_mistakes_cost_nothing() -> None:
    await _spend_free_attempts(FakeRedis())


async def test_further_attempts_wait_and_the_wait_grows() -> None:
    redis = FakeRedis()
    await _spend_free_attempts(redis)
    waits = []
    for _ in range(4):
        await login_guard.attempt(redis, "password", "alice")
        with pytest.raises(RateLimitedError) as refused:
            await login_guard.attempt(redis, "password", "alice")
        waits.append(int(refused.value.headers["Retry-After"]))
        redis.now += waits[-1] + 1
    assert waits == sorted(waits)
    assert waits[-1] > waits[0]


async def test_the_wait_is_capped_so_an_account_is_never_locked_out() -> None:
    redis = FakeRedis()
    for _ in range(60):
        try:
            await login_guard.attempt(redis, "password", "alice")
        except RateLimitedError as refused:
            wait = int(refused.headers["Retry-After"])
            assert wait <= login_guard.MAX_WAIT["password"] + 1
            redis.now += wait
    await login_guard.clear(redis, "password", "alice")
    await _spend_free_attempts(redis)


async def test_accounts_do_not_affect_each_other() -> None:
    redis = FakeRedis()
    await _spend_free_attempts(redis)
    await login_guard.attempt(redis, "password", "alice")
    await login_guard.attempt(redis, "password", "bob")


async def test_a_challenge_dies_after_a_few_wrong_codes() -> None:
    redis = FakeRedis()
    for _ in range(login_guard.CHALLENGE_ATTEMPTS):
        await login_guard.use_challenge(redis, "token")
    with pytest.raises(UnauthorizedError):
        await login_guard.use_challenge(redis, "token")


async def test_a_challenge_serves_one_sign_in() -> None:
    redis = FakeRedis()
    await login_guard.use_challenge(redis, "token")
    await login_guard.end_challenge(redis, "token")
    with pytest.raises(UnauthorizedError):
        await login_guard.use_challenge(redis, "token")


@pytest.fixture
def request_(monkeypatch: pytest.MonkeyPatch) -> Any:
    async def nothing(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(routes.auth, "authenticate_local", nothing)
    monkeypatch.setattr(routes.auth, "authenticate_directory", nothing)
    monkeypatch.setattr(routes.audit, "record", nothing)
    monkeypatch.setattr(routes, "client_ip", lambda _request: "192.0.2.1")
    state = SimpleNamespace(queue=FakeRedis())
    return SimpleNamespace(app=SimpleNamespace(state=state), headers={})


async def test_the_sign_in_route_counts_failures_per_account(request_: Any) -> None:
    body = LoginRequest(username=" Alice", password="wrong-password-1")
    for _ in range(login_guard.FREE_ATTEMPTS + 1):
        with pytest.raises(UnauthorizedError):
            await routes.login(body, request_, None, None)  # type: ignore[arg-type]
    with pytest.raises(RateLimitedError):
        await routes.login(body, request_, None, None)  # type: ignore[arg-type]


async def test_the_second_factor_route_ends_the_challenge(
    request_: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = SimpleNamespace(id="u1", username="alice", is_active=True, mfa_enabled=True)

    async def load(*_args: Any) -> Any:
        return user

    async def refused(*_args: Any) -> bool:
        return False

    monkeypatch.setattr(routes.auth, "open_mfa_challenge", lambda _token: "u1")
    monkeypatch.setattr(routes.auth, "load_user", load)
    monkeypatch.setattr(routes.mfa, "verify_code", lambda *_args: False)
    monkeypatch.setattr(routes.mfa, "consume_recovery_code", refused)
    body = MfaLoginRequest(challenge_token="a" * 40, code="000000")
    for _ in range(login_guard.CHALLENGE_ATTEMPTS):
        with pytest.raises(UnauthorizedError, match="not valid"):
            await routes.login_mfa(body, request_, None, None)  # type: ignore[arg-type]
    with pytest.raises(UnauthorizedError, match="start again"):
        await routes.login_mfa(body, request_, None, None)  # type: ignore[arg-type]
