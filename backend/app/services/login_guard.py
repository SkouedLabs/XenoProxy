"""Slow down password and second-factor guessing, per account.

The per-address limits stop one noisy client; these counters stop a guess spread
over many addresses. They live in Redis, so every API worker sees the same count.
The wait grows with each failure and is capped: an attacker can delay the owner
of an account, never lock them out. An unknown name is counted like a known one,
so the answer does not tell which accounts exist.

When Redis cannot answer, the call fails and nobody signs in.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from app.core.errors import RateLimitedError, UnauthorizedError

Step = Literal["password", "code"]

FREE_ATTEMPTS = 5
_WINDOW_SECONDS = 3600
_FIRST_WAIT_SECONDS = 5
# A code has a million values and its attacker already holds the password.
MAX_WAIT: dict[Step, int] = {"password": 60, "code": 900}

CHALLENGE_ATTEMPTS = 5
_CHALLENGE_SECONDS = 600


def _key(kind: str, value: str) -> str:
    return f"signin:{kind}:{hashlib.sha256(value.encode('utf-8')).hexdigest()}"


async def attempt(redis: Any, step: Step, account: str) -> None:
    """Count one attempt before it is verified, or refuse it while the account waits."""
    wait_key = _key(f"{step}:wait", account)
    count_key = _key(f"{step}:count", account)
    if (remaining := await redis.ttl(wait_key)) > 0:
        raise _wait(remaining)
    count = await redis.incr(count_key)
    await redis.expire(count_key, _WINDOW_SECONDS)
    if count <= FREE_ATTEMPTS:
        return
    exponent = min(count - FREE_ATTEMPTS - 1, 12)
    delay = min(_FIRST_WAIT_SECONDS * 2**exponent, MAX_WAIT[step])
    # Only one of several simultaneous attempts sets the key; the others wait.
    if not await redis.set(wait_key, 1, ex=delay, nx=True):
        raise _wait(delay)


async def clear(redis: Any, step: Step, account: str) -> None:
    """Forget the failures once the right secret was given."""
    await redis.delete(_key(f"{step}:wait", account), _key(f"{step}:count", account))


async def use_challenge(redis: Any, token: str) -> None:
    """Count one code tried against a sign-in challenge, which survives only a few."""
    key = _key("challenge", token)
    count = await redis.incr(key)
    await redis.expire(key, _CHALLENGE_SECONDS)
    if count > CHALLENGE_ATTEMPTS:
        raise UnauthorizedError("The sign-in attempt is no longer valid; start again.")


async def end_challenge(redis: Any, token: str) -> None:
    """A challenge that opened a session cannot open a second one."""
    await redis.set(_key("challenge", token), CHALLENGE_ATTEMPTS, ex=_CHALLENGE_SECONDS)


def _wait(seconds: int) -> RateLimitedError:
    return RateLimitedError(
        "Too many attempts for this account; retry later.",
        headers={"Retry-After": str(max(1, int(seconds)))},
    )
