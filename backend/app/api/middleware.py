"""Request middlewares: correlation, body limits, CSRF, rate limiting, idempotency."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any, cast
from urllib.parse import urlsplit
from weakref import WeakValueDictionary

from fastapi import HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api import deps
from app.api.deps import client_ip
from app.core.config import get_settings
from app.core.errors import error_body
from app.core.logging import get_logger, request_id_var, user_agent_var
from app.core.rate_limit import (
    PUBLIC_SUBMISSION_LIMIT,
    PUBLIC_SUBMISSION_PATH,
    PUBLIC_SUBMISSION_WINDOW,
    limiter,
)

logger = get_logger(__name__)

_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# Headroom above a file's own cap for the multipart envelope.
MULTIPART_OVERHEAD_BYTES = 1024 * 1024
_IDEMPOTENCY_TTL_SECONDS = 86400
# Answers that carry a password, a token or a session: never kept, never replayed.
_SECRET_ANSWERS = re.compile(r"^/api/v1/(auth/.*|admin/users(/[^/]+/reset-password)?)/?$")


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attach a request identifier and the standard response headers."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = uuid.uuid4().hex
        token = request_id_var.set(request_id)
        agent = user_agent_var.set(request.headers.get("user-agent"))
        started = time.perf_counter()
        try:
            response = await call_next(request)
            logger.info(
                "request",
                method=request.method,
                path=request.url.path,
                status_code=response.status_code,
                duration_ms=int((time.perf_counter() - started) * 1000),
            )
        finally:
            request_id_var.reset(token)
            user_agent_var.reset(agent)

        response.headers["X-Request-Id"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


class _BodyTooLargeError(HTTPException):
    """An HTTPException, because the framework turns any other error met in a body into 400."""

    def __init__(self) -> None:
        super().__init__(status.HTTP_413_CONTENT_TOO_LARGE, "The request body is too large.")


class BodyLimitMiddleware:
    """Refuse oversized bodies before they are parsed, and addresses that carry a NUL.

    The bytes are counted as they arrive: a chunked body declares no length. The NUL is
    refused here because no route accepts one and PostgreSQL cannot store it.
    """

    # The routes that take a file. The limit is the file's own cap plus room
    # for the multipart envelope (boundaries, field names, the options JSON).
    _UPLOAD_PATHS = ("/jobs/file", "/admin/plugin-packages")

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if "\x00" in scope["path"] or b"%00" in scope.get("query_string", b""):
            refusal = JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content=error_body("VALIDATION_FAILED", "The address contains a NUL character."),
            )
            await refusal(scope, receive, send)
            return

        settings = get_settings()
        limit = (
            settings.max_upload_bytes + MULTIPART_OVERHEAD_BYTES
            if scope["path"].endswith(self._UPLOAD_PATHS)
            else settings.max_body_bytes
        )
        too_large = JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content=error_body("BODY_TOO_LARGE", "The request body is too large."),
        )
        declared = Headers(scope=scope).get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            await too_large(scope, receive, send)
            return

        received = 0
        started = False
        exceeded = False

        async def counted() -> Message:
            nonlocal received, exceeded
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                exceeded = True
                raise _BodyTooLargeError
            return message

        async def tracked(message: Message) -> None:
            nonlocal started
            # Whoever read the body may have turned the refusal into another error.
            if exceeded and not started:
                return
            started = True
            await send(message)

        try:
            await self.app(scope, counted, tracked)
        except Exception:
            if started or not exceeded:
                raise
        if exceeded and not started:
            await too_large(scope, receive, send)


class CsrfMiddleware(BaseHTTPMiddleware):
    """Reject cross-site mutating requests that rely on the session cookie.

    Requests authenticated by a bearer API key are exempt: they carry no cookie,
    so they are not reachable by a cross-site form or image.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method not in _MUTATING or not request.url.path.startswith("/api/"):
            return await call_next(request)
        if request.headers.get("authorization", "").lower().startswith("bearer "):
            return await call_next(request)

        settings = get_settings()
        fetch_site = request.headers.get("sec-fetch-site")
        if fetch_site in {"cross-site", "same-site"} and fetch_site == "cross-site":
            return self._refuse()

        origin = request.headers.get("origin")
        if origin:
            allowed = {settings.public_url, *settings.cors_origin_list}
            normalised = origin.rstrip("/")
            if normalised not in allowed and not _same_host(origin, request):
                return self._refuse()

        if request.headers.get("x-requested-with") != "XMLHttpRequest":
            return self._refuse()
        return await call_next(request)

    @staticmethod
    def _refuse() -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content=error_body("CSRF_REFUSED", "The request origin could not be verified."),
        )


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Fixed-window in-process limiter for authentication and expensive routes."""

    _LIMITS: tuple[tuple[str, int, int], ...] = (
        ("/api/v1/auth/login", 10, 300),
        ("/api/v1/auth/password", 5, 300),
        ("/api/v1/auth/api-keys", 20, 3600),
        ("/api/v1/jobs", 60, 60),
        # Anonymous submissions: each one spends the instance's API quotas.
        (PUBLIC_SUBMISSION_PATH, PUBLIC_SUBMISSION_LIMIT, PUBLIC_SUBMISSION_WINDOW),
    )

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.method not in _MUTATING:
            return await call_next(request)

        rule = next(
            (entry for entry in self._LIMITS if request.url.path.startswith(entry[0])), None
        )
        if rule is None:
            return await call_next(request)

        _, limit, window = rule
        # Behind the reverse proxy the socket peer is the proxy itself, so every caller
        # would share one bucket. client_ip honours the configured trusted hops.
        identity = client_ip(request) or "unknown"
        wait = limiter.consume((rule[0], identity), limit, window)
        if wait is not None:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content=error_body("RATE_LIMITED", "Too many requests; retry later."),
                headers={"Retry-After": str(max(1, int(wait) + 1))},
            )
        return await call_next(request)


class IdempotencyMiddleware(BaseHTTPMiddleware):
    """Replay the stored response when the same Idempotency-Key is retried.

    The same key with a different body is a client bug, so it is refused with 422
    rather than silently creating a second job. A stored answer belongs to one
    credential, method and path: this runs before the route's own access check, so
    the caller is authenticated here, and an unauthenticated one never reads the store.
    """

    def __init__(self, app: Any) -> None:
        super().__init__(app)
        self._store: dict[str, tuple[float, str, int, bytes]] = {}
        self._locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        header = request.headers.get("idempotency-key")
        path = request.url.path
        if request.method != "POST" or not header or not path.startswith("/api/"):
            return await call_next(request)
        if _SECRET_ANSWERS.match(path):
            return await call_next(request)
        caller = await self._caller(request)
        if caller is None:
            return await call_next(request)
        scope = json.dumps([caller, request.method, path, request.url.query, header])
        key = hashlib.sha256(scope.encode()).hexdigest()

        body = await request.body()
        digest = hashlib.sha256(body).hexdigest()
        self._evict()

        # A retry sent before the first answer waits for it instead of writing again.
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            return await self._answer_once(request, call_next, key, digest)

    async def _answer_once(
        self, request: Request, call_next: RequestResponseEndpoint, key: str, digest: str
    ) -> Response:
        stored = self._store.get(key)
        if stored is not None:
            _, stored_digest, status_code, payload = stored
            if stored_digest != digest:
                return JSONResponse(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    content=error_body(
                        "IDEMPOTENCY_KEY_REUSED",
                        "This idempotency key was already used with a different payload.",
                    ),
                )
            return Response(
                content=payload,
                status_code=status_code,
                media_type="application/json",
                headers={"Idempotent-Replay": "true", "Cache-Control": "no-store"},
            )

        response = await call_next(request)
        if 200 <= response.status_code < 300:
            # Starlette always hands a streamed response back here, but types it as a plain one.
            body: AsyncIterator[bytes] = cast(Any, response).body_iterator
            chunks = [chunk async for chunk in body]
            payload = b"".join(chunks)
            self._store[key] = (time.monotonic(), digest, response.status_code, payload)
            return Response(
                content=payload,
                status_code=response.status_code,
                media_type=response.media_type or "application/json",
                headers=dict(response.headers),
            )
        return response

    @staticmethod
    async def _caller(request: Request) -> str | None:
        """Identify the credential behind the request, or None when there is no valid one."""
        async with request.app.state.session_factory() as session:
            user = await deps.optional_user(request, session)
            identity = None if user is None else str(user.id)
            await session.rollback()
        if identity is None:
            return None
        authorization = request.headers.get("authorization", "")
        return f"{identity}:{hashlib.sha256(authorization.encode()).hexdigest()}"

    def _evict(self) -> None:
        now = time.monotonic()
        expired = [
            key
            for key, (stored_at, *_rest) in self._store.items()
            if now - stored_at > _IDEMPOTENCY_TTL_SECONDS
        ]
        for key in expired:
            del self._store[key]
        if len(self._store) > 10000:
            for key in list(self._store)[:5000]:
                del self._store[key]


def _same_host(origin: str, request: Request) -> bool:
    try:
        return urlsplit(origin).hostname == request.url.hostname
    except ValueError:
        return False


def json_dumps(payload: dict[str, Any]) -> str:
    return json.dumps(payload, separators=(",", ":"), default=str)
