"""Uniform API error envelope."""

from __future__ import annotations

import errno
import socket
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger, request_id_var

logger = get_logger(__name__)


class AppError(Exception):
    """Business error carrying a stable machine-readable code."""

    status_code = status.HTTP_400_BAD_REQUEST
    code = "BAD_REQUEST"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        headers: dict[str, str] | None = None,
    ):
        super().__init__(message)
        self.message = message
        self.headers = headers or {}
        if code:
            self.code = code
        if status_code:
            self.status_code = status_code


class NotFoundError(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    code = "NOT_FOUND"


class ForbiddenError(AppError):
    status_code = status.HTTP_403_FORBIDDEN
    code = "FORBIDDEN"


class UnauthorizedError(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "UNAUTHORIZED"


class ConflictError(AppError):
    status_code = status.HTTP_409_CONFLICT
    code = "CONFLICT"


class ValidationFailedError(AppError):
    status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    code = "VALIDATION_FAILED"


class RateLimitedError(AppError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    code = "RATE_LIMITED"


class ServiceUnavailableError(AppError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    code = "SERVICE_UNAVAILABLE"

    def __init__(self, message: str = "The service is temporarily unavailable; retry later."):
        super().__init__(message, headers={"Retry-After": "10"})


# Raised when the database or the queue cannot be reached. asyncpg lets the socket's
# own errors through while it connects, hence the built-in ones.
DEPENDENCY_ERRORS: tuple[type[Exception], ...] = (
    OperationalError,
    InterfaceError,
    PoolTimeoutError,
    RedisConnectionError,
    RedisTimeoutError,
    ConnectionError,
    socket.gaierror,
    TimeoutError,
)
# SQLSTATE prefixes: connection failure, out of resources, server shutting down or starting.
_UNAVAILABLE_STATES = ("08", "53", "57P")
_DATA_STATES = "22"


def _sqlstate(exc: BaseException) -> str:
    source = getattr(exc, "orig", None) or exc
    return str(getattr(source, "sqlstate", None) or getattr(source, "pgcode", None) or "")


def is_dependency_failure(exc: BaseException) -> bool:
    """Whether this error says a service we need is down, rather than that we have a bug."""
    if getattr(exc, "connection_invalidated", False):
        return True
    if isinstance(exc, OSError) and exc.errno in {errno.EHOSTUNREACH, errno.ENETUNREACH}:
        return True
    return isinstance(exc, DEPENDENCY_ERRORS) or _sqlstate(exc).startswith(_UNAVAILABLE_STATES)


def error_body(code: str, message: str, details: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "error": {"code": code, "message": message, "request_id": request_id_var.get()}
    }
    if details is not None:
        body["error"]["details"] = details
    return body


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(_request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(exc.code, exc.message),
            headers={"Cache-Control": "no-store", **exc.headers},
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(_request: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {"field": ".".join(str(part) for part in err.get("loc", ())), "issue": err.get("msg")}
            for err in exc.errors()[:20]
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=error_body("VALIDATION_FAILED", "The request payload is invalid.", details),
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        codes = {
            401: "UNAUTHORIZED",
            403: "FORBIDDEN",
            404: "NOT_FOUND",
            413: "BODY_TOO_LARGE",
            429: "RATE_LIMITED",
        }
        code = codes.get(exc.status_code, "HTTP_ERROR")
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        return JSONResponse(
            status_code=exc.status_code,
            content=error_body(code, message),
            headers={"Cache-Control": "no-store"},
        )

    async def _failure(request: Request, exc: Exception) -> JSONResponse:
        if is_dependency_failure(exc):
            logger.error("dependency_unavailable", path=request.url.path, error=type(exc).__name__)
            return await _app_error(request, ServiceUnavailableError())
        if isinstance(exc, DBAPIError) and _sqlstate(exc).startswith(_DATA_STATES):
            logger.warning("value_refused_by_database", path=request.url.path)
            return await _app_error(
                request, ValidationFailedError("The request contains a value that cannot be used.")
            )
        logger.error("unhandled_exception", path=request.url.path, exc_info=exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=error_body("INTERNAL_ERROR", "An internal error occurred."),
            headers={"Cache-Control": "no-store"},
        )

    # The catch-all alone would answer the same, but the server logs a traceback for it.
    handled: tuple[type[Exception], ...] = (DBAPIError, *DEPENDENCY_ERRORS, Exception)
    for expected in handled:
        app.add_exception_handler(expected, _failure)
