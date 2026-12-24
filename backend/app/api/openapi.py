"""Complete the generated OpenAPI document with the answers every route shares.

Authentication, CSRF, rate limits, the body limit and an unavailable database are
handled by middleware and exception handlers, which FastAPI cannot see: left alone,
the document announces success and a validation error only, the latter in a format
this API never sends.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI

_ERROR_NAME = "ErrorResponse"
_ERROR_SCHEMA: dict[str, Any] = {
    "title": _ERROR_NAME,
    "type": "object",
    "required": ["error"],
    "properties": {
        "error": {
            "type": "object",
            "required": ["code", "message"],
            "properties": {
                "code": {"type": "string", "description": "Stable identifier of the error."},
                "message": {"type": "string"},
                "request_id": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Quote it to an administrator to find the log lines.",
                },
                "details": {"description": "Fields concerned, when there are any."},
            },
        }
    },
}

_COMMON = {
    "400": "The request cannot be read",
    "401": "Authentication is required or the credentials are wrong",
    "403": "The caller may not do this",
    "404": "Unknown object, or one the caller may not see",
    "422": "A value is invalid",
    "429": "Too many requests; see the Retry-After header",
    "503": "A service this request needs is unavailable",
}
_WRITING = {
    "409": "The request conflicts with the current state",
    "413": "The request body is too large",
}
_REPLACED_SCHEMAS = ("HTTPValidationError", "ValidationError")


def _error_answer(description: str) -> dict[str, Any]:
    return {
        "description": description,
        "content": {
            "application/json": {"schema": {"$ref": f"#/components/schemas/{_ERROR_NAME}"}}
        },
    }


def describe_errors(app: FastAPI, prefix: str) -> None:
    """Make `app.openapi()` document the shared error answers under `prefix`."""
    generate = app.openapi

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is not None:
            return app.openapi_schema
        document = generate()
        schemas = document.setdefault("components", {}).setdefault("schemas", {})
        for name in _REPLACED_SCHEMAS:
            schemas.pop(name, None)
        schemas[_ERROR_NAME] = _ERROR_SCHEMA

        for path, item in document["paths"].items():
            if not path.startswith(prefix):
                continue
            for method, operation in item.items():
                answers = _COMMON if method == "get" else _COMMON | _WRITING
                for status, description in answers.items():
                    declared = operation["responses"].get(status, {})
                    operation["responses"][status] = _error_answer(
                        description if status == "422" else declared.get("description", description)
                    )
        return document

    app.openapi = openapi  # type: ignore[method-assign]
