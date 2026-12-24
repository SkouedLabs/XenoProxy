"""The OpenAPI document states what the API really answers."""

from __future__ import annotations

from typing import Any

import pytest

from app.main import create_app
from tests.routes import collect_routes, declared_permission

ERROR_SCHEMA = {"$ref": "#/components/schemas/ErrorResponse"}


@pytest.fixture(scope="module")
def document() -> dict[str, Any]:
    return create_app().openapi()


def _operations(document: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    return [
        (method, path, operation)
        for path, item in document["paths"].items()
        if path.startswith("/api/v1/")
        for method, operation in item.items()
    ]


def test_every_operation_documents_the_error_answers(document: dict[str, Any]) -> None:
    operations = _operations(document)
    assert len(operations) > 100
    for method, path, operation in operations:
        expected = {"400", "401", "403", "404", "422", "429", "503"}
        if method != "get":
            expected |= {"409", "413"}
        assert expected <= set(operation["responses"]), f"{method} {path}"
        for status in expected:
            content = operation["responses"][status]["content"]
            assert content["application/json"]["schema"] == ERROR_SCHEMA, f"{method} {path}"


def test_the_error_schema_is_the_one_the_handlers_send(document: dict[str, Any]) -> None:
    schemas = document["components"]["schemas"]
    error = schemas["ErrorResponse"]["properties"]["error"]
    assert set(error["properties"]) == {"code", "message", "request_id", "details"}
    assert "HTTPValidationError" not in schemas


def test_protected_operations_declare_how_to_sign_in(document: dict[str, Any]) -> None:
    schemes = document["components"]["securitySchemes"]
    assert schemes["bearerToken"]["scheme"] == "bearer"
    assert schemes["sessionCookie"]["name"] == "__Host-session"

    protected = [
        (method, path)
        for (method, path), route in collect_routes(create_app()).items()
        if declared_permission(route) and route.include_in_schema
    ]
    assert len(protected) > 100
    for method, path in protected:
        security = document["paths"][path][method.lower()].get("security", [])
        assert {name for entry in security for name in entry} == {"bearerToken", "sessionCookie"}, (
            f"{method} {path}"
        )


def test_the_sign_in_route_asks_for_no_credential(document: dict[str, Any]) -> None:
    assert "security" not in document["paths"]["/api/v1/auth/login"]["post"]


@pytest.mark.parametrize(
    ("path", "media_types"),
    [
        ("/api/v1/iocs/stix", {"application/stix+json;version=2.1"}),
        ("/api/v1/taxii2/", {"application/taxii+json;version=2.1"}),
        ("/api/v1/taxii2/roots/{root}/collections/", {"application/taxii+json;version=2.1"}),
        ("/api/v1/jobs/{job_id}/events", {"text/event-stream"}),
        ("/api/v1/jobs/{job_id}/export", {"application/json", "text/markdown", "text/html"}),
        ("/api/v1/jobs/{job_id}/artifacts/{artifact_id}", {"application/octet-stream"}),
    ],
)
def test_the_media_type_is_the_one_sent(
    document: dict[str, Any], path: str, media_types: set[str]
) -> None:
    assert set(document["paths"][path]["get"]["responses"]["200"]["content"]) == media_types


@pytest.mark.parametrize("step", ["start", "callback"])
def test_single_sign_on_steps_document_their_redirect(document: dict[str, Any], step: str) -> None:
    responses = document["paths"][f"/api/v1/auth/oidc/{step}"]["get"]["responses"]
    assert "303" in responses
    assert "307" not in responses
