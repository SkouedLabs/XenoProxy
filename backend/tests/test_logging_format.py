"""Every line the API and the worker write is one JSON object, whoever logged it."""

from __future__ import annotations

import json
import logging
import logging.config
import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.middleware import RequestContextMiddleware
from app.core.logging import LOG_CONFIG, request_id_var

BACKEND = Path(__file__).resolve().parents[1]


@contextmanager
def process_logging() -> Iterator[None]:
    """Install the shipped configuration, then give the test runner its handlers back.

    Used inside the test rather than as a fixture: pytest changes the root handlers
    between the setup and the call.
    """
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    logging.config.dictConfig(LOG_CONFIG)
    try:
        yield
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)


@pytest.mark.parametrize("name", ["uvicorn.error", "arq.worker", "some.library"])
def test_a_library_line_is_json(capsys: pytest.CaptureFixture[str], name: str) -> None:
    token = request_id_var.set("abc123")
    try:
        with process_logging():
            logging.getLogger(name).warning("GET %s\nforged", "https://x.example/?api_key=hunter2")
    finally:
        request_id_var.reset(token)
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["request_id"] == "abc123"
    assert entry["level"] == "warning"
    assert entry["logger"] == name
    assert entry["timestamp"].endswith("Z")
    assert "hunter2" not in lines[0]


def test_a_traceback_stays_on_its_line(capsys: pytest.CaptureFixture[str]) -> None:
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        with process_logging():
            logging.getLogger("uvicorn.error").exception("Exception in ASGI application")
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert "RuntimeError: boom" in json.loads(lines[0])["exception"]


def test_the_servers_start_with_this_configuration() -> None:
    entrypoint = (BACKEND / "entrypoint.py").read_text("utf-8")
    assert re.search(r'"--log-config",\s*"app/core/log_config.json"', entrypoint)
    # Uvicorn's own access line holds the query string, where sign-in codes travel.
    assert '"--no-access-log"' in entrypoint
    assert re.search(r'"--custom-log-dict",\s*"app.core.logging.LOG_CONFIG"', entrypoint)


def test_the_request_line_carries_its_request_id(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    class Recorder:
        def info(self, _event: str, **_fields: object) -> None:
            seen.append(request_id_var.get())

    monkeypatch.setattr("app.api.middleware.logger", Recorder())
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)
    answer = TestClient(app).get("/nothing")
    assert seen == [answer.headers["x-request-id"]]
