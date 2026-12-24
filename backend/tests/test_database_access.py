"""How the application reaches the database, and when a server is allowed to start."""

from __future__ import annotations

import datetime as dt
import importlib.util
import ssl
from pathlib import Path
from types import ModuleType

import pytest

from app.core.config import Settings
from app.core.db import connect_arguments
from app.core.schema_state import SchemaState
from app.core.secret_volumes import issue_certificate


@pytest.fixture
def entrypoint() -> ModuleType:
    path = Path(__file__).parents[1] / "entrypoint.py"
    spec = importlib.util.spec_from_file_location("xenoproxy_entrypoint", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_ca_file_turns_on_verified_tls(tmp_path: Path) -> None:
    ca = tmp_path / "ca.crt"
    ca.write_text(issue_certificate("database", dt.datetime.now(dt.UTC))[0])
    context = connect_arguments(Settings(db_ssl_ca_file=str(ca)))["ssl"]
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname


def test_without_a_ca_file_the_driver_default_applies() -> None:
    assert "ssl" not in connect_arguments(Settings())


def _states(entrypoint: ModuleType, monkeypatch: pytest.MonkeyPatch, *states: SchemaState) -> list:
    calls: list[str] = []
    queue = list(states)
    monkeypatch.setattr(
        entrypoint, "_read_state", lambda: queue.pop(0) if len(queue) > 1 else queue[0]
    )
    monkeypatch.setattr(entrypoint, "_migrate", lambda: calls.append("migrate"))
    return calls


def test_a_server_waits_for_the_migrations(
    entrypoint: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _states(
        entrypoint, monkeypatch, SchemaState("behind", False), SchemaState("current", False)
    )
    entrypoint._wait_for_schema("api", attempts=3, delay=0)
    assert calls == []


def test_a_server_gives_up_with_the_command_to_run(
    entrypoint: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _states(entrypoint, monkeypatch, SchemaState("behind", False))
    with pytest.raises(SystemExit):
        entrypoint._wait_for_schema("api", attempts=2, delay=0)
    assert "docker compose run --rm migrate" in capsys.readouterr().err


def test_a_database_from_a_newer_release_is_refused(
    entrypoint: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _states(entrypoint, monkeypatch, SchemaState("ahead", True))
    with pytest.raises(SystemExit):
        entrypoint._wait_for_schema("api", attempts=2, delay=0)
    assert calls == []


def test_only_the_api_migrates_when_it_still_owns_the_schema(
    entrypoint: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _states(entrypoint, monkeypatch, SchemaState("behind", True))
    entrypoint._wait_for_schema("api", attempts=2, delay=0)
    assert calls == ["migrate"]
    with pytest.raises(SystemExit):
        entrypoint._wait_for_schema("worker", attempts=2, delay=0)
    assert calls == ["migrate"]
