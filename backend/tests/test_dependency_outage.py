"""The database, the queue or the identity provider is down: say so, and leave nothing behind."""

from __future__ import annotations

import errno
import uuid
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy.exc import IntegrityError, OperationalError

from app.core.errors import ServiceUnavailableError, register_error_handlers
from app.core.http_client import OutboundRequestError
from app.main import create_app
from app.models.capture import CaptureStatus
from app.models.job import JobStatus, ReportStatus
from app.services import dispatch, oidc

DOWN = OperationalError("SELECT 1", {}, Exception("connection refused"))


class _BrokenQueue:
    async def enqueue_job(self, *_args: object, **_options: object) -> None:
        raise RedisConnectionError("Name or service not known")


class _Session:
    def __init__(self, *jobs: object, fails: Exception | None = None) -> None:
        self.jobs = jobs
        self.fails = fails
        self.commits = 0

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None

    async def execute(self, _statement: object) -> SimpleNamespace:
        if self.fails:
            raise self.fails
        return SimpleNamespace(scalars=lambda: list(self.jobs))

    async def commit(self) -> None:
        self.commits += 1


def _job(*statuses: ReportStatus) -> SimpleNamespace:
    reports = [SimpleNamespace(status=s, errors=None, finished_at=None) for s in statuses]
    return SimpleNamespace(
        id=uuid.uuid4(), status=JobStatus.PENDING, finished_at=None, reports=reports
    )


@pytest.mark.parametrize(
    "error",
    [
        DOWN,
        RedisConnectionError("down"),
        ConnectionRefusedError("down"),
        TimeoutError(),
        OSError(errno.EHOSTUNREACH, "No route to host"),
    ],
)
def test_an_unreachable_dependency_answers_503(error: Exception) -> None:
    app = FastAPI()
    register_error_handlers(app)

    @app.get("/x")
    async def fail() -> None:
        raise error

    answer = TestClient(app, raise_server_exceptions=False).get("/x")
    assert answer.status_code == 503
    assert answer.headers["Retry-After"]
    assert answer.json()["error"]["code"] == "SERVICE_UNAVAILABLE"


def test_a_constraint_violation_is_not_an_outage() -> None:
    app = FastAPI()
    register_error_handlers(app)

    @app.get("/x")
    async def fail() -> None:
        raise IntegrityError("INSERT", {}, Exception("duplicate"))

    assert TestClient(app, raise_server_exceptions=False).get("/x").status_code == 500


async def test_a_job_that_cannot_be_queued_is_closed() -> None:
    job = _job(ReportStatus.PENDING, ReportStatus.SKIPPED)
    session = _Session(job)
    with pytest.raises(ServiceUnavailableError):
        await dispatch.run_job(session, _BrokenQueue(), job.id)
    assert job.status is JobStatus.FAILED
    assert job.finished_at is not None
    assert [r.status for r in job.reports] == [ReportStatus.FAILED, ReportStatus.SKIPPED]
    assert session.commits == 1


async def test_a_failed_retry_keeps_the_reports_that_succeeded() -> None:
    job = _job(ReportStatus.SUCCESS, ReportStatus.PENDING)
    with pytest.raises(ServiceUnavailableError):
        await dispatch.run_job(_Session(job), _BrokenQueue(), job.id)
    assert job.status is JobStatus.PARTIAL_FAILURE
    assert job.reports[0].status is ReportStatus.SUCCESS


async def test_a_capture_that_cannot_be_queued_is_closed() -> None:
    capture = SimpleNamespace(
        id=uuid.uuid4(), status=CaptureStatus.QUEUED, error="", finished_at=None
    )
    with pytest.raises(ServiceUnavailableError):
        await dispatch.run_capture(_Session(), _BrokenQueue(), capture)
    assert capture.status is CaptureStatus.FAILED
    assert capture.error


async def test_a_flow_that_cannot_be_queued_closes_its_scans_and_itself() -> None:
    job = _job(ReportStatus.PENDING)
    enricher = SimpleNamespace(id=uuid.uuid4(), job_id=None, status="PENDING", error=None)
    scan = SimpleNamespace(id=uuid.uuid4(), job_id=job.id, status=None, error=None)
    run = SimpleNamespace(id=uuid.uuid4(), status="RUNNING", message=None)
    with pytest.raises(ServiceUnavailableError):
        await dispatch.run_scans(_Session(job), _BrokenQueue(), [enricher, scan], flow_run=run)
    assert enricher.status == "FAILED"
    assert job.status is JobStatus.FAILED
    assert run.status == "FAILED"


async def test_an_unreachable_identity_provider_is_not_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def refuse(*_args: object, **_options: object) -> None:
        raise OutboundRequestError("The host does not resolve.")

    monkeypatch.setattr(oidc, "get", refuse)
    with pytest.raises(oidc.OidcNotConfiguredError) as caught:
        await oidc._provider_call("GET", "https://idp.example.com/")
    assert caught.value.status_code == 503


@pytest.mark.parametrize(("failure", "expected"), [(None, 200), (DOWN, 503), (OSError(), 503)])
def test_health_follows_the_database(failure: Exception | None, expected: int) -> None:
    app = create_app()
    app.state.session_factory = lambda: _Session(fails=failure)
    answer = TestClient(app).get("/api/health")
    assert answer.status_code == expected
    if failure:
        assert answer.json() == {"status": "unavailable"}
