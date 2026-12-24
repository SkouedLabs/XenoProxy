"""The progress stream shows a job to exactly the callers who may open it."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.api.v1 import jobs
from app.core.errors import NotFoundError
from app.models.job import JobStatus

ROOT = Path(__file__).resolve().parents[2]


class _Session:
    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


def _request() -> Any:
    async def connected() -> bool:
        return False

    return SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(session_factory=_Session)),
        state=SimpleNamespace(api_scopes=None),
        is_disconnected=connected,
    )


def _access(monkeypatch: pytest.MonkeyPatch, allowed_reads: int, *, signed_in: bool = True) -> None:
    """Let the job be read `allowed_reads` times, then behave as if it were hidden."""
    left = allowed_reads

    async def load(_session: Any, _job_id: uuid.UUID, _user: Any) -> Any:
        nonlocal left
        if left <= 0:
            raise NotFoundError("The job does not exist.")
        left -= 1
        return SimpleNamespace(status=JobStatus.RUNNING)

    async def caller(_request: Any, _session: Any) -> Any:
        return SimpleNamespace(id=1) if signed_in else None

    async def no_wait(_seconds: float) -> None:
        return None

    monkeypatch.setattr(jobs, "_load_job", load)
    monkeypatch.setattr(jobs, "optional_user", caller, raising=False)
    monkeypatch.setattr(jobs.asyncio, "sleep", no_wait)
    monkeypatch.setattr(
        jobs, "_job_detail", lambda _job: SimpleNamespace(model_dump=lambda mode: {"id": "x"})
    )


async def _open(user: Any = None) -> Any:
    return await jobs.job_events(
        uuid.uuid4(), _request(), _Session(), user or SimpleNamespace(id=1)
    )


async def test_a_hidden_job_is_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    _access(monkeypatch, 0)
    with pytest.raises(NotFoundError):
        await _open()


async def test_the_stream_stops_when_access_is_lost(monkeypatch: pytest.MonkeyPatch) -> None:
    _access(monkeypatch, 2)
    events = [chunk async for chunk in (await _open()).body_iterator]
    assert [event.split("\n")[0] for event in events] == ["event: job", "event: error"]


async def test_the_stream_stops_when_the_session_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    _access(monkeypatch, 5, signed_in=False)
    events = [chunk async for chunk in (await _open()).body_iterator]
    assert [event.split("\n")[0] for event in events] == ["event: error"]


@pytest.mark.parametrize("name", ["nginx.conf", "xenoproxy-host.conf"])
def test_no_location_drops_the_security_headers(name: str) -> None:
    """One add_header in a location cancels every header inherited from the server."""
    text = (ROOT / "deploy" / "nginx" / name).read_text(encoding="utf-8")
    text = re.sub(r"#.*", "", text)
    for block in re.findall(r"location [^{]+\{([^{}]*)\}", text):
        if "add_header" in block:
            assert "Content-Security-Policy" in block, block
