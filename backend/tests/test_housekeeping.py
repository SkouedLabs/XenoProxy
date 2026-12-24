"""Retention and hygiene: what goes, what stays, and that one failure stops nothing else."""

from __future__ import annotations

import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from app.models.user import Role, User
from app.services import audit, auth, housekeeping, settings_store, uploads
from app.worker import WorkerSettings
from tests.test_credential_changes import _admin, _Session, _user


@pytest.fixture(autouse=True)
def audited(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []

    async def record(_session: Any, **entry: Any) -> None:
        entries.append(entry)

    async def revoked(*_args: Any) -> int:
        return 0

    async def setting(_session: Any, _key: str) -> int:
        return 90

    monkeypatch.setattr(audit, "record", record)
    monkeypatch.setattr(auth, "revoke_sessions", revoked)
    monkeypatch.setattr(auth, "revoke_api_keys", revoked)
    monkeypatch.setattr(settings_store, "get", setting)
    return entries


class _Accounts(_Session):
    """Every stored account is stale; the count is that of the active administrators."""

    async def scalar(self, _statement: Any) -> int:
        return sum(user.role is Role.ADMIN and user.is_active for user in self.of(User))


def _stale(user: User) -> User:
    user.last_login_at = datetime.now(UTC) - timedelta(days=200)
    return user


def test_the_worker_runs_it_every_day() -> None:
    assert [job.name for job in WorkerSettings.cron_jobs] == ["cron:keep_house"]


async def test_an_unused_account_is_disabled_and_audited(audited: list[dict[str, Any]]) -> None:
    analyst, admin = _stale(_user()), _admin()
    disabled = await housekeeping.disable_inactive_accounts(
        _Accounts(analyst, admin)  # type: ignore[arg-type]
    )
    # The stub returns every account as stale: the only administrator stays.
    assert disabled == 1
    assert not analyst.is_active
    assert admin.is_active
    assert audited[0]["action"] == "user.disabled_inactive"


async def test_zero_days_disables_nobody(monkeypatch: pytest.MonkeyPatch) -> None:
    async def off(*_args: Any) -> int:
        return 0

    monkeypatch.setattr(settings_store, "get", off)
    analyst = _stale(_user())
    session: Any = _Accounts(analyst, _admin())
    assert await housekeeping.disable_inactive_accounts(session) == 0
    assert await housekeeping.purge_jobs(session) == 0
    assert analyst.is_active


async def test_one_failed_step_does_not_stop_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Factory:
        def __call__(self) -> _Factory:
            return self

        async def __aenter__(self) -> _Factory:
            return self

        async def __aexit__(self, *_args: Any) -> None:
            return None

        async def commit(self) -> None:
            return None

    async def broken(_session: Any) -> int:
        raise RuntimeError("locked")

    async def fine(_session: Any) -> int:
        return 3

    monkeypatch.setattr(housekeeping, "STEPS", {"first": broken, "second": fine})
    done = await housekeeping.run(_Factory())  # type: ignore[arg-type]
    assert done == {"first": None, "second": 3}


def _stored(root: Path, digest: str, *, age: int) -> Path:
    path = root / digest[:2] / digest[2:4] / digest
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x")
    stamp = time.time() - age
    os.utime(path, (stamp, stamp))
    return path


def test_only_old_stored_samples_are_candidates(tmp_path: Path) -> None:
    old = _stored(tmp_path, "a" * 64, age=7200)
    _stored(tmp_path, "b" * 64, age=10)
    other = tmp_path / "aa" / "aa" / "notes.txt"
    other.write_text("not ours")
    os.utime(other, (0, 0))
    assert housekeeping._old_files(tmp_path, time.time() - 3600) == [old]


def test_a_file_submitted_again_meanwhile_is_kept(tmp_path: Path) -> None:
    path = _stored(tmp_path, "c" * 64, age=7200)
    before = time.time() - 3600
    path.touch()
    assert housekeeping._unlink([path], before) == 0
    assert path.exists()


def test_storing_a_known_sample_makes_it_recent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(uploads, "uploads_root", lambda: tmp_path)
    first = uploads.store(b"payload", filename="a.bin")
    path = tmp_path / first.path
    os.utime(path, (0, 0))
    uploads.store(b"payload", filename="a.bin")
    assert path.stat().st_mtime > time.time() - 60
