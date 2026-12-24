"""The download of one's own data: complete, owned, and free of secrets."""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.api.v1 import auth as auth_routes
from app.services import audit, personal_data
from tests.test_credential_changes import _user
from tests.test_own_sessions import _request


class _Empty:
    def __init__(self) -> None:
        self.statements: list[str] = []

    async def execute(self, statement: Any) -> _Empty:
        self.statements.append(str(statement))
        return self

    def mappings(self) -> _Empty:
        return self

    def all(self) -> list[Any]:
        return [{"created_at": None}] * (personal_data.MAX_ROWS + 1)


async def test_the_file_holds_the_account_and_no_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    entries: list[dict[str, Any]] = []

    async def record(_session: Any, **entry: Any) -> None:
        entries.append(entry)

    monkeypatch.setattr(audit, "record", record)
    user, session = _user(), _Empty()
    answer = await auth_routes.export_my_data(_request(), session, user)  # type: ignore[arg-type]
    body = json.loads(bytes(answer.body))
    assert body["account"]["username"] == "alice"
    assert user.password_hash not in bytes(answer.body).decode()
    assert "attachment" in answer.headers["content-disposition"]
    assert answer.headers["cache-control"] == "no-store"
    assert entries[0]["action"] == "user.data_export"
    assert set(body["truncated"]) == set(personal_data.SECTIONS)
    assert len(body["jobs"]) == personal_data.MAX_ROWS


async def test_every_section_is_limited_to_its_owner() -> None:
    session = _Empty()
    await personal_data.export(session, _user())  # type: ignore[arg-type]
    assert len(session.statements) == len(personal_data.SECTIONS)
    assert all("WHERE" in statement for statement in session.statements)


def test_no_exported_column_is_a_secret() -> None:
    names = {c.key for _, columns in personal_data.SECTIONS.values() for c in columns}
    names |= set(personal_data.PROFILE)
    assert not [n for n in names if "hash" in n or "secret" in n or "token" in n]
