"""The audit trail: what the chain detects, and what survives a refused request."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from app.api import deps
from app.core.errors import UnauthorizedError
from app.core.logging import user_agent_var
from app.models.audit import AuditEvent, AuditHead
from app.services import audit


class _Result:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = rows

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalars(self) -> list[Any]:
        return self._rows


class _Database:
    """The two audit tables, with the queries the service runs against them."""

    def __init__(self) -> None:
        self.rows: list[AuditEvent] = []
        self.head: AuditHead | None = AuditHead(id=1, seq=None, entry_hash=None, mac=None)
        self.pending: list[Any] = []
        self.info: dict[str, Any] = {}
        self.locks = 0

    async def execute(self, statement: Any) -> _Result:
        if statement.column_descriptions[0]["entity"] is AuditHead:
            self.locks += statement._for_update_arg is not None
            return _Result([self.head] if self.head else [])
        values = statement.compile().params
        rows = sorted(self.rows, key=lambda row: row.seq)
        if "id_1" in values:
            return _Result([row for row in rows if row.id == values["id_1"]])
        if "seq_1" in values:
            after = [row for row in rows if row.seq > values["seq_1"]]
            return _Result(after[: values["param_1"]])
        return _Result(rows[-1:])

    def add(self, row: Any) -> None:
        self.pending.append(row)

    async def flush(self) -> None:
        for row in self.pending:
            if isinstance(row, AuditHead):
                self.head = row
            else:
                row.seq = max((known.seq for known in self.rows), default=0) + 1
                self.rows.append(row)
        self.pending = []

    async def commit(self) -> None:
        await self.flush()


@pytest.fixture
def database() -> _Database:
    return _Database()


async def _write(database: _Database, count: int) -> None:
    for number in range(count):
        await audit.record(database, action="job.create", actor="alice", target=str(number))  # type: ignore[arg-type]


async def _verify(database: _Database) -> dict[str, Any]:
    return await audit.verify_chain(database)  # type: ignore[arg-type]


def _legacy_row(seq: int, previous_hash: str) -> AuditEvent:
    row = AuditEvent(
        seq=seq,
        id=uuid.uuid4(),
        occurred_at=datetime.now(UTC),
        action="auth.login",
        outcome="success",
        actor="alice",
        actor_id=None,
        target=None,
        ip_address=None,
        user_agent=None,
        request_id="-",
        details={},
        previous_hash=previous_hash,
        hash_version=1,
    )
    row.entry_hash = audit.legacy_hash(row, previous_hash)
    return row


async def test_an_untouched_chain_verifies_to_its_last_entry(database: _Database) -> None:
    await _write(database, 2500)
    result = await _verify(database)
    assert result["valid"] is True
    assert result["checked"] == 2500


async def test_an_entry_beyond_the_first_batches_is_checked(database: _Database) -> None:
    await _write(database, 5200)
    database.rows[5100].actor = "mallory"
    result = await _verify(database)
    assert (result["valid"], result["broken_at_seq"]) == (False, 5101)


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("actor", "mallory"),
        ("occurred_at", datetime.now(UTC) - timedelta(days=9)),
        ("user_agent", "curl/8"),
        ("request_id", "forged"),
        ("details", {"tools": ["none"]}),
    ],
)
async def test_every_column_is_covered(database: _Database, column: str, value: Any) -> None:
    await _write(database, 10)
    setattr(database.rows[4], column, value)
    result = await _verify(database)
    assert (result["valid"], result["broken_at_seq"]) == (False, 5)


async def test_a_removed_row_is_detected_wherever_it_was(database: _Database) -> None:
    await _write(database, 10)
    rows = list(database.rows)
    database.rows = rows[:4] + rows[5:]
    assert (await _verify(database))["valid"] is False
    database.rows = rows[:-2]
    assert (await _verify(database))["valid"] is False


async def test_writing_after_a_removal_does_not_hide_it(database: _Database) -> None:
    await _write(database, 10)
    database.rows = database.rows[:-2]
    await _write(database, 3)
    assert (await _verify(database))["valid"] is False


async def test_a_chain_rebuilt_without_the_key_is_refused(database: _Database) -> None:
    """Someone who can only write to the database cannot produce a valid entry."""
    await _write(database, 3)
    last = database.rows[-1]
    forged = _legacy_row(4, last.entry_hash)
    database.rows.append(forged)
    assert database.head is not None
    database.head.seq, database.head.entry_hash = 4, forged.entry_hash
    assert (await _verify(database))["valid"] is False


@pytest.mark.parametrize("reset", ["row", "values"])
async def test_a_reset_head_does_not_restart_the_chain(database: _Database, reset: str) -> None:
    await _write(database, 5)
    database.rows = database.rows[:-1]
    if reset == "row":
        database.head = None
    else:
        database.head = AuditHead(id=1, seq=None, entry_hash=None, mac=None)
    await _write(database, 1)
    assert (await _verify(database))["valid"] is False


async def test_writers_take_the_head_lock(database: _Database) -> None:
    """Two requests that read the same last entry would fork the chain."""
    await _write(database, 1)
    assert database.locks == 1


async def test_entries_from_before_the_key_still_verify(database: _Database) -> None:
    first = _legacy_row(1, "")
    second = _legacy_row(2, first.entry_hash)
    # Two requests that read the same last entry before writers were serialised.
    fork = _legacy_row(3, first.entry_hash)
    database.rows = [first, second, fork]
    await _write(database, 2)
    result = await _verify(database)
    assert result["valid"] is True
    assert result["forks"] == 1
    second.actor = "mallory"
    assert (await _verify(database))["broken_at_seq"] == 2


async def test_the_user_agent_comes_from_the_request(database: _Database) -> None:
    token = user_agent_var.set("Mozilla/5.0")
    try:
        await _write(database, 1)
    finally:
        user_agent_var.reset(token)
    assert database.rows[0].user_agent == "Mozilla/5.0"


async def test_a_refused_action_stays_in_the_trail(database: _Database) -> None:
    """The refusal rolls the request back; its audit entry must not go with it."""

    class _Session(_Database):
        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *_: object) -> None:
            return None

        async def rollback(self) -> None:
            self.rows, self.pending = [], []
            self.head = AuditHead(id=1, seq=None, entry_hash=None, mac=None)

    session = _Session()
    app = SimpleNamespace(state=SimpleNamespace(session_factory=lambda: session))
    generator = deps.get_db(SimpleNamespace(app=app))  # type: ignore[arg-type]
    await anext(generator)
    await audit.record(session, action="user.create", actor="alice")  # type: ignore[arg-type]
    await audit.record(session, action="auth.login", actor="bob", outcome="failure")  # type: ignore[arg-type]
    with pytest.raises(UnauthorizedError):
        await generator.athrow(UnauthorizedError("Invalid credentials"))
    assert [(row.action, row.outcome) for row in session.rows] == [("auth.login", "failure")]
    assert (await _verify(session))["valid"] is True
