"""Tamper-evident audit trail.

Every row carries a keyed hash of its own columns and of the previous row, and
`audit_head` holds a signed copy of the last link. Rewriting a row, removing one
from the middle or cutting the end off is therefore detected by `verify_chain`,
and someone who can only write to the database cannot forge a valid row.

What the database alone cannot show is a copy of both tables put back as they
were earlier: each entry is also written to the logs with its sequence and hash,
which is the reference to compare with once the logs are kept elsewhere.
"""

from __future__ import annotations

import hmac
import json
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import audit_digest
from app.core.logging import get_logger, request_id_var, user_agent_var
from app.models.audit import AuditEvent, AuditHead

logger = get_logger(__name__)

LEGACY_VERSION = 1
KEYED_VERSION = 2
_BATCH = 1000
_PENDING = "audit_unsuccessful"
# Written as the previous hash when the head was tampered with: no row can have
# this hash, so the break stays visible whatever is written afterwards.
_BROKEN_LINK = "0" * 64


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _identity(row: AuditEvent) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "action": row.action,
        "actor": row.actor,
        "actor_id": str(row.actor_id) if row.actor_id else None,
        "outcome": row.outcome,
        "target": row.target,
        "ip_address": row.ip_address,
        "details": row.details or {},
    }


def legacy_hash(row: AuditEvent, previous_hash: str) -> str:
    """The unkeyed hash of the entries written before the chain had a key."""
    return sha256(f"{previous_hash}|{_canonical(_identity(row))}".encode()).hexdigest()


def _keyed_hash(row: AuditEvent, previous_hash: str) -> str:
    payload = _identity(row) | {
        "occurred_at": row.occurred_at.astimezone(UTC).isoformat(),
        "user_agent": row.user_agent,
        "request_id": row.request_id,
    }
    return audit_digest(f"{previous_hash}|{_canonical(payload)}")


def _head_mac(seq: int, entry_hash: str) -> str:
    return audit_digest(f"head|{seq}|{entry_hash}")


def _head_is_authentic(head: AuditHead) -> bool:
    if head.seq is None or not head.entry_hash or not head.mac:
        return False
    return hmac.compare_digest(head.mac, _head_mac(head.seq, head.entry_hash))


async def _locked_head(session: AsyncSession) -> AuditHead | None:
    """Read the head and hold it until the transaction ends."""
    return (
        await session.execute(
            select(AuditHead)
            .where(AuditHead.id == 1)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def _append(session: AsyncSession, values: dict[str, Any]) -> AuditEvent:
    # The lock is what keeps two concurrent requests from chaining to the same row.
    head = await _locked_head(session)
    if head is not None and _head_is_authentic(head):
        previous_hash = head.entry_hash or ""
    else:
        last = (
            await session.execute(
                select(AuditEvent)
                .order_by(AuditEvent.seq.desc())
                .limit(1)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        previous_hash = last.entry_hash if last else ""
        unused = head is not None and head.seq is None
        if not unused or (last is not None and last.hash_version != LEGACY_VERSION):
            logger.error("audit_head_tampered", last_seq=last.seq if last else None)
            previous_hash = _BROKEN_LINK

    event = AuditEvent(**values, hash_version=KEYED_VERSION, previous_hash=previous_hash)
    event.entry_hash = _keyed_hash(event, previous_hash)
    session.add(event)
    await session.flush()

    if head is None:
        head = AuditHead(id=1)
        session.add(head)
    head.seq = event.seq
    head.entry_hash = event.entry_hash
    head.mac = _head_mac(event.seq, event.entry_hash)
    await session.flush()
    logger.info(
        "audit",
        action=event.action,
        audit_actor=event.actor,
        outcome=event.outcome,
        target=event.target,
        seq=event.seq,
        entry_hash=event.entry_hash,
    )
    return event


async def record(
    session: AsyncSession,
    *,
    action: str,
    actor: str = "system",
    actor_id: uuid.UUID | None = None,
    outcome: str = "success",
    target: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append one audit event, chained to the previous one."""
    agent = user_agent or user_agent_var.get()
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "occurred_at": datetime.now(UTC),
        "action": action,
        "actor": actor[:128],
        "actor_id": actor_id,
        "outcome": outcome,
        "target": target[:256] if target else None,
        "ip_address": ip_address,
        "user_agent": agent[:512] if agent else None,
        "request_id": request_id_var.get(),
        # As the database will give them back, so that the hash can be recomputed.
        "details": json.loads(json.dumps(details or {}, default=str)),
    }
    if outcome != "success":
        session.info.setdefault(_PENDING, []).append(values)
    return await _append(session, values)


async def keep_unsuccessful(session: AsyncSession) -> None:
    """Write again the refusals and failures that a rollback has just removed.

    A refused action raises, which rolls the request back; the entry that says it
    was refused is the one thing that must stay.
    """
    pending: list[dict[str, Any]] = session.info.pop(_PENDING, [])
    kept = False
    for values in pending:
        stored = (
            await session.execute(select(AuditEvent).where(AuditEvent.id == values["id"]))
        ).scalar_one_or_none()
        if stored is None:
            await _append(session, values)
            kept = True
    if kept:
        await session.commit()


class _ChainCheck:
    """Walk the rows in order and stop at the first one that does not fit."""

    def __init__(self) -> None:
        self.checked = 0
        self.forks = 0
        self.broken_at: int | None = None
        self.reason: str | None = None
        self.last_seq = 0
        self.last_hash = ""
        self._legacy_hashes = {""}
        self._keyed = False

    def _fail(self, seq: int | None, reason: str) -> None:
        self.broken_at, self.reason = seq, reason

    def feed(self, rows: Iterable[AuditEvent]) -> None:
        for row in rows:
            if self.reason:
                return
            self.checked += 1
            if row.hash_version == LEGACY_VERSION:
                self._legacy(row)
            else:
                self._keyed = True
                if row.previous_hash != self.last_hash:
                    self._fail(row.seq, "an entry before this one was removed or replaced")
                elif not hmac.compare_digest(row.entry_hash, _keyed_hash(row, row.previous_hash)):
                    self._fail(row.seq, "this entry was changed")
            self.last_seq, self.last_hash = row.seq, row.entry_hash

    def _legacy(self, row: AuditEvent) -> None:
        if self._keyed:
            self._fail(row.seq, "an entry without a key follows keyed entries")
        elif row.entry_hash != legacy_hash(row, row.previous_hash):
            self._fail(row.seq, "this entry was changed")
        elif row.previous_hash not in self._legacy_hashes:
            self._fail(row.seq, "an entry before this one was removed or replaced")
        elif row.previous_hash != self.last_hash:
            # Writers were not serialised then: two could follow the same entry.
            self.forks += 1
        self._legacy_hashes.add(row.entry_hash)

    def finish(self, head: AuditHead | None) -> dict[str, Any]:
        if not self.reason:
            unused = head is not None and head.seq is None and not self._keyed
            if head is None or not (unused or _head_is_authentic(head)):
                self._fail(self.last_seq, "the record of the last entry was changed")
            elif not unused and (head.seq, head.entry_hash) != (self.last_seq, self.last_hash):
                self._fail(self.last_seq, "the last entries were removed or added by hand")
        return {
            "valid": self.reason is None,
            "checked": self.checked,
            "broken_at_seq": self.broken_at,
            "reason": self.reason,
            "forks": self.forks,
        }


async def verify_chain(session: AsyncSession) -> dict[str, Any]:
    """Recompute the whole chain and report the first broken link, if any."""
    check = _ChainCheck()

    async def batch() -> list[AuditEvent]:
        rows = await session.execute(
            select(AuditEvent)
            .where(AuditEvent.seq > check.last_seq)
            .order_by(AuditEvent.seq.asc())
            .limit(_BATCH)
            .execution_options(populate_existing=True)
        )
        return list(rows.scalars())

    while not check.reason and (rows := await batch()):
        check.feed(rows)
    # Writers wait only for the entries added since: the head and the last row
    # have to be read together.
    head = await _locked_head(session)
    while not check.reason and (rows := await batch()):
        check.feed(rows)
    return check.finish(head)
