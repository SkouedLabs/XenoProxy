"""Daily retention and hygiene.

The worker removes what the database keeps too long. The files of dropped
samples are removed by the API, the only service allowed to write to the
uploads volume.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import CursorResult, delete, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.logging import get_logger
from app.models.job import Job
from app.models.sample import Sample
from app.models.user import ApiKey, AuthSource, Role, Session, User
from app.services import app_settings, audit, auth, settings_store, uploads
from app.services.assistant import engine as assistant
from app.services.investigations import TERMINAL

logger = get_logger(__name__)

SessionFactory = async_sessionmaker[AsyncSession]

BATCH = 500
# An expired key stays listed for a while, so its owner sees why it stopped working.
EXPIRED_KEY_GRACE = timedelta(days=30)
# A file is written before the job that refers to it is stored.
UNREFERENCED_FILE_GRACE_SECONDS = 3600
SWEEP_FIRST_DELAY_SECONDS = 60
SWEEP_INTERVAL_SECONDS = 24 * 3600
_STORED_NAME = re.compile(r"[0-9a-f]{64}(\.partial)?")


async def purge_jobs(session: AsyncSession) -> int:
    """Delete finished jobs past their retention, then the samples nothing uses."""
    days = int(await settings_store.get(session, "job_retention_days"))
    if days <= 0:
        return 0
    cutoff = datetime.now(UTC) - timedelta(days=days)
    removed = 0
    while True:
        ids = (
            (
                await session.execute(
                    select(Job.id)
                    .where(
                        Job.status.in_(TERMINAL),
                        func.coalesce(Job.finished_at, Job.created_at) < cutoff,
                    )
                    .limit(BATCH)
                )
            )
            .scalars()
            .all()
        )
        if not ids:
            break
        await session.execute(delete(Job).where(Job.id.in_(ids)))
        removed += len(ids)
    samples = await _delete(
        session,
        delete(Sample).where(
            Sample.last_submitted_at < cutoff,
            ~exists().where(Job.sample_id == Sample.id),
        ),
    )
    if removed or samples:
        await audit.record(
            session,
            action="retention.jobs_purged",
            details={"jobs": removed, "samples": samples, "retention_days": days},
        )
    return removed


async def disable_inactive_accounts(session: AsyncSession) -> int:
    """Disable the accounts nobody used, always leaving an administrator."""
    days = int(await settings_store.get(session, "inactive_account_days"))
    if days <= 0:
        return 0
    cutoff = datetime.now(UTC) - timedelta(days=days)
    used_since = or_(
        exists().where(Session.user_id == User.id, Session.last_seen_at >= cutoff),
        exists().where(ApiKey.user_id == User.id, ApiKey.last_used_at >= cutoff),
    )
    stale = list(
        (
            await session.execute(
                select(User)
                .where(
                    User.is_active.is_(True),
                    # The authenticating proxy owns these sign-ins, which leave no date here.
                    User.auth_source != AuthSource.PROXY,
                    func.coalesce(User.last_login_at, User.created_at) < cutoff,
                    ~used_since,
                )
                # The administrator seen last is the one left when all are stale.
                .order_by(func.coalesce(User.last_login_at, User.created_at))
            )
        ).scalars()
    )
    admins = await session.scalar(
        select(func.count())
        .select_from(User)
        .where(User.role == Role.ADMIN, User.is_active.is_(True))
    )
    remaining = admins or 0
    disabled = 0
    for user in stale:
        if user.role is Role.ADMIN:
            if remaining <= 1:
                logger.warning("inactive_admin_kept", username=user.username)
                continue
            remaining -= 1
        user.is_active = False
        sessions = await auth.revoke_sessions(session, user)
        keys = await auth.revoke_api_keys(session, user)
        await audit.record(
            session,
            action="user.disabled_inactive",
            target=user.username,
            details={
                "inactive_days": days,
                "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
                "sessions_revoked": sessions,
                "api_keys_revoked": keys,
            },
        )
        disabled += 1
    return disabled


async def purge_credentials(session: AsyncSession) -> int:
    """Delete the sessions that can no longer be used, and long-expired API keys."""
    now = datetime.now(UTC)
    sessions = await _delete(
        session, delete(Session).where(or_(Session.expires_at < now, Session.revoked.is_(True)))
    )
    keys = await _delete(session, delete(ApiKey).where(ApiKey.expires_at < now - EXPIRED_KEY_GRACE))
    if sessions or keys:
        await audit.record(
            session,
            action="retention.credentials_purged",
            details={"sessions": sessions, "api_keys": keys},
        )
    return sessions + keys


async def purge_conversations(session: AsyncSession) -> int:
    settings = await app_settings.reload(session, "assistant")
    removed = await assistant.purge_expired(session, settings.retention_days)
    if removed:
        await audit.record(
            session,
            action="retention.conversations_purged",
            details={"conversations": removed, "retention_days": settings.retention_days},
        )
    return removed


STEPS: dict[str, Callable[[AsyncSession], Awaitable[int]]] = {
    "jobs": purge_jobs,
    "inactive_accounts": disable_inactive_accounts,
    "credentials": purge_credentials,
    "conversations": purge_conversations,
}


async def run(session_factory: SessionFactory) -> dict[str, int | None]:
    """Run every step in its own transaction, so one failure does not undo the rest."""
    done: dict[str, int | None] = {}
    for name, step in STEPS.items():
        try:
            async with session_factory() as session:
                done[name] = await step(session)
                await session.commit()
        except Exception:
            logger.exception("housekeeping_step_failed", step=name)
            done[name] = None
    logger.info("housekeeping_done", **done)
    return done


async def _delete(session: AsyncSession, statement: object) -> int:
    result = await session.execute(statement)  # type: ignore[call-overload]
    return result.rowcount if isinstance(result, CursorResult) else 0


# --------------------------------------------------------------------------
# Files of dropped samples, removed by the API
# --------------------------------------------------------------------------


def _old_files(root: Path, before: float) -> list[Path]:
    """Stored samples last written before a moment, and nothing else in the volume."""
    return [
        path
        for path in root.glob("*/*/*")
        if _STORED_NAME.fullmatch(path.name)
        and not path.is_symlink()
        and path.is_file()
        and path.stat().st_mtime < before
    ]


def _unlink(paths: list[Path], before: float) -> int:
    removed = 0
    for path in paths:
        try:
            # Submitted again since it was listed: the new job needs it.
            if path.stat().st_mtime < before:
                path.unlink()
                removed += 1
        except OSError as exc:
            logger.warning("upload_not_removed", sha256=path.name, error=type(exc).__name__)
    return removed


async def _unreferenced(
    session: AsyncSession, root: Path, paths: list[Path]
) -> AsyncIterator[list[Path]]:
    for start in range(0, len(paths), BATCH):
        batch = {str(path.relative_to(root)): path for path in paths[start : start + BATCH]}
        kept = set(
            (await session.execute(select(Job.file_path).where(Job.file_path.in_(batch)))).scalars()
        )
        kept |= set(
            (
                await session.execute(
                    select(Sample.stored_path).where(Sample.stored_path.in_(batch))
                )
            ).scalars()
        )
        yield [path for name, path in batch.items() if name not in kept]


async def sweep_uploads(session_factory: SessionFactory) -> int:
    """Delete the stored files no job and no sample refers to any more."""
    root = uploads.uploads_root()
    before = time.time() - UNREFERENCED_FILE_GRACE_SECONDS
    paths = await asyncio.to_thread(_old_files, root, before)
    removed = 0
    async with session_factory() as session:
        async for batch in _unreferenced(session, root, paths):
            removed += await asyncio.to_thread(_unlink, batch, before)
        if removed:
            await audit.record(session, action="retention.files_purged", details={"files": removed})
            await session.commit()
    logger.info("uploads_swept", removed=removed)
    return removed


async def sweep_uploads_daily(session_factory: SessionFactory) -> None:
    """Background task of the API, cancelled when it stops."""
    await asyncio.sleep(SWEEP_FIRST_DELAY_SECONDS)
    while True:
        try:
            await sweep_uploads(session_factory)
        except Exception:
            logger.exception("uploads_sweep_failed")
        await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
