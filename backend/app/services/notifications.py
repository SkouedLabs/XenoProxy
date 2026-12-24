"""Tells people that a finished job reached the verdict an administrator set.

Called once per finished job, after everything about it is stored. Nothing here
may fail the job: a mail server that is down is logged, and the analysis stands.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from app.core import http_client
from app.core.config import get_settings
from app.core.logging import get_logger
from app.models.job import Job, JobStatus, Tlp, Verdict
from app.services import app_settings, mailer

logger = get_logger(__name__)

EVENT = "job.finished"
WEBHOOK_TIMEOUT_SECONDS = 20
THROTTLE_WINDOW_SECONDS = 3600
THROTTLE_KEY = "notifications:sent"

SEVERITY = {
    Verdict.CLEAN: 0,
    Verdict.UNKNOWN: 1,
    Verdict.SUSPICIOUS: 2,
    Verdict.MALICIOUS: 3,
}


class Counter(Protocol):
    """The two queue-store commands the hourly limit needs."""

    async def incr(self, name: str) -> int: ...

    async def expire(self, name: str, time: int) -> Any: ...


def reaches_floor(verdict: Verdict, floor: str) -> bool:
    return SEVERITY[verdict] >= SEVERITY[Verdict(floor)]


def build_payload(job: Job) -> dict[str, Any]:
    """What a receiver learns. A TLP:RED observable never leaves the instance."""
    public_url = get_settings().public_url.rstrip("/")
    return {
        "event": EVENT,
        "job_id": str(job.id),
        "status": job.status.value,
        "verdict": job.verdict.value,
        "tlp": job.tlp.value,
        "observable": None if job.tlp is Tlp.RED else job.observable_value,
        "observable_type": job.observable_type.value,
        "requested_by": job.requested_by_name,
        "finished_at": (job.finished_at or datetime.now(UTC)).isoformat(),
        "url": f"{public_url}/jobs/{job.id}" if public_url else None,
    }


def _mail(payload: dict[str, Any]) -> tuple[str, str]:
    observable = payload["observable"] or "an observable withheld by its TLP:RED level"
    subject = f"[XenoProxy] {payload['verdict'].capitalize()}: {observable}"
    lines = [
        f"A scan finished with the verdict {payload['verdict']}.",
        "",
        f"Observable: {observable} ({payload['observable_type']})",
        f"TLP: {payload['tlp']}",
        f"Requested by: {payload['requested_by'] or 'unknown'}",
        f"Finished: {payload['finished_at']}",
        f"Job: {payload['url'] or payload['job_id']}",
        "",
        "Recipients and the lowest verdict are set in Admin, Settings, Notifications.",
    ]
    return subject, "\n".join(lines) + "\n"


async def _within_limit(store: Counter | None, limit: int) -> bool:
    if store is None:
        return True
    count = await store.incr(THROTTLE_KEY)
    if count == 1:
        await store.expire(THROTTLE_KEY, THROTTLE_WINDOW_SECONDS)
    return count <= limit


async def _post_webhook(settings: Any, payload: dict[str, Any], job_id: uuid.UUID) -> None:
    from app.plugins.webhook import post_signed

    result = await post_signed(
        settings.webhook_url,
        payload,
        timeout=WEBHOOK_TIMEOUT_SECONDS,
        allow_private=True,
        signing_key=settings.webhook_signing_key or None,
    )
    if not result.ok:
        logger.warning(
            "notification_failed",
            channel="webhook",
            job_id=str(job_id),
            status_code=result.status_code,
        )


async def _send_mail(session: AsyncSession, settings: Any, payload: dict[str, Any]) -> None:
    smtp = await app_settings.load(session, "smtp")
    network = await app_settings.load(session, "network")
    subject, body = _mail(payload)
    await mailer.send(
        smtp, settings.recipients, subject, body, ca_bundle=http_client.trusted_authorities(network)
    )


async def job_finished(session: AsyncSession, job: Job, *, store: Counter | None) -> None:
    """Send what the settings ask for. Never raises."""
    job_id = job.id
    try:
        settings = await app_settings.reload(session, "notifications")
        if not (settings.enabled and settings.configured) or job.status is JobStatus.KILLED:
            return
        if not reaches_floor(job.verdict, settings.minimum_verdict):
            return
        if not await _within_limit(store, settings.max_per_hour):
            logger.warning("notification_throttled", job_id=str(job_id))
            return
        payload = build_payload(job)
    except Exception:
        logger.exception("notification_failed", channel="all", job_id=str(job_id))
        return

    # One channel being down does not silence the other.
    if settings.webhook_enabled and settings.webhook_url:
        try:
            await _post_webhook(settings, payload, job_id)
        except Exception as exc:
            logger.warning(
                "notification_failed",
                channel="webhook",
                job_id=str(job_id),
                error=type(exc).__name__,
            )
    if settings.email_enabled and settings.recipients:
        try:
            await _send_mail(session, settings, payload)
        except Exception as exc:
            logger.warning(
                "notification_failed",
                channel="email",
                job_id=str(job_id),
                error=type(exc).__name__,
            )
