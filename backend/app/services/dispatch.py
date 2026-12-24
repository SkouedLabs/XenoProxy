"""Handing work to the worker, and what becomes of that work when the queue is down.

A row is committed before its task is queued, because the worker reads it in its own
session. When the queue then refuses the task nothing will ever run it, so the row is
closed here instead of staying PENDING for ever.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.errors import DEPENDENCY_ERRORS, ServiceUnavailableError
from app.core.logging import get_logger
from app.models.capture import Capture, CaptureStatus
from app.models.investigation import InvestigationFlowRun, InvestigationScan
from app.models.job import Job, JobStatus, ReportStatus
from app.services import investigation_flows, investigations

logger = get_logger(__name__)

NOT_QUEUED = "The task queue was unreachable, so this never ran. Submit it again."


async def enqueue(queue: Any, name: str, *args: Any, **options: Any) -> None:
    try:
        await queue.enqueue_job(name, *args, **options)
    except DEPENDENCY_ERRORS as exc:
        logger.error("enqueue_failed", task=name, error=exc.__class__.__name__)
        raise ServiceUnavailableError(
            "The task queue is unreachable, so nothing was started. Retry in a moment."
        ) from exc


async def run_job(session: AsyncSession, queue: Any, job_id: uuid.UUID) -> None:
    try:
        await enqueue(queue, "run_job", str(job_id))
    except ServiceUnavailableError:
        await _close_jobs(session, [job_id])
        await session.commit()
        raise


async def run_capture(session: AsyncSession, queue: Any, capture: Capture) -> None:
    try:
        await enqueue(queue, "capture_url", str(capture.id))
    except ServiceUnavailableError:
        capture.status = CaptureStatus.FAILED
        capture.error = NOT_QUEUED
        capture.finished_at = datetime.now(UTC)
        await session.commit()
        raise


async def run_scans(
    session: AsyncSession,
    queue: Any,
    scans: Sequence[InvestigationScan],
    *,
    flow_run: InvestigationFlowRun | None = None,
) -> None:
    """Queue the scans, then the task that advances the flow they belong to."""
    waiting = list(scans)
    try:
        while waiting:
            await enqueue(queue, *investigations.task_of(waiting[0]))
            waiting.pop(0)
        if flow_run is not None:
            await enqueue(
                queue,
                "advance_flow",
                str(flow_run.id),
                _defer_by=investigation_flows.POLL_SECONDS,
            )
    except ServiceUnavailableError:
        for scan in waiting:
            if scan.job_id is None:
                scan.status = JobStatus.FAILED.value
                scan.error = NOT_QUEUED
        await _close_jobs(session, [scan.job_id for scan in waiting if scan.job_id is not None])
        if flow_run is not None:
            flow_run.status = "FAILED"
            flow_run.message = NOT_QUEUED
        await session.commit()
        raise


async def _close_jobs(session: AsyncSession, job_ids: Sequence[uuid.UUID]) -> None:
    if not job_ids:
        return
    jobs = (
        await session.execute(
            select(Job).where(Job.id.in_(job_ids)).options(selectinload(Job.reports))
        )
    ).scalars()
    now = datetime.now(UTC)
    for job in jobs:
        for report in job.reports:
            if report.status is ReportStatus.PENDING:
                report.status = ReportStatus.FAILED
                report.errors = NOT_QUEUED
                report.finished_at = now
        # A retry re-arms one report of a job whose other reports are still valid.
        succeeded = any(report.status is ReportStatus.SUCCESS for report in job.reports)
        job.status = JobStatus.PARTIAL_FAILURE if succeeded else JobStatus.FAILED
        job.finished_at = now
