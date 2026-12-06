"""Public submission: an observable sent without an account.

Off until an administrator turns it on in Settings, Security. The route ignores
every selection a client could send and always runs the "Public submission"
playbook at TLP:CLEAR, so an anonymous caller cannot choose internal sources,
connectors (which publish outside the instance) or pivots. Jobs are stored with
the PUBLIC origin, so signed-in users can filter them in the history.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Request, status
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.api.deps import DbSession, client_ip
from app.core.errors import ForbiddenError, NotFoundError, ValidationFailedError
from app.core.networks import address_allowed
from app.core.rate_limit import (
    PUBLIC_SUBMISSION_LIMIT,
    PUBLIC_SUBMISSION_PATH,
    PUBLIC_SUBMISSION_WINDOW,
    limiter,
)
from app.models.job import Job, JobOrigin, PluginKind, Tlp
from app.schemas.legal import Banner, LegalBanners
from app.schemas.public import (
    PublicQuotaOut,
    PublicSourceOut,
    PublicSubmissionIn,
    PublicSubmissionOut,
)
from app.services import app_settings, audit, orchestrator, settings_store

router = APIRouter(prefix="/public", tags=["public"])

PUBLIC_PLAYBOOK = "Public submission"


async def _require_enabled(session: DbSession, request: Request) -> None:
    if not await settings_store.get(session, "public_submission"):
        # Reported as missing, so a disabled deployment does not advertise the route.
        raise NotFoundError("The public submission service is not enabled.")
    allowed = str(await settings_store.get(session, "public_allowed_networks") or "")
    if not address_allowed(allowed, client_ip(request)):
        raise ForbiddenError("Public submission is not open to your address.")


def _public_view(job: Job) -> PublicSubmissionOut:
    return PublicSubmissionOut(
        id=job.id,
        value=job.observable_value,
        type=job.observable_type.value,
        status=job.status.value,
        verdict=job.verdict.value,
        created_at=job.created_at,
        finished_at=job.finished_at,
        sources=[
            PublicSourceOut(
                name=report.plugin_name,
                status=report.status.value,
                verdict=str((report.summary_data or {}).get("verdict") or "unknown"),
            )
            for report in job.reports
            if report.plugin_type is PluginKind.ANALYZER
        ],
    )


@router.get(
    "/quota",
    response_model=PublicQuotaOut,
    summary="Submissions left for this caller in the current window",
)
async def quota(request: Request, session: DbSession) -> PublicQuotaOut:
    """Reads the counter without spending it, so polling the page costs nothing."""
    await _require_enabled(session, request)
    remaining, reset = limiter.peek(
        (PUBLIC_SUBMISSION_PATH, client_ip(request) or "unknown"),
        PUBLIC_SUBMISSION_LIMIT,
        PUBLIC_SUBMISSION_WINDOW,
    )
    return PublicQuotaOut(
        limit=PUBLIC_SUBMISSION_LIMIT,
        remaining=remaining,
        window_seconds=PUBLIC_SUBMISSION_WINDOW,
        reset_seconds=reset,
    )


@router.post(
    "/submissions",
    response_model=PublicSubmissionOut,
    status_code=status.HTTP_201_CREATED,
    summary="Submit an observable without an account",
)
async def submit(
    payload: PublicSubmissionIn, request: Request, session: DbSession
) -> PublicSubmissionOut:
    await _require_enabled(session, request)
    job_request = await orchestrator.resolve_selection(
        session,
        raw_observable=payload.value,
        analyzers=None,
        connectors=None,
        pivots=None,
        plugins=None,
        playbook_name=PUBLIC_PLAYBOOK,
        tags=[],
        tlp=Tlp.CLEAR,
        scan_mode=None,
        scan_check_minutes=None,
        runtime_configuration=None,
    )
    if job_request.observable.is_private:
        raise ValidationFailedError("Private addresses cannot be submitted publicly.")

    job = await orchestrator.create_job(
        session,
        job_request,
        requested_by=None,
        requested_by_name="public",
        origin=JobOrigin.PUBLIC,
    )
    job.submitter_ip = client_ip(request)
    job.submitter_user_agent = (request.headers.get("user-agent") or "")[:512] or None
    await audit.record(
        session,
        action="job.create_public",
        actor="public",
        target=str(job.id),
        ip_address=client_ip(request),
        details={
            "observable_type": job.observable_type.value,
            "analyzers": job_request.selection.analyzers,
        },
    )
    await session.commit()

    await request.app.state.queue.enqueue_job("run_job", str(job.id))
    await session.refresh(job, ["reports"])
    return _public_view(job)


@router.get(
    "/submissions/{job_id}",
    response_model=PublicSubmissionOut,
    summary="Read the result of a public submission",
)
async def read_submission(
    job_id: uuid.UUID, request: Request, session: DbSession
) -> PublicSubmissionOut:
    """The identifier returned by the submission is the only key: it is a random UUID."""
    await _require_enabled(session, request)
    job = (
        await session.execute(
            select(Job)
            .where(Job.id == job_id, Job.origin == JobOrigin.PUBLIC)
            .options(selectinload(Job.reports))
        )
    ).scalar_one_or_none()
    if job is None:
        raise NotFoundError("The submission does not exist.")
    return _public_view(job)


@router.get(
    "/legal/banners",
    response_model=LegalBanners,
    summary="The legal banners of the scan pages, readable without a session",
)
async def legal_banners(session: DbSession) -> LegalBanners:
    """Only the text an administrator wrote for display, so no secret and no account is involved."""
    settings = await app_settings.load(session, "legal")

    def banner(enabled: bool, tone: str, title: str, body: str) -> Banner:
        if not enabled:
            return Banner(enabled=False, tone="info", title="", body="")
        return Banner(enabled=True, tone=tone, title=title, body=body)  # type: ignore[arg-type]

    return LegalBanners(
        scan_banner=banner(
            settings.scan_banner_enabled,
            settings.scan_banner_tone,
            settings.scan_banner_title,
            settings.scan_banner_body,
        ),
        public_banner=banner(
            settings.public_banner_enabled,
            settings.public_banner_tone,
            settings.public_banner_title,
            settings.public_banner_body,
        ),
    )
