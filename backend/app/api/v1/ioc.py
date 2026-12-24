"""Indicators of compromise compiled from stored jobs (alpha).

Three ways to read the same set, all authenticated like every other read, and all limited to
the jobs the caller may see and to TLP CLEAR, GREEN and AMBER:

- `GET /iocs`: JSON, filterable and paged, for tools such as RefExposer.
- `GET /iocs/stix`: a STIX 2.1 bundle, to import by hand or fetch on a schedule.
- `/taxii2/...`: a minimal TAXII 2.1 server with one read-only collection, which OpenCTI and
  other platforms can poll.

Nothing is stored: the set is derived from the reports when it is requested.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from sqlalchemy.orm import selectinload

from app.api.deps import DbSession, require
from app.api.v1.jobs import _load_job, _visible_jobs
from app.core.errors import NotFoundError, ValidationFailedError
from app.core.logging import get_logger
from app.models.job import Job, Verdict
from app.models.user import User
from app.services import app_settings, blocklist, ioc, ioc_stix

logger = get_logger(__name__)


class StixResponse(JSONResponse):
    media_type = ioc_stix.STIX_MEDIA_TYPE


class TaxiiResponse(JSONResponse):
    media_type = ioc_stix.TAXII_MEDIA_TYPE


router = APIRouter(tags=["iocs"])

Exporter = Annotated[User, Depends(require("jobs:export"))]
Reader = Annotated[User, Depends(require("jobs:read"))]

IocType = Literal["ip", "domain", "url", "hash"]
MinVerdict = Literal["malicious", "suspicious"]

TAXII_ROOT = "xenoproxy"
COLLECTION_ID = str(uuid.uuid5(ioc_stix.NAMESPACE, "collection:indicators"))
_TAXII_PAGE = 500


class Filters:
    """The query parameters every read of the set shares."""

    def __init__(
        self,
        days: int = Query(30, ge=1, le=365, description="Look-back window in days."),
        type: Annotated[list[IocType] | None, Query(description="Keep only these types.")] = None,
        min_verdict: MinVerdict = "suspicious",
        min_score: int = Query(
            ioc.DEFAULT_MIN_SCORE,
            ge=0,
            le=100,
            description="Xeno-Score from which an observable without a verdict is an IOC.",
        ),
        include_score: bool = Query(True, description="Add IOCs derived from the Xeno-Score."),
        include_related: bool = Query(
            True, description="Add IPs and domains reported by analyzers."
        ),
    ) -> None:
        self.days = days
        self.kinds = frozenset(type) if type else frozenset(ioc.IOC_TYPES)
        self.min_verdict = Verdict(min_verdict)
        self.min_score = min_score
        self.include_score = include_score
        self.include_related = include_related


QueryFilters = Annotated[Filters, Depends()]


async def _compile(
    session: DbSession, user: User, filters: Filters, since: datetime | None = None
) -> list[ioc.Indicator]:
    horizon = datetime.now(UTC) - timedelta(days=filters.days)
    statement = (
        _visible_jobs(user)
        .where(Job.created_at >= horizon, Job.tlp.in_(blocklist.EXPORT_TLPS))
        .order_by(Job.created_at.desc())
        .limit(ioc.MAX_JOBS)
        .options(selectinload(Job.reports))
    )
    jobs = list((await session.execute(statement)).scalars())
    settings = await app_settings.reload(session, "xeno_score")
    found = ioc.collect(
        jobs,
        settings,
        min_verdict=filters.min_verdict,
        kinds=filters.kinds,
        min_score=filters.min_score,
        include_score=filters.include_score,
        include_related=filters.include_related,
    )
    if since is not None:
        found = [item for item in found if item.last_seen and item.last_seen > since]
    return found


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


@router.get("/iocs", response_model=dict, summary="Compiled indicators of compromise (alpha)")
async def list_iocs(
    session: DbSession,
    user: Exporter,
    filters: QueryFilters,
    since: datetime | None = Query(None, description="Only IOCs seen after this instant."),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> JSONResponse:
    found = await _compile(session, user, filters, _aware(since))
    page = found[offset : offset + limit]
    more = offset + limit < len(found)
    logger.info("iocs_listed", total=len(found), returned=len(page))
    counts: dict[str, int] = {}
    for item in found:
        counts[item.kind] = counts.get(item.kind, 0) + 1
    body: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "total": len(found),
        "by_type": counts,
        "offset": offset,
        "limit": limit,
        "next_offset": offset + limit if more else None,
        "items": [item.as_dict() for item in page],
    }
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


@router.get(
    "/iocs/stix",
    response_model=dict,
    response_class=StixResponse,
    summary="STIX 2.1 bundle of the IOCs (alpha)",
)
async def stix_bundle(
    session: DbSession,
    user: Exporter,
    filters: QueryFilters,
    since: datetime | None = Query(None, description="Only IOCs seen after this instant."),
    limit: int = Query(1000, ge=1, le=5000),
) -> JSONResponse:
    found = (await _compile(session, user, filters, _aware(since)))[:limit]
    logger.info("iocs_stix_exported", indicators=len(found))
    return JSONResponse(
        ioc_stix.bundle(ioc_stix.objects(found)),
        media_type=ioc_stix.STIX_MEDIA_TYPE,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/jobs/{job_id}/iocs", response_model=dict, summary="IOCs of one analysis (alpha)")
async def job_iocs(
    job_id: uuid.UUID,
    session: DbSession,
    user: Reader,
    min_score: int = Query(ioc.DEFAULT_MIN_SCORE, ge=0, le=100),
    min_verdict: MinVerdict = "suspicious",
) -> dict[str, Any]:
    job = await _load_job(session, job_id, user)
    withheld = job.tlp not in blocklist.EXPORT_TLPS
    settings = await app_settings.reload(session, "xeno_score")
    found = ioc.collect([job], settings, min_verdict=Verdict(min_verdict), min_score=min_score)
    return {
        "job_id": str(job.id),
        "tlp": job.tlp.value,
        "withheld": withheld,
        "items": [item.as_dict() for item in found],
    }


# --- TAXII 2.1: discovery, API root, one read-only collection -------------------------------


def _taxii(body: dict[str, Any]) -> TaxiiResponse:
    return TaxiiResponse(body)


def _root_url() -> str:
    return f"/api/v1/taxii2/roots/{TAXII_ROOT}/"


def _collection() -> dict[str, Any]:
    return {
        "id": COLLECTION_ID,
        "title": "XenoProxy indicators",
        "description": "Indicators compiled from XenoProxy analyses (TLP CLEAR, GREEN, AMBER).",
        "can_read": True,
        "can_write": False,
        "media_types": [ioc_stix.STIX_MEDIA_TYPE],
    }


@router.get(
    "/taxii2/",
    response_model=dict,
    response_class=TaxiiResponse,
    summary="TAXII 2.1 discovery (alpha)",
)
async def taxii_discovery(_user: Exporter) -> JSONResponse:
    return _taxii(
        {
            "title": "XenoProxy",
            "description": "Read-only TAXII 2.1 view of the compiled indicators.",
            "default": _root_url(),
            "api_roots": [_root_url()],
        }
    )


@router.get(
    "/taxii2/roots/{root}/",
    response_model=dict,
    response_class=TaxiiResponse,
    summary="TAXII 2.1 API root (alpha)",
)
async def taxii_root(root: str, _user: Exporter) -> JSONResponse:
    _check_root(root)
    return _taxii(
        {
            "title": "XenoProxy",
            "versions": [ioc_stix.TAXII_MEDIA_TYPE],
            "max_content_length": 10 * 1024 * 1024,
        }
    )


@router.get(
    "/taxii2/roots/{root}/collections/",
    response_model=dict,
    response_class=TaxiiResponse,
    summary="TAXII 2.1 collections",
)
async def taxii_collections(root: str, _user: Exporter) -> JSONResponse:
    _check_root(root)
    return _taxii({"collections": [_collection()]})


@router.get(
    "/taxii2/roots/{root}/collections/{collection_id}/",
    response_model=dict,
    response_class=TaxiiResponse,
    summary="TAXII 2.1 collection",
)
async def taxii_collection(root: str, collection_id: str, _user: Exporter) -> JSONResponse:
    _check_collection(root, collection_id)
    return _taxii(_collection())


@router.get(
    "/taxii2/roots/{root}/collections/{collection_id}/objects/",
    response_model=dict,
    response_class=TaxiiResponse,
    summary="TAXII 2.1 objects of the collection (alpha)",
)
async def taxii_objects(
    root: str,
    collection_id: str,
    session: DbSession,
    user: Exporter,
    filters: QueryFilters,
    added_after: datetime | None = Query(None),
    limit: int = Query(_TAXII_PAGE, ge=1, le=_TAXII_PAGE),
    next: str | None = Query(None, description="Cursor from the previous page."),
) -> JSONResponse:
    _check_collection(root, collection_id)
    start = 0
    if next:
        if not next.isdigit() or len(next) > 9:
            raise ValidationFailedError("The 'next' cursor is not valid.")
        start = int(next)
    found = await _compile(session, user, filters, _aware(added_after))
    page = found[start : start + limit]
    more = start + limit < len(found)
    body: dict[str, Any] = {"objects": ioc_stix.objects(page, with_identity=start == 0)}
    if not page and start == 0:
        body = {}
    if more:
        body["more"] = True
        body["next"] = str(start + limit)
    return _taxii(body)


def _check_root(root: str) -> None:
    if root != TAXII_ROOT:
        raise NotFoundError("The TAXII API root does not exist.")


def _check_collection(root: str, collection_id: str) -> None:
    _check_root(root)
    if collection_id != COLLECTION_ID:
        raise NotFoundError("The TAXII collection does not exist.")
