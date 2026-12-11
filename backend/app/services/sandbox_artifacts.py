"""Files a sandbox produced for an analysis, kept with the job that asked for them.

The analyzer fetches them and hands the bytes back in its result. The orchestrator
keeps each one as a row beside the report, the same way a screenshot is kept, so
the bytes never go through the report's JSON.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.sandbox_artifact import SandboxArtifact, SandboxArtifactKind

MiB = 1024 * 1024

# A full report is large; an IOC list and a screenshot set are not.
MAX_BYTES: dict[str, int] = {
    SandboxArtifactKind.HTML_REPORT: 32 * MiB,
    SandboxArtifactKind.JSON_REPORT: 32 * MiB,
    SandboxArtifactKind.IOC_LIST: 4 * MiB,
    SandboxArtifactKind.SCREENSHOTS: 16 * MiB,
}

KINDS = frozenset(MAX_BYTES)


def within_limit(kind: str, size: int) -> bool:
    """True when a body of `size` bytes is acceptable for this kind of artifact."""
    return kind in KINDS and 0 < size <= MAX_BYTES[kind]


def record_for_report(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    report_id: uuid.UUID,
    artifact: dict[str, Any],
) -> SandboxArtifact | None:
    """Keep one artifact a plugin returned. Refused when the kind or size is out of bounds."""
    kind = str(artifact.get("kind") or "")
    content = artifact.get("content")
    if not isinstance(content, bytes) or not within_limit(kind, len(content)):
        return None
    row = SandboxArtifact(
        job_id=job_id,
        report_id=report_id,
        kind=kind,
        name=str(artifact.get("name") or kind)[:255],
        content_type=str(artifact.get("content_type") or "application/octet-stream")[:128],
        size=len(content),
        sha256=hashlib.sha256(content).hexdigest(),
        content=content,
    )
    session.add(row)
    return row


def view(row: SandboxArtifact) -> dict[str, Any]:
    """Metadata only. The content is read through its own route."""
    return {
        "id": str(row.id),
        "report_id": str(row.report_id),
        "kind": row.kind,
        "name": row.name,
        "content_type": row.content_type,
        "size": row.size,
        "sha256": row.sha256,
        "created_at": row.created_at,
        "download_url": f"/api/v1/jobs/{row.job_id}/artifacts/{row.id}",
    }
