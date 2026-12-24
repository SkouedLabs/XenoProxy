"""What the instance holds about one account, for its owner to download."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.models.audit import AuditEvent
from app.models.capture import Capture
from app.models.conversation import Conversation, Message
from app.models.investigation import Investigation
from app.models.job import Job
from app.models.user import ApiKey, Session, User

MAX_ROWS = 10_000

PROFILE = (
    "id",
    "username",
    "email",
    "display_name",
    "role",
    "auth_source",
    "is_active",
    "mfa_enabled",
    "default_playbook",
    "legal_notice_version",
    "legal_notice_accepted_at",
    "created_at",
    "last_login_at",
)

# Named one by one: a column added later, a token hash for instance, stays out
# of the file until someone decides it belongs there.
SECTIONS: dict[str, tuple[InstrumentedAttribute[Any], tuple[InstrumentedAttribute[Any], ...]]] = {
    "sessions": (
        Session.user_id,
        (
            Session.created_at,
            Session.last_seen_at,
            Session.expires_at,
            Session.ip_address,
            Session.user_agent,
            Session.revoked,
        ),
    ),
    "api_keys": (
        ApiKey.user_id,
        (
            ApiKey.created_at,
            ApiKey.name,
            ApiKey.prefix,
            ApiKey.scopes,
            ApiKey.expires_at,
            ApiKey.last_used_at,
            ApiKey.revoked,
        ),
    ),
    "jobs": (
        Job.requested_by_id,
        (
            Job.created_at,
            Job.id,
            Job.observable_type,
            Job.observable_value,
            Job.file_name,
            Job.tlp,
            Job.status,
            Job.verdict,
            Job.tags,
            Job.submitter_ip,
            Job.submitter_user_agent,
        ),
    ),
    "captures": (
        Capture.user_id,
        (Capture.created_at, Capture.id, Capture.url, Capture.title, Capture.tlp, Capture.status),
    ),
    "investigations": (
        Investigation.created_by_id,
        (
            Investigation.created_at,
            Investigation.id,
            Investigation.title,
            Investigation.description,
            Investigation.tlp,
        ),
    ),
    "assistant_messages": (
        Conversation.user_id,
        (
            Message.created_at,
            Message.conversation_id,
            Conversation.title,
            Message.role,
            Message.content,
        ),
    ),
    "audit_events": (
        AuditEvent.actor_id,
        (
            AuditEvent.occurred_at,
            AuditEvent.action,
            AuditEvent.outcome,
            AuditEvent.target,
            AuditEvent.ip_address,
            AuditEvent.user_agent,
        ),
    ),
}


async def export(session: AsyncSession, user: User) -> dict[str, Any]:
    """The account and everything recorded under it, newest first, without a secret."""
    body: dict[str, Any] = {
        "generated_at": datetime.now(UTC),
        "account": {name: getattr(user, name) for name in PROFILE}
        | {"groups": [group.name for group in user.groups]},
        "truncated": [],
    }
    for name, (owner, columns) in SECTIONS.items():
        statement = select(*columns).where(owner == user.id)
        if name == "assistant_messages":
            statement = statement.join(Conversation, Message.conversation_id == Conversation.id)
        rows = (
            (await session.execute(statement.order_by(columns[0].desc()).limit(MAX_ROWS + 1)))
            .mappings()
            .all()
        )
        if len(rows) > MAX_ROWS:
            body["truncated"].append(name)
        body[name] = [dict(row) for row in rows[:MAX_ROWS]]
    return body
