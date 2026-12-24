"""What a team adds to Investigations: declared HTTP enrichers and node kinds."""

from __future__ import annotations

import re
import uuid
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import enrichers
from app.core.crypto import CryptoError, SealedSecret, seal, unseal
from app.core.errors import ConflictError, NotFoundError, ValidationFailedError
from app.core.logging import get_logger
from app.enrichers import template as templates
from app.enrichers.base import Context, check_status
from app.enrichers.template import TemplateSpec
from app.models.investigation import InvestigationKind, InvestigationTemplate
from app.models.job import Tlp
from app.models.user import User

logger = get_logger(__name__)

MAX_TEMPLATES = 200
MAX_KINDS = 100
MAX_PREVIEW = 6000
_COLOUR = re.compile(r"^#[0-9a-f]{6}$")
# Kinds the graph gives a meaning to. A custom one may not redefine them.
BUILT_IN = frozenset({
    "ip", "domain", "url", "hash", "email", "username", "account", "person",
    "organization", "location", "city", "country", "asn", "prefix", "certificate", "issuer",
    "technology", "service", "port", "tracker", "infection", "cve", "phone", "crypto",
    "registrar", "contact", "tag", "note", "generic", "file", "analyzer", "finding",
    "nft_collection", "favicon", "fingerprint",
})  # fmt: skip


# --------------------------------------------------------------------------
# Declared enrichers
# --------------------------------------------------------------------------


def _open(row: InvestigationTemplate) -> dict[str, str]:
    """The template's secrets. One that cannot be opened reads as missing, not as an error."""
    out: dict[str, str] = {}
    for name, stored in (row.secrets or {}).items():
        try:
            out[name] = unseal(SealedSecret(**stored))
        except (CryptoError, TypeError):
            logger.warning("template_secret_unreadable", template=row.name, secret=name)
    return out


def _spec(row: InvestigationTemplate) -> TemplateSpec | None:
    try:
        return TemplateSpec.model_validate(row.spec)
    except ValidationError:
        # Written by an older version whose rules were looser: left out, still editable.
        logger.warning("template_invalid", template=row.name)
        return None


async def list_templates(session: AsyncSession) -> list[InvestigationTemplate]:
    return list(
        (
            await session.execute(
                select(InvestigationTemplate).order_by(InvestigationTemplate.name)
            )
        ).scalars()
    )


async def declared(session: AsyncSession) -> dict[str, enrichers.Enricher]:
    """The enabled templates, as enrichers, by name."""
    out: dict[str, enrichers.Enricher] = {}
    for row in await list_templates(session):
        spec = _spec(row) if row.enabled else None
        if spec is not None:
            item = templates.enricher_of(spec, _open(row))
            out[item.name] = item
    return out


async def find(session: AsyncSession, name: str) -> enrichers.Enricher | None:
    """One enricher, built in or declared."""
    if not name.startswith(templates.PREFIX):
        return enrichers.load().get(name)
    row = (
        await session.execute(
            select(InvestigationTemplate).where(
                InvestigationTemplate.name == name.removeprefix(templates.PREFIX),
                InvestigationTemplate.enabled.is_(True),
            )
        )
    ).scalar_one_or_none()
    spec = _spec(row) if row is not None else None
    return templates.enricher_of(spec, _open(row)) if row is not None and spec else None


def describe(row: InvestigationTemplate) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "name": row.name,
        "enabled": row.enabled,
        "spec": row.spec,
        "secrets_set": sorted(row.secrets or {}),
        "created_by": row.created_by,
        "updated_at": row.updated_at,
    }


async def get_template(session: AsyncSession, template_id: uuid.UUID) -> InvestigationTemplate:
    row = await session.get(InvestigationTemplate, template_id)
    if row is None:
        raise NotFoundError("Template not found.")
    return row


def _same_host(row: InvestigationTemplate, spec: TemplateSpec) -> bool:
    before = _spec(row)
    return (
        before is not None
        and before.host == spec.host
        and before.request.url.split(":", 1)[0] == spec.request.url.split(":", 1)[0]
    )


async def save_template(
    session: AsyncSession,
    user: User,
    row: InvestigationTemplate | None,
    *,
    spec: TemplateSpec,
    enabled: bool,
    secrets: dict[str, str],
) -> InvestigationTemplate:
    """Create or change a template. A secret left out keeps its stored value, unless the
    host changed: a stored key is never sent to an address it was not entered for."""
    clash = (
        await session.execute(
            select(InvestigationTemplate.id).where(InvestigationTemplate.name == spec.name)
        )
    ).scalar_one_or_none()
    if clash is not None and (row is None or clash != row.id):
        raise ConflictError(f"A template named '{spec.name}' already exists.")
    kept: dict[str, Any] = {}
    if row is None:
        if len(await list_templates(session)) >= MAX_TEMPLATES:
            raise ValidationFailedError(f"At most {MAX_TEMPLATES} templates.")
        row = InvestigationTemplate(created_by=user.username)
        session.add(row)
    elif _same_host(row, spec):
        kept = dict(row.secrets or {})
    names = {secret.name for secret in spec.secrets}
    for name, value in secrets.items():
        if name in names and value:
            sealed = seal(value)
            kept[name] = {
                "ciphertext": sealed.ciphertext,
                "wrapped_key": sealed.wrapped_key,
                "key_version": sealed.key_version,
            }
    row.name, row.enabled = spec.name, enabled
    row.spec = spec.model_dump(mode="json")
    row.secrets = {name: value for name, value in kept.items() if name in names}
    await session.flush()
    await session.refresh(row)
    return row


async def try_template(
    spec: TemplateSpec,
    secrets: dict[str, str],
    stored: InvestigationTemplate | None,
    *,
    kind: str,
    value: str,
) -> dict[str, Any]:
    """Run a template once without saving anything: the answer, and what was read in it."""
    if stored is not None and _same_host(stored, spec):
        secrets = {**_open(stored), **{k: v for k, v in secrets.items() if v}}
    out: dict[str, Any] = {"status": None, "preview": "", "results": [], "total": 0, "error": None}
    item = templates.enricher_of(spec, secrets)
    if item.refusal:
        return {**out, "error": item.refusal}

    async def run(ctx: Context) -> None:
        answer = await templates.request(spec, secrets, kind, ctx.value)
        text = answer.text or ""
        for secret in secrets.values():
            text = text.replace(secret, "[secret]") if secret else text
        out.update(status=answer.status_code, preview=text[:MAX_PREVIEW])
        check_status(spec.request.url, answer)
        results, total = templates.read(spec, templates.parse(spec, answer))
        out.update(results=results[:20], total=total)

    probe = enrichers.Enricher(
        item.name, item.label, item.description, item.kinds, item.interaction, item.max_tlp, run
    )
    try:
        await enrichers.execute(probe, kind=kind, value=value, tlp=Tlp.GREEN)
    except enrichers.EnricherError as exc:
        out["error"] = str(exc)
    return out


# --------------------------------------------------------------------------
# Node kinds
# --------------------------------------------------------------------------


async def kinds(session: AsyncSession) -> list[InvestigationKind]:
    return list(
        (
            await session.execute(select(InvestigationKind).order_by(InvestigationKind.label))
        ).scalars()
    )


def kind_view(row: InvestigationKind) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "name": row.name,
        "label": row.label,
        "icon": row.icon,
        "colour": row.colour,
        "fields": row.fields or [],
        "created_by": row.created_by,
    }


async def save_kind(
    session: AsyncSession,
    user: User,
    kind_id: uuid.UUID | None,
    *,
    name: str,
    label: str,
    icon: str,
    colour: str,
    fields: list[str],
) -> InvestigationKind:
    if name in BUILT_IN:
        raise ValidationFailedError(f"'{name}' is a built-in kind.")
    if not _COLOUR.match(colour.lower()):
        raise ValidationFailedError("A colour is written #rrggbb.")
    rows = await kinds(session)
    if any(row.name == name and row.id != kind_id for row in rows):
        raise ConflictError(f"A kind named '{name}' already exists.")
    row = next((row for row in rows if row.id == kind_id), None)
    if row is None:
        if kind_id is not None:
            raise NotFoundError("Kind not found.")
        if len(rows) >= MAX_KINDS:
            raise ValidationFailedError(f"At most {MAX_KINDS} custom kinds.")
        row = InvestigationKind(name=name, created_by=user.username)
        session.add(row)
    elif row.name != name:
        # Nodes hold the name: changing it would leave them without a look.
        raise ValidationFailedError("The name of a kind cannot change once created.")
    row.label, row.icon, row.colour = label.strip(), icon, colour.lower()
    row.fields = list(dict.fromkeys(field.strip() for field in fields if field.strip()))
    await session.flush()
    return row


async def delete_kind(session: AsyncSession, kind_id: uuid.UUID) -> None:
    """Existing nodes stay, drawn as a generic one."""
    row = await session.get(InvestigationKind, kind_id)
    if row is None:
        raise NotFoundError("Kind not found.")
    await session.delete(row)
    await session.flush()
