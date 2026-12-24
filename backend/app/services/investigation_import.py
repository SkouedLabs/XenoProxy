"""Importing entities into an investigation: read a file, show it, then write it.

Three formats: text (one value per line), CSV (a `value` column, and optionally `kind`,
`note`, `flag`), and JSON (a graph exported from here, or a list of values). Reading
writes nothing; the analyst corrects or drops entries before the import is executed.
"""

from __future__ import annotations

import csv
import io
import json
import math
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError, ValidationFailedError
from app.models.investigation import (
    MAX_RELATION,
    Investigation,
    InvestigationEdge,
    InvestigationNode,
)
from app.services import investigations
from app.services.investigation_edit import FLAGS, _props
from app.services.investigation_graph import key_of

MAX_ENTITIES = 2000
MAX_RELATIONS = 6000


def _coordinate(value: object) -> float | None:
    """A position from the file, dropped when it is not an ordinary number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        return float(value) if math.isfinite(value) else None
    except OverflowError:
        return None


def _entity(ref: object, value: object, kind: object = None, **more: Any) -> dict[str, Any] | None:
    text = str(value).strip() if isinstance(value, str | int | float) else ""
    if not text:
        return None
    entry: dict[str, Any] = {
        "ref": str(ref),
        "value": text[:2048],
        "kind": "",
        "error": None,
        **more,
    }
    try:
        found, normal, _ = investigations.normalise_node(text, str(kind) if kind else None)
        entry["kind"], entry["value"] = found, normal
    except AppError as exc:
        entry["error"] = str(exc)
    return entry


def _from_text(content: str) -> tuple[list[Any], list[Any]]:
    lines = [line.strip() for line in content.splitlines()]
    return [_entity(i, line) for i, line in enumerate(lines) if line and line[0] != "#"], []


def _from_csv(content: str) -> tuple[list[Any], list[Any]]:
    try:
        dialect: Any = csv.Sniffer().sniff(content[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    try:
        rows = [row for row in csv.reader(io.StringIO(content), dialect) if any(row)]
    except csv.Error as exc:
        raise ValidationFailedError(f"The CSV cannot be read: {exc}") from exc
    if not rows:
        return [], []
    header = [cell.strip().lower() for cell in rows[0]]
    if "value" not in header:
        return [_entity(i, row[0]) for i, row in enumerate(rows)], []

    def cell(row: list[str], name: str) -> str:
        index = header.index(name) if name in header else -1
        return row[index].strip() if 0 <= index < len(row) else ""

    return [
        _entity(
            i, cell(row, "value"), cell(row, "kind"), note=cell(row, "note"), flag=cell(row, "flag")
        )
        for i, row in enumerate(rows[1:])
    ], []


def _from_json(content: str) -> tuple[list[Any], list[Any]]:
    try:
        body = json.loads(content)
    except (ValueError, RecursionError) as exc:
        raise ValidationFailedError("The file is not valid JSON.") from exc
    if isinstance(body, list):
        body = {"nodes": body}
    if not isinstance(body, dict) or not isinstance(body.get("nodes"), list):
        raise ValidationFailedError("The JSON needs a list of values, or `nodes` and `edges`.")
    entities = []
    for index, item in enumerate(body["nodes"]):
        if isinstance(item, dict):
            entities.append(
                _entity(
                    item.get("id", index),
                    item.get("value") or item.get("label"),
                    item.get("kind") or item.get("type"),
                    note=str(item.get("note") or ""),
                    flag=str(item.get("flag") or ""),
                    props=_props(item["props"]) if isinstance(item.get("props"), dict) else {},
                    x=_coordinate(item.get("x")),
                    y=_coordinate(item.get("y")),
                )
            )
        else:
            entities.append(_entity(index, item))
    edges = body.get("edges")
    raw_edges: list[Any] = edges if isinstance(edges, list) else []
    relations = [
        {
            "source": str(edge.get("source")),
            "target": str(edge.get("target")),
            "relation": str(edge.get("relation") or edge.get("label") or "related_to"),
        }
        for edge in raw_edges
        if isinstance(edge, dict)
    ]
    return entities, relations


async def preview(
    session: AsyncSession, row: Investigation, *, file_format: str, content: str
) -> dict[str, Any]:
    reader = {"txt": _from_text, "csv": _from_csv, "json": _from_json}[file_format]
    found, relations = reader(content.lstrip("\ufeff").replace("\x00", ""))
    entities = [entry for entry in found if entry is not None]
    if not entities:
        raise ValidationFailedError("The file holds no value.")
    if len(entities) > MAX_ENTITIES or len(relations) > MAX_RELATIONS:
        raise ValidationFailedError(
            f"An import holds at most {MAX_ENTITIES} values and {MAX_RELATIONS} relations."
        )
    present = await _index(session, row)
    for entry in entities:
        key = key_of(entry["value"])
        entry["exists"] = (entry["kind"], key) in present
    return {"entities": entities, "relations": relations}


async def _index(
    session: AsyncSession, row: Investigation
) -> dict[tuple[str, str], InvestigationNode]:
    nodes = (
        await session.execute(
            select(InvestigationNode).where(InvestigationNode.investigation_id == row.id)
        )
    ).scalars()
    return {(node.kind, node.value_key): node for node in nodes}


async def execute(
    session: AsyncSession,
    row: Investigation,
    *,
    entities: list[dict[str, Any]],
    relations: list[dict[str, str]],
) -> dict[str, int]:
    """Write what the analyst kept. An existing node is reused, never overwritten."""
    cfg = await investigations.ensure_enabled(session)
    known = await _index(session, row)
    by_ref: dict[str, InvestigationNode] = {}
    created = reused = skipped = 0
    for entry in entities:
        try:
            kind, value, key = investigations.normalise_node(entry["value"], entry.get("kind"))
        except AppError:
            skipped += 1
            continue
        node = known.get((kind, key))
        if node is None:
            if len(known) >= cfg.max_nodes:
                skipped += 1
                continue
            flag = entry.get("flag")
            node = InvestigationNode(
                investigation_id=row.id,
                kind=kind,
                value=value,
                value_key=key,
                origin="import",
                pos_x=entry.get("x"),
                pos_y=entry.get("y"),
                data={},
                note=entry.get("note") or "",
                flag=flag if flag in FLAGS else None,
                props=_props(entry.get("props") or {}),
            )
            session.add(node)
            known[(kind, key)] = node
            created += 1
        else:
            reused += 1
        by_ref[entry["ref"]] = node
    await session.flush()

    present = {
        (e.source_id, e.target_id, e.relation)
        for e in (
            await session.execute(
                select(InvestigationEdge).where(InvestigationEdge.investigation_id == row.id)
            )
        ).scalars()
    }
    linked = 0
    for item in relations:
        source, target = by_ref.get(item["source"]), by_ref.get(item["target"])
        relation = item["relation"].strip().lower().replace(" ", "_")[:MAX_RELATION]
        if source is None or target is None or source.id == target.id or not relation:
            continue
        triple = (source.id, target.id, relation)
        if triple in present:
            continue
        present.add(triple)
        session.add(
            InvestigationEdge(
                investigation_id=row.id,
                source_id=source.id,
                target_id=target.id,
                relation=relation,
                origin="import",
            )
        )
        linked += 1
    investigations._touch(row)
    await session.flush()
    return {"created": created, "existing": reused, "skipped": skipped, "relations": linked}
