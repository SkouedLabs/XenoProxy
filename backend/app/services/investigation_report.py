"""An investigation as one HTML file, readable without XenoProxy.

The file holds no script and asks the network for nothing: styles and drawings are
inline, and every value read from the case is escaped. It carries the whole case, the
sub-graphs included, whichever graph it was asked from.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict, deque
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.investigation import Investigation
from app.models.user import User
from app.services import (
    investigation_case,
    investigation_overview,
    investigation_read,
    investigations,
)
from app.services.export import (
    _HTML_STYLE,
    _LOGO,
    HTML_CSP,
    _chip_group,
    _esc,
    _fmt_dt,
    _hbar_chart,
    _safe_url,
    _stat,
)

MAX_DATA_ROWS = 40
MAX_VALUE = 600
# Above this many nodes, only the ones that matter keep a label in the drawing.
LABELLED_NODES = 120

_FLAGS = {
    "red": "#ef4444",
    "orange": "#f97316",
    "yellow": "#eab308",
    "green": "#22c55e",
    "blue": "#3b82f6",
    "purple": "#a855f7",
}

_STYLE = """
main { max-width: 1120px; }
.lead { margin: 6px 0 0; color: var(--muted); }
.drawing { overflow: auto; max-height: 760px; padding: 0; }
.drawing svg { display: block; width: 100%; height: auto; }
.g-edge { stroke: var(--muted); stroke-opacity: .45; stroke-width: 1.4; }
.g-node { fill: var(--surface); stroke: var(--muted); stroke-width: 2.5; }
.g-hub { fill: var(--chip); stroke: var(--text); }
.g-label { fill: var(--text); font-size: 13px; text-anchor: middle; }
.g-kind { fill: var(--muted); font-size: 10.5px; text-anchor: middle; }
nav.toc { margin-top: 16px; display: flex; flex-wrap: wrap; gap: 6px 16px; font-size: 13px; }
details.entity { border-bottom: 1px solid var(--line); padding: 8px 0; }
details.entity:last-child { border-bottom: 0; }
details.entity > summary { cursor: pointer; overflow-wrap: anywhere; }
.entity-plain { border-bottom: 1px solid var(--line); padding: 8px 0; overflow-wrap: anywhere; }
.entity-plain:last-child { border-bottom: 0; }
.from { color: var(--muted); font-size: 12px; margin-left: 8px; }
.flag { display: inline-block; font-size: 11px; margin-left: 8px; padding: 0 7px;
  border: 1px solid var(--line); border-left-width: 6px; border-radius: 4px; }
table.facts { width: 100%; border-collapse: collapse; font-size: 13px; margin: 8px 0; }
table.facts th { width: 200px; color: var(--muted); font-weight: 500; }
table.facts th, table.facts td { text-align: left; vertical-align: top; padding: 4px 8px 4px 0; }
table.facts td, table.sources td { overflow-wrap: anywhere; }
.remark { border-left: 3px solid var(--line); padding-left: 10px; white-space: pre-wrap;
  font-size: 13px; }
.note { overflow-wrap: anywhere; }
.note pre { overflow-x: auto; background: var(--chip); padding: 10px; border-radius: 8px;
  font-size: 12px; }
.note code { background: var(--chip); border-radius: 4px; padding: 0 4px; }
.note h4 { margin: 14px 0 4px; }
ul.tasks { list-style: none; margin: 0; padding: 0; }
ul.tasks li { padding: 4px 0; overflow-wrap: anywhere; }
@media (max-width: 640px) { table.facts th { width: 110px; } }
@media print {
  .drawing { max-height: none; overflow: visible; }
  nav.toc { display: none; }
  details.entity, .entity-plain, .card { break-inside: avoid; }
}
"""


async def render(session: AsyncSession, row: Investigation, user: User) -> str:
    case = await investigations.case_of(session, row)
    graphs = [
        await investigation_read.graph(session, graph, user)
        for graph in await investigations.graphs_of(session, case)
    ]
    return to_html(
        graphs=graphs,
        overview=await investigation_overview.overview(session, case),
        notes=[
            investigation_case.note_view(note)
            for note in await investigation_case.notes(session, case)
        ],
        members=await investigation_case.members(session, case),
        exported_by=user.username,
        exported_at=datetime.now(UTC),
    )


def to_html(
    *,
    graphs: Sequence[Mapping[str, Any]],
    overview: Mapping[str, Any],
    notes: Sequence[Mapping[str, Any]],
    members: Mapping[str, Any],
    exported_by: str,
    exported_at: datetime,
) -> str:
    """`graphs` holds the views of `investigation_read.graph`, the main graph first."""
    case = graphs[0]["investigation"]
    scans = [scan for graph in graphs for scan in graph["scans"]]
    sections: list[tuple[str, str, str]] = [
        ("overview", "Overview", _overview(overview)),
        ("analyses", "Analyses", "".join(_note(note) for note in notes)),
        ("tasks", "Tasks", _tasks(overview["tasks"])),
    ]
    for position, graph in enumerate(graphs):
        name = "Graph" if len(graphs) == 1 else f"Graph: {graph['investigation']['title']}"
        sections.append((f"graph-{position}", name, _graph(graph)))
    sections += [
        ("sources", "Sources queried", _scans(graphs)),
        ("flows", "Flows", _flows(graphs)),
        ("activity", "Recent activity", _activity(overview["activity"])),
    ]
    shown = [section for section in sections if section[2]]
    toc = "".join(f'<a href="#{anchor}">{_esc(name)}</a>' for anchor, name, _ in shown)
    body = "".join(
        f'<section class="block" id="{anchor}"><h2>{_esc(name)}</h2>{content}</section>'
        for anchor, name, content in shown
    )
    access = [person["username"] for person in members["users"]]
    access += [f"{group['name']} (group)" for group in members["groups"]]
    stats = "".join(
        _stat(label, value)
        for label, value in (
            ("Owner", members["owner"]),
            ("Shared with", ", ".join(access) or "Nobody"),
            ("Opened", _fmt_dt(case["created_at"])),
            ("Last change", _fmt_dt(case["updated_at"])),
            ("Entities", overview["nodes"]),
            ("Relations", overview["relations"]),
            ("Scans", len(scans)),
            ("Graphs", overview["graphs"]),
        )
    )
    description = f'<p class="lead">{_esc(case["description"])}</p>' if case["description"] else ""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{_esc(HTML_CSP)}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>{_esc(case['title'])}: investigation report</title>"
        f"<style>{_HTML_STYLE}{_STYLE}</style></head><body><main>"
        f'<div class="brand">{_LOGO}<span class="wordmark">'
        '<span class="w-xeno">Xeno</span>Proxy</span></div>'
        '<header class="hero block"><div><span class="eyebrow">Investigation report</span>'
        f"<h1>{_esc(case['title'])}</h1>"
        f'<div class="hero-tags"><span class="tlp">TLP:{_esc(case["tlp"])}</span></div>'
        f"{description}</div></header>"
        f'<nav class="toc" aria-label="Contents">{toc}</nav>'
        f'<dl class="grid block">{stats}</dl>{body}'
        f"<footer>Exported by {_esc(exported_by)} on {_esc(_fmt_dt(exported_at))}. "
        "What a source did not return is not proof of absence."
        "</footer></main></body></html>"
    )


def _label(name: Any) -> str:
    return str(name).replace("_", " ")


# --------------------------------------------------------------------------
# Overview, analyses, tasks
# --------------------------------------------------------------------------


def _overview(overview: Mapping[str, Any]) -> str:
    kinds = [
        (_label(item["kind"]), float(item["count"]), "unknown", str(item["count"]))
        for item in overview["kinds"][:12]
    ]
    central = [
        (item["value"][:24], float(item["links"]), "clean", f"{item['links']} link(s)")
        for item in overview["central"]
    ]
    charts = "".join(
        f'<div class="panel"><h3>{title}</h3>{_hbar_chart(rows, title)}</div>'
        for title, rows in (("Entities by kind", kinds), ("Most connected", central))
        if rows
    )
    if not charts:
        return '<p class="panel">This investigation holds no entity yet.</p>'
    flags = _chip_group(
        "Marked by the analysts",
        [f"{item['flag']}: {item['count']}" for item in overview["flags"]],
    )
    return f'<div class="charts">{charts}</div>' + (
        f'<div class="panel block">{flags}</div>' if flags else ""
    )


def _note(note: Mapping[str, Any]) -> str:
    return (
        f'<article class="card note"><div class="card-title">{_esc(note["title"])}</div>'
        f'<p class="meta">{_esc(note["updated_by"])}, {_esc(_fmt_dt(note["updated_at"]))}</p>'
        f"{markdown(note['body'])}</article>"
    )


def _tasks(tasks: Sequence[Mapping[str, Any]]) -> str:
    if not tasks:
        return ""
    rows = "".join(
        f"<li>{'&#9745;' if task['done'] else '&#9744;'} {_esc(task['title'])}"
        f'<span class="from">{"done by " if task["done"] else "added by "}'
        f"{_esc(task['done_by'] if task['done'] else task['created_by'])}</span></li>"
        for task in tasks
    )
    return f'<ul class="tasks panel">{rows}</ul>'


_BULLET = re.compile(r"^\s{0,12}(?:[-*+]|\d{1,3}[.)])\s+(.*)$")
_HEADING = re.compile(r"^#{1,6}\s+(.*)$")


def _inline(text: str) -> str:
    """Bold and code only. Links stay text: a report must not lead anywhere by surprise."""
    parts = re.split(r"(`[^`\n]{1,400}`)", text)
    return "".join(
        f"<code>{_esc(part[1:-1])}</code>"
        if len(part) > 2 and part[0] == part[-1] == "`"
        else re.sub(r"\*\*([^*\n]{1,400})\*\*", r"<strong>\1</strong>", _esc(part))
        for part in parts
    )


def markdown(source: str) -> str:
    """The Markdown the analyses use, from escaped text: headings, lists, code, paragraphs."""
    out: list[str] = []
    paragraph: list[str] = []
    items: list[str] = []
    code: list[str] | None = None

    def flush() -> None:
        if paragraph:
            out.append(f"<p>{'<br>'.join(paragraph)}</p>")
            paragraph.clear()
        if items:
            out.append(f"<ul>{''.join(f'<li>{item}</li>' for item in items)}</ul>")
            items.clear()

    for line in source.splitlines():
        if line.lstrip().startswith("```"):
            if code is None:
                flush()
                code = []
            else:
                out.append(f"<pre>{_esc(chr(10).join(code))}</pre>")
                code = None
        elif code is not None:
            code.append(line)
        elif not line.strip():
            flush()
        elif heading := _HEADING.match(line):
            flush()
            out.append(f"<h4>{_inline(heading[1])}</h4>")
        elif bullet := _BULLET.match(line):
            if paragraph:
                flush()
            items.append(_inline(bullet[1]))
        else:
            if items:
                flush()
            paragraph.append(_inline(line))
    if code is not None:
        out.append(f"<pre>{_esc(chr(10).join(code))}</pre>")
    flush()
    return "".join(out)


# --------------------------------------------------------------------------
# One graph: drawing, entities, relations
# --------------------------------------------------------------------------


def _graph(graph: Mapping[str, Any]) -> str:
    nodes = graph["nodes"]
    if not nodes:
        return '<p class="panel">This graph is empty.</p>'
    by_kind: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for node in nodes:
        by_kind[node["kind"]].append(node)
    entities = "".join(
        f'<div class="card"><div class="card-title">{_esc(_label(kind))}'
        f'<span class="kind">{len(members)}</span></div>'
        f"{''.join(_entity(node) for node in members)}</div>"
        for kind, members in sorted(by_kind.items(), key=lambda pair: (-len(pair[1]), pair[0]))
    )
    return (
        f'<div class="panel drawing">{_drawing(nodes, graph["edges"])}</div>'
        f'<h3 class="block">Entities</h3>{entities}{_relations(nodes, graph["edges"])}'
    )


def _places(
    nodes: Sequence[Mapping[str, Any]], edges: Sequence[Mapping[str, Any]]
) -> dict[Any, tuple[float, float]]:
    """Where each node is drawn.

    A node has no position until a browser has laid the graph out: it goes around the
    node it hangs from, or below the drawing when nothing placed leads to it.
    """
    places = {
        node["id"]: (float(node["x"]), float(node["y"]))
        for node in nodes
        if node["x"] is not None and node["y"] is not None
    }
    known = {node["id"] for node in nodes}
    around: dict[Any, list[Any]] = {node["id"]: [] for node in nodes}
    for edge in edges:
        if edge["source"] in known and edge["target"] in known:
            around[edge["source"]].append(edge["target"])
            around[edge["target"]].append(edge["source"])

    def spread(start: list[Any]) -> None:
        queue = deque(start)
        while queue:
            parent = queue.popleft()
            x, y = places[parent]
            waiting = [n for n in dict.fromkeys(around[parent]) if n not in places]
            for rank, child in enumerate(waiting):
                # The golden angle keeps neighbours apart whatever their number.
                angle, distance = rank * 2.39996, 150 + 45 * math.sqrt(rank)
                places[child] = (x + distance * math.cos(angle), y + distance * math.sin(angle))
                queue.append(child)

    spread(list(places))
    for node_id in sorted(known - places.keys(), key=lambda n: (-len(around[n]), str(n))):
        if node_id in places:
            continue
        bottom = max((y for _, y in places.values()), default=-400.0)
        places[node_id] = (0.0, bottom + 400)
        spread([node_id])
    return places


def _drawing(nodes: Sequence[Mapping[str, Any]], edges: Sequence[Mapping[str, Any]]) -> str:
    """The graph as the analysts laid it out."""
    places = _places(nodes, edges)
    links: Counter[str] = Counter()
    for edge in edges:
        links.update((edge["source"], edge["target"]))
    left = min(x for x, _ in places.values()) - 130
    top = min(y for _, y in places.values()) - 40
    width = max(x for x, _ in places.values()) + 130 - left
    height = max(y for _, y in places.values()) + 60 - top
    parts = [
        f'<svg viewBox="{left:.0f} {top:.0f} {width:.0f} {height:.0f}" role="img" '
        f'style="min-width:{min(width * 0.7, 6000):.0f}px" '
        f'aria-label="Graph of {len(nodes)} entities and {len(edges)} relations, '
        'listed in full below">'
    ]
    for edge in edges:
        if edge["source"] not in places or edge["target"] not in places:
            continue
        (x1, y1), (x2, y2) = places[edge["source"]], places[edge["target"]]
        parts.append(
            f'<line class="g-edge" x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}">'
            f"<title>{_esc(_label(edge['relation']))}</title></line>"
        )
    for node in nodes:
        x, y = places[node["id"]]
        count = links[node["id"]]
        colour = _FLAGS.get(node["flag"] or "")
        fill = f' style="stroke:{colour}"' if colour else ""
        radius = min(9 + count, 22)
        parts.append(
            f'<circle class="g-node{" g-hub" if count > 4 else ""}"{fill} '
            f'cx="{x:.0f}" cy="{y:.0f}" r="{radius}">'
            f"<title>{_esc(_label(node['kind']))}: {_esc(node['value'][:300])}</title></circle>"
        )
        if len(nodes) <= LABELLED_NODES or count > 2 or colour:
            value = node["value"]
            text = value if len(value) <= 28 else f"{value[:27]}…"
            parts.append(
                f'<text class="g-label" x="{x:.0f}" y="{y + radius + 15:.0f}">{_esc(text)}</text>'
                f'<text class="g-kind" x="{x:.0f}" y="{y + radius + 28:.0f}">'
                f"{_esc(_label(node['kind']))}</text>"
            )
    parts.append("</svg>")
    return "".join(parts)


def _shown(value: Any) -> str:
    if isinstance(value, list):
        text = ", ".join(
            json.dumps(item, ensure_ascii=False, default=str)
            if isinstance(item, dict | list)
            else str(item)
            for item in value
        )
    elif isinstance(value, dict):
        text = json.dumps(value, ensure_ascii=False, default=str)
    elif isinstance(value, bool):
        text = "yes" if value else "no"
    else:
        text = str(value)
    if len(text) > MAX_VALUE:
        text = f"{text[:MAX_VALUE]}…"
    url = _safe_url(text) if " " not in text else None
    if url:
        return f'<a href="{_esc(url)}" rel="noopener noreferrer nofollow">{_esc(text)}</a>'
    return _esc(text)


def _entity(node: Mapping[str, Any]) -> str:
    colour = _FLAGS.get(node["flag"] or "")
    mark = (
        f'<span class="flag" style="border-left-color:{colour}">{_esc(node["flag"])}</span>'
        if colour
        else ""
    )
    origin = str(node["origin"])
    source = f"found by {origin[5:]}" if origin.startswith("scan:") else f"origin: {origin}"
    head = f'{_esc(node["value"])}{mark}<span class="from">{_esc(source)}</span>'
    facts = [
        (_label(name), value)
        for name, value in (*node["props"].items(), *node["data"].items())
        if value not in (None, "", [], {})
    ]
    rows = "".join(
        f"<tr><th scope='row'>{_esc(name)}</th><td>{_shown(value)}</td></tr>"
        for name, value in facts[:MAX_DATA_ROWS]
    )
    if len(facts) > MAX_DATA_ROWS:
        rows += f"<tr><td colspan='2'>{len(facts) - MAX_DATA_ROWS} more not shown</td></tr>"
    remark = f'<p class="remark">{_esc(node["note"])}</p>' if node["note"] else ""
    if not rows and not remark:
        return f'<div class="entity-plain">{head}</div>'
    table = f'<table class="facts"><tbody>{rows}</tbody></table>' if rows else ""
    # Open, because a closed one would be missing from the printed report.
    return f'<details class="entity" open><summary>{head}</summary>{remark}{table}</details>'


def _table(head: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    titles = "".join(f"<th scope='col'>{_esc(name)}</th>" for name in head)
    lines = "".join(
        f"<tr>{''.join(f'<td>{_esc(cell)}</td>' for cell in cells)}</tr>" for cells in rows
    )
    return (
        f'<div class="panel wrap"><table class="sources"><thead><tr>{titles}</tr></thead>'
        f"<tbody>{lines}</tbody></table></div>"
    )


def _relations(nodes: Sequence[Mapping[str, Any]], edges: Sequence[Mapping[str, Any]]) -> str:
    if not edges:
        return ""
    values = {node["id"]: node["value"][:200] for node in nodes}
    rows = [
        (
            values.get(edge["source"], ""),
            _label(edge["relation"]),
            values.get(edge["target"], ""),
            str(edge["origin"]).removeprefix("scan:"),
        )
        for edge in edges
    ]
    return '<h3 class="block">Relations</h3>' + _table(("From", "Relation", "To", "Origin"), rows)


# --------------------------------------------------------------------------
# How it was found
# --------------------------------------------------------------------------


def _scans(graphs: Sequence[Mapping[str, Any]]) -> str:
    rows = []
    for graph in graphs:
        values = {node["id"]: node["value"][:200] for node in graph["nodes"]}
        for scan in graph["scans"]:
            found = f"+{scan['nodes_added']} entities, +{scan['edges_added']} relations"
            rows.append(
                (
                    _fmt_dt(scan["created_at"]),
                    scan["scanner"],
                    values.get(scan["node_id"], "removed entity"),
                    scan["interaction"],
                    scan["requested_by"],
                    _label(scan["status"]).lower(),
                    scan["error"] or found,
                )
            )
    if not rows:
        return ""
    return _table(("When", "Scanner", "On", "Interaction", "By", "Status", "Result"), rows)


def _flows(graphs: Sequence[Mapping[str, Any]]) -> str:
    rows = [
        (
            _fmt_dt(run["created_at"]),
            run["name"],
            _label(run["status"]).lower(),
            run["scans_launched"],
            run["scans_refused"],
            run["message"],
        )
        for graph in graphs
        for run in graph["flow_runs"]
    ]
    if not rows:
        return ""
    return _table(("When", "Flow", "Status", "Scans", "Refused", "Message"), rows)


def _activity(events: Sequence[Mapping[str, Any]]) -> str:
    if not events:
        return ""
    return _table(
        ("When", "By", "What", "Detail"),
        [
            (
                _fmt_dt(event["at"]),
                event["by"],
                f"{event['type']}: {event['text'][:200]}",
                event["detail"],
            )
            for event in events
        ],
    )
