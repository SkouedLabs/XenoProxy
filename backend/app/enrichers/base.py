"""The enricher contract: a declaration and one coroutine that fills a graph."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from app.core.http_client import HttpResult, OutboundRequestError, analyzer_scope
from app.core.http_client import request as http_request
from app.models.job import Tlp
from app.services.investigation_graph import key_of
from app.services.investigation_scanners import Interaction
from app.services.recap import Graph

TIMEOUT_SECONDS = 240
MAX_TEXT = 512


class EnricherError(Exception):
    """An expected failure, worded for the analyst."""


@dataclass
class Context:
    """What an enricher reads and writes: the node's value and the graph rooted at it."""

    kind: str
    value: str
    name: str
    tlp: Tlp
    graph: Graph = field(default_factory=Graph)
    # Facts about the starting node itself, shown in its details panel.
    facts: dict[str, Any] = field(default_factory=dict)
    headline: str = ""
    # The instance settings the enricher declared in `needs` and `uses`. Never logged.
    config: dict[str, Any] = field(default_factory=dict, repr=False)
    # What the graph already knows about the node, such as a certificate's serial number.
    # An analyst can edit it: check a value before using it.
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def root(self) -> str:
        assert self.graph.root is not None
        return self.graph.root

    def add(
        self,
        kind: str,
        value: object,
        relation: str,
        *,
        parent: str | None = None,
        reverse: bool = False,
        **data: Any,
    ) -> str | None:
        """Add a node related to the root (or `parent`). Empty values are ignored."""
        text = clean(value)
        if not text:
            return None
        node = self.graph.node(kind, key_of(text), text, **data)
        source, target = parent or self.root, node
        if reverse:
            source, target = target, source  # type: ignore[assignment]
        self.graph.link(source, target, relation, self.name)
        return node


Run = Callable[[Context], Awaitable[None]]


@dataclass(frozen=True)
class Enricher:
    name: str
    label: str
    description: str
    kinds: frozenset[str]
    interaction: Interaction
    max_tlp: Tlp
    run: Run
    # Fields of the Investigations settings: it cannot run without `needs`.
    needs: tuple[str, ...] = ()
    uses: tuple[str, ...] = ()
    # Why it cannot run for a reason of its own, such as a template missing its secret.
    refusal: str | None = None

    def missing(self, settings: Any) -> str | None:
        if self.refusal:
            return self.refusal
        if all(getattr(settings, name, None) for name in self.needs):
            return None
        return "Needs a key: an administrator sets it in Settings > Investigations."

    def config(self, settings: Any) -> dict[str, Any]:
        return {name: getattr(settings, name) for name in (*self.needs, *self.uses)}


ENRICHERS: dict[str, Enricher] = {}


def enricher(
    name: str,
    label: str,
    description: str,
    *,
    kinds: set[str],
    interaction: Interaction = Interaction.PASSIVE,
    max_tlp: Tlp | None = None,
    needs: tuple[str, ...] = (),
    uses: tuple[str, ...] = (),
) -> Callable[[Run], Run]:
    """Register a coroutine. Local ones may read any level, the others stop at AMBER."""

    def decorate(run: Run) -> Run:
        cap = max_tlp or (Tlp.RED if interaction is Interaction.LOCAL else Tlp.AMBER)
        ENRICHERS[name] = Enricher(
            name, label, description, frozenset(kinds), interaction, cap, run, needs, uses
        )
        return run

    return decorate


def get(name: str) -> Enricher | None:
    return ENRICHERS.get(name)


def supporting(kind: str) -> list[Enricher]:
    return [item for item in ENRICHERS.values() if kind in item.kinds]


def clean(value: object) -> str:
    """One line of printable text. PostgreSQL refuses NUL, and a page may contain any."""
    if value is None or isinstance(value, dict | list | bool):
        return ""
    text = "".join(c if c.isprintable() else " " for c in str(value))
    return " ".join(text.split())[:MAX_TEXT]


def _clean_json(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "")[:4000]
    if isinstance(value, dict):
        return {
            str(k)[:64]: _clean_json(v) for k, v in value.items() if v not in (None, "", [], {})
        }
    if isinstance(value, list | tuple | set):
        return [_clean_json(v) for v in list(value)[:100]]
    return value


async def fetch(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 20,  # noqa: ASYNC109 - handed to the HTTP client
    **kwargs: Any,
) -> HttpResult:
    """One request, its transport failures worded. An error names the host only: the rest
    of the address may carry a key."""
    host = url.split("/")[2]
    try:
        return await http_request(method, url, timeout=timeout, max_redirects=2, **kwargs)
    except OutboundRequestError as exc:
        raise EnricherError(f"{host}: {exc}") from exc
    except Exception as exc:
        raise EnricherError(f"{host} could not be reached ({type(exc).__name__})") from exc


def check_status(url: str, result: HttpResult) -> None:
    host = url.split("/")[2]
    if result.status_code == 429:
        raise EnricherError(f"{host} refused the request: rate limit reached")
    if result.status_code in (401, 403):
        raise EnricherError(f"{host} refused the request: HTTP {result.status_code}")
    if result.status_code == 402:
        raise EnricherError(f"{host} refused the request: no credit left on this key")
    if result.status_code >= 400:
        raise EnricherError(f"{host} answered HTTP {result.status_code}")


async def fetch_json(
    url: str, *, method: str = "GET", missing_ok: bool = False, **kwargs: Any
) -> Any:
    """A provider's JSON. None on 404 when `missing_ok`; every other failure is worded."""
    result = await fetch(url, method=method, **kwargs)
    if result.status_code == 404 and missing_ok:
        return None
    check_status(url, result)
    if result.json_body is None:
        raise EnricherError(f"{url.split('/')[2]} did not answer JSON")
    return result.json_body


async def execute(
    item: Enricher,
    *,
    kind: str,
    value: str,
    tlp: Tlp,
    config: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one enricher and return the stored form of its result."""
    context = Context(
        kind=kind, value=value, name=item.name, tlp=tlp, config=config or {}, data=data or {}
    )
    context.graph.root = context.graph.node(kind, key_of(value), value)
    with analyzer_scope(item.name, tlp):
        try:
            await asyncio.wait_for(item.run(context), TIMEOUT_SECONDS)
        except TimeoutError as exc:
            raise EnricherError(f"stopped after {TIMEOUT_SECONDS} seconds") from exc
    graph = context.graph
    found = len(graph.nodes) - 1
    facts = _clean_json(context.facts)
    root = graph.nodes[context.root]
    root["data"].update(facts)
    root["data"]["findings"] = {
        item.name: {
            "status": "SUCCESS",
            # An enricher relates things; it never says whether one is malicious.
            "verdict": "unknown",
            "score": None,
            "headline": clean(context.headline)[:240]
            or (f"{found} related element(s)" if found else "Nothing found"),
            "tags": [],
            "error": None,
        }
    }
    return {
        "root": graph.root,
        "nodes": [{**node, "data": _clean_json(node["data"])} for node in graph.nodes.values()],
        "edges": list(graph.edges.values()),
        "truncated": graph.truncated,
    }


def graph_from(result: dict[str, Any]) -> Graph:
    """Read a stored result back as the graph the ingestion expects."""
    graph = Graph(root=result.get("root"))
    for node in result.get("nodes") or []:
        graph.nodes[node["id"]] = {**node, "data": dict(node.get("data") or {})}
    for edge in result.get("edges") or []:
        graph.edges[(edge["source"], edge["target"], edge["relation"])] = edge
    return graph
