"""Who opens a case, the flows that ship with the application, and the HTML report."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

import pytest
from sqlalchemy.dialects import postgresql

from app.core.errors import ForbiddenError, NotFoundError, ValidationFailedError
from app.models.investigation import Investigation
from app.models.user import User
from app.services import investigation_case, investigation_report, investigations
from app.services import investigation_default_flows as defaults
from app.services import investigation_flows as flows

ME, OTHER, TEAM = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()


def _user(user_id: uuid.UUID = ME, *, admin: bool = False, groups: Any = ()) -> User:
    return cast(
        User,
        SimpleNamespace(id=user_id, username="ana", is_admin=admin, group_ids=list(groups)),
    )


def _case(owner: uuid.UUID | None = ME) -> Investigation:
    return Investigation(
        id=uuid.uuid4(), created_by_id=owner, shared_user_ids=[], visible_to_group_ids=[]
    )


def _where(user: User) -> str:
    query = investigations._visible(user).compile(dialect=postgresql.dialect())
    return str(query).split("WHERE", 1)[1]


# -- access ----------------------------------------------------------------------


def test_a_case_is_read_by_its_owner_and_those_it_is_shared_with_only() -> None:
    where = _where(_user(groups=[TEAM]))
    assert "created_by_id =" in where
    assert "shared_user_ids @>" in where
    assert "visible_to_group_ids &&" in where
    # Neither the TLP level nor an absence of groups opens a case to everyone.
    assert "tlp" not in where
    assert "IS NULL" not in where


def test_an_administrator_only_adds_the_cases_without_an_owner() -> None:
    where = _where(_user(admin=True))
    assert "created_by_id IS NULL" in where
    assert "created_by_id =" in where


def test_ownership() -> None:
    assert investigations.is_owner(_case(), _user())
    assert not investigations.is_owner(_case(OTHER), _user(admin=True))
    assert investigations.is_owner(_case(None), _user(admin=True))
    assert not investigations.is_owner(_case(None), _user())


class _Session:
    def __init__(self, found: Any = None) -> None:
        self.found = found

    async def get(self, *_: Any) -> Any:
        return self.found

    async def flush(self) -> None:
        return None


@pytest.fixture
def graphs(monkeypatch: pytest.MonkeyPatch) -> list[Investigation]:
    rows = [_case(), _case()]

    async def graphs_of(*_: Any) -> list[Investigation]:
        return rows

    monkeypatch.setattr(investigations, "graphs_of", graphs_of)
    return rows


async def test_a_group_gets_every_graph_and_loses_it_again(graphs: list[Investigation]) -> None:
    session = cast(Any, _Session(SimpleNamespace(id=TEAM, name="Team")))
    user = _user(groups=[TEAM])
    await investigation_case.share_group(session, graphs[0], user, TEAM)
    await investigation_case.share_group(session, graphs[0], user, TEAM)
    assert [row.visible_to_group_ids for row in graphs] == [[TEAM], [TEAM]]
    await investigation_case.unshare_group(session, graphs[0], user, TEAM)
    assert [row.visible_to_group_ids for row in graphs] == [[], []]


async def test_a_case_is_not_opened_to_a_group_the_owner_is_not_in(
    graphs: list[Investigation],
) -> None:
    session = cast(Any, _Session(SimpleNamespace(id=TEAM, name="Team")))
    with pytest.raises(NotFoundError):
        await investigation_case.share_group(session, graphs[0], _user(), TEAM)


async def test_a_member_cannot_share_but_can_leave(graphs: list[Investigation]) -> None:
    session = cast(Any, _Session(SimpleNamespace(id=TEAM, name="Team")))
    member = _user(OTHER, groups=[TEAM])
    for row in graphs:
        row.shared_user_ids = [OTHER]
    with pytest.raises(ForbiddenError):
        await investigation_case.share_group(session, graphs[0], member, TEAM)
    with pytest.raises(ForbiddenError):
        await investigation_case.share(session, graphs[0], member, "bob")
    with pytest.raises(ForbiddenError):
        await investigation_case.unshare(session, graphs[0], member, ME)
    await investigation_case.unshare(session, graphs[0], member, OTHER)
    assert [row.shared_user_ids for row in graphs] == [[], []]


# -- flows that ship with the application ----------------------------------------


@pytest.mark.parametrize("flow", defaults.list_all(), ids=lambda flow: flow.name)
def test_default_flow_is_valid(flow: Any) -> None:
    try:
        steps = flows.check_steps(flow.input_kind, flow.steps)
    except ValidationFailedError as exc:
        pytest.fail(exc.message)
    assert steps
    assert flow.description
    assert flows.describe(flow)["built_in"] is True


def test_default_flows_are_distinct_and_read_only() -> None:
    shipped = defaults.list_all()
    assert len(shipped) >= 10
    assert len({flow.name for flow in shipped}) == len(shipped)
    with pytest.raises(ForbiddenError):
        flows.ensure_owner(shipped[0], _user(admin=True))


# -- report ----------------------------------------------------------------------

HOSTILE = '<script>alert("x")</script>'


def _report() -> str:
    now = datetime(2026, 1, 2, tzinfo=UTC)
    node = {
        "id": "n1",
        "kind": "domain",
        "value": HOSTILE,
        "origin": "scan:dns",
        "x": 0.0,
        "y": 0.0,
        "data": {"title": HOSTILE, "link": "javascript:alert(1)"},
        "flag": None,
        "note": HOSTILE,
        "props": {HOSTILE: HOSTILE},
        "created_at": now,
    }
    scan = {
        "node_id": "n1",
        "scanner": "dns",
        "interaction": "passive",
        "status": "SUCCESS",
        "error": HOSTILE,
        "requested_by": HOSTILE,
        "nodes_added": 0,
        "edges_added": 0,
        "created_at": now,
    }
    graph = {
        "investigation": {
            "id": "i1",
            "title": HOSTILE,
            "description": HOSTILE,
            "tlp": "GREEN",
            "created_at": now,
            "updated_at": now,
        },
        "nodes": [node, {**node, "id": "n2", "x": 200.0}],
        "edges": [{"source": "n1", "target": "n2", "relation": HOSTILE, "origin": "manual"}],
        "scans": [scan],
        "flow_runs": [],
    }
    overview = {
        "graphs": 1,
        "nodes": 2,
        "relations": 1,
        "notes": 1,
        "kinds": [{"kind": "domain", "count": 2}],
        "flags": [{"flag": HOSTILE, "count": 1}],
        "scans": {"SUCCESS": 1},
        "central": [{"value": HOSTILE, "kind": "domain", "links": 1}],
        "tasks": [{"title": HOSTILE, "done": False, "created_by": "ana", "done_by": None}],
        "activity": [{"type": "node", "at": now, "by": None, "text": HOSTILE, "detail": ""}],
    }
    note = {"title": HOSTILE, "body": f"# {HOSTILE}\n- `{HOSTILE}`", "updated_by": "ana"}
    return investigation_report.to_html(
        graphs=[graph],
        overview=overview,
        notes=[{**note, "updated_at": now}],
        members={"owner": "ana", "users": [], "groups": [{"id": "g", "name": HOSTILE}]},
        exported_by="ana",
        exported_at=now,
    )


def test_report_escapes_everything_and_loads_nothing() -> None:
    page = _report()
    assert "<script" not in page.lower()
    assert "&lt;script&gt;" in page
    assert 'href="javascript:' not in page
    for loader in ("<link", "<img", "<iframe", "@import", " src="):
        assert loader not in page.lower()
    # The only url() are references inside the drawing.
    assert page.count("url(") == page.count("url(#")
    assert "Content-Security-Policy" in page


def test_report_places_the_nodes_no_browser_laid_out() -> None:
    nodes = [{"id": n, "x": None, "y": None} for n in "abcde"]
    nodes[0].update(x=10.0, y=20.0)
    edges = [{"source": "a", "target": t} for t in "bc"] + [{"source": "d", "target": "e"}]
    places = investigation_report._places(nodes, edges)
    assert places["a"] == (10.0, 20.0)
    assert places.keys() == set("abcde")
    assert len(set(places.values())) == 5


def test_report_markdown() -> None:
    out = investigation_report.markdown("## Title\n\n- **one**\n- two\n\n```\na < b\n```\ntext")
    assert out == (
        "<h4>Title</h4><ul><li><strong>one</strong></li><li>two</li></ul>"
        "<pre>a &lt; b</pre><p>text</p>"
    )


# -- assistant -------------------------------------------------------------------


async def test_the_assistant_gets_the_earlier_turns_and_the_graph_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[dict[str, str]] = []

    async def settings(_: Any) -> Any:
        return SimpleNamespace(base_url="http://model.example")

    async def allowed(*_: Any) -> None:
        return None

    async def graph(*_: Any) -> dict[str, Any]:
        return {"nodes": [{"id": "1"}]}

    async def chat(messages: list[dict[str, str]]) -> Any:
        sent.extend(messages)
        return SimpleNamespace(content=" Yes. ")

    monkeypatch.setattr(investigation_case, "effective_settings", settings)
    monkeypatch.setattr(investigation_case.engine, "ensure_allowed", lambda *_: None)
    monkeypatch.setattr(investigation_case.engine, "check_rate", lambda *_: None)
    monkeypatch.setattr(investigation_case.tlp, "inference_refusal", allowed)
    monkeypatch.setattr(investigation_case.investigation_read, "graph", graph)
    monkeypatch.setattr(investigation_case, "_context", lambda *_: "NODES")
    monkeypatch.setattr(investigation_case, "build_provider", lambda _: SimpleNamespace(chat=chat))

    answer = await investigation_case.ask(
        cast(Any, None),
        _case(),
        _user(),
        question="And now?",
        node_ids=[],
        history=[("First?", "One.")],
    )

    assert answer == "Yes."
    assert [m["role"] for m in sent] == ["system", "user", "assistant", "user"]
    assert [m["content"] for m in sent[1:3]] == ["First?", "One."]
    assert sent[3]["content"] == "<graph>\nNODES\n</graph>\n\nAnd now?"
    assert "NODES" not in "".join(m["content"] for m in sent[:3])
