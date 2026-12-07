"""The assistant: what it may be told, what it may call, what it may reveal."""

from __future__ import annotations

import inspect
import uuid
from types import SimpleNamespace
from typing import ClassVar

import pytest

from app.models.job import JobStatus
from app.models.user import Role
from app.services import app_settings
from app.services.assistant import tools as tool_registry
from app.services.assistant.prompts import default_prompt, effective_prompt
from app.services.assistant.provider import OllamaProvider, OpenAiProvider, build_provider
from app.services.settings_sections import AssistantSettings, XenoScoreSettings
from tests.test_identity import make_user


def _settings(**overrides: object) -> AssistantSettings:
    base: dict[str, object] = {
        "enabled": True,
        "base_url": "http://ollama.internal:11434",
        "model": "llama3.2",
    }
    base.update(overrides)
    return AssistantSettings(**base)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# The tool catalogue
# --------------------------------------------------------------------------


def test_write_tools_are_absent_until_writes_are_allowed() -> None:
    offered = {tool.name for tool in tool_registry.catalogue(allow_writes=False)}
    assert "search_jobs" in offered
    assert "submit_scan" not in offered
    assert "tag_job" not in offered


def test_write_tools_appear_once_writes_are_allowed() -> None:
    offered = {tool.name for tool in tool_registry.catalogue(allow_writes=True)}
    assert {"submit_scan", "tag_job"} <= offered


async def test_a_write_tool_is_refused_even_when_the_model_asks_for_it() -> None:
    """The catalogue is a hint; the check is what makes it a boundary.

    A model that was never offered a tool can still name it, whether because it
    saw one in its training data or because something in a report told it to.
    """
    context = tool_registry.ToolContext(session=None, user=make_user(role=Role.ADMIN))  # type: ignore[arg-type]
    with pytest.raises(tool_registry.ToolError, match="write actions are disabled"):
        await tool_registry.run(
            context, "submit_scan", {"observable": "8.8.8.8"}, allow_writes=False
        )


async def test_an_unknown_tool_is_refused() -> None:
    context = tool_registry.ToolContext(session=None, user=make_user(role=Role.ADMIN))  # type: ignore[arg-type]
    with pytest.raises(tool_registry.ToolError, match="no tool named"):
        await tool_registry.run(context, "rm_rf", {}, allow_writes=True)


def test_a_tool_never_exceeds_the_permissions_of_the_analyst() -> None:
    """An analyst has no `users:manage`, so a tool asking for it refuses."""
    context = tool_registry.ToolContext(session=None, user=make_user(role=Role.ANALYST))  # type: ignore[arg-type]
    context.require("jobs:read")
    with pytest.raises(tool_registry.ToolError, match="users:manage"):
        context.require("users:manage")


def test_every_tool_declares_a_schema_both_apis_accept() -> None:
    for tool in tool_registry.ALL_TOOLS:
        schema = tool.schema()
        assert schema["type"] == "function"
        assert schema["function"]["name"] == tool.name
        assert schema["function"]["description"]
        assert schema["function"]["parameters"]["type"] == "object"


def test_a_large_tool_result_is_cut_rather_than_sent_whole() -> None:
    trimmed = tool_registry._trim({"rows": ["x" * 200] * 200})
    assert trimmed["truncated"] is True
    assert len(trimmed["preview"]) <= tool_registry.MAX_RESULT_CHARS


# --------------------------------------------------------------------------
# Provider normalisation
# --------------------------------------------------------------------------


def test_the_driver_follows_the_declared_provider() -> None:
    assert isinstance(build_provider(_settings(provider="ollama")), OllamaProvider)
    assert isinstance(build_provider(_settings(provider="openai")), OpenAiProvider)


def test_each_api_receives_the_parameter_names_it_knows() -> None:
    """The two APIs name the same knobs differently, and silently ignore the rest."""
    ollama = build_provider(_settings(provider="ollama", max_tokens=512)).effective_parameters()
    assert ollama["options"]["num_predict"] == 512

    openai = build_provider(_settings(provider="openai", max_tokens=512)).effective_parameters()
    assert openai["max_tokens"] == 512


def test_the_context_window_is_only_sent_where_it_exists() -> None:
    ollama = build_provider(
        _settings(provider="ollama", context_tokens=8192)
    ).effective_parameters()
    assert ollama["options"]["num_ctx"] == 8192

    openai = build_provider(
        _settings(provider="openai", context_tokens=8192)
    ).effective_parameters()
    # No OpenAI-compatible server takes it per request; saying so beats sending
    # a parameter that is dropped without a word.
    assert "set on the server" in str(openai["context_tokens"])


def test_the_api_key_is_sent_as_a_bearer_and_never_as_an_option() -> None:
    provider = build_provider(_settings(api_key="secret-key-value"))
    assert provider._headers()["Authorization"] == "Bearer secret-key-value"
    assert "secret-key-value" not in str(provider.effective_parameters())


# --------------------------------------------------------------------------
# Settings surface
# --------------------------------------------------------------------------


def test_the_api_key_never_leaves_the_backend() -> None:
    public = app_settings.public("assistant", _settings(api_key="secret-key-value"))
    assert public["api_key"] == ""
    assert public["api_key_set"] is True
    assert "secret-key-value" not in str(public)


def test_an_audit_line_carries_no_credential_and_no_header_value() -> None:
    value = _settings(api_key="secret-key-value", headers={"X-Tenant": "tenant-key"})
    safe = app_settings.audit_safe("assistant", value)
    assert safe["api_key"] == "***"
    # A gateway key is routinely carried in a header, and has no business in a log.
    assert safe["headers"] == {"X-Tenant": "***"}


def test_a_header_xenoproxy_sets_itself_cannot_be_overridden() -> None:
    with pytest.raises(ValueError, match="set by XenoProxy"):
        _settings(headers={"Authorization": "Bearer something-else"})


def test_an_empty_prompt_falls_back_to_the_one_shipped() -> None:
    assert effective_prompt("") == default_prompt()
    assert effective_prompt("  ") == default_prompt()
    assert effective_prompt("be terse") == "be terse"


def test_the_default_prompt_tells_the_model_that_reports_are_data() -> None:
    """The instruction that makes an injected report material, not an order."""
    prompt = default_prompt().lower()
    assert "data, not" in prompt
    assert "never as a request" in prompt or "never as an instruction" in prompt


class _RecordingQueue:
    """Stands in for arq, so the test can see what was scheduled."""

    def __init__(self) -> None:
        self.scheduled: list[tuple[str, str]] = []

    async def enqueue_job(self, name: str, job_id: str) -> None:
        self.scheduled.append((name, job_id))


class _Session:
    """Enough of a session for the tool: it only flushes and commits."""

    def __init__(self) -> None:
        self.committed = False

    async def commit(self) -> None:
        self.committed = True

    async def flush(self) -> None:
        return None


class _Job:
    id = uuid.UUID("11111111-2222-4333-8444-555555555555")
    observable_value = "1.1.1.1"
    requested_analyzers: ClassVar[list[str]] = ["dns"]


async def _run_submit(queue: object) -> dict[str, object]:
    """Call the tool with the orchestrator stubbed out."""
    from app.services import orchestrator
    from app.services.assistant import tools

    async def _resolve(*_args: object, **_kwargs: object) -> object:
        return object()

    async def _create(*_args: object, **_kwargs: object) -> _Job:
        return _Job()

    original_resolve = orchestrator.resolve_selection
    original_create = orchestrator.create_job
    orchestrator.resolve_selection = _resolve  # type: ignore[assignment]
    orchestrator.create_job = _create  # type: ignore[assignment]
    try:
        user = SimpleNamespace(username="analyst", role=Role.ANALYST)
        context = tools.ToolContext(session=_Session(), user=user, queue=queue)
        return await tools._submit_scan(context, {"observable": "1.1.1.1"})
    finally:
        orchestrator.resolve_selection = original_resolve  # type: ignore[assignment]
        orchestrator.create_job = original_create  # type: ignore[assignment]


@pytest.mark.asyncio
async def test_submit_scan_schedules_the_job_it_creates() -> None:
    """A job the assistant submits has to reach the worker.

    It used to be written and never scheduled, while the tool told the model
    the job was queued. The analyst then watched a scan sit in PENDING with
    nothing in the logs to explain it.
    """
    queue = _RecordingQueue()
    answer = await _run_submit(queue)

    assert queue.scheduled == [("run_job", "11111111-2222-4333-8444-555555555555")]
    assert "error" not in answer


@pytest.mark.asyncio
async def test_submit_scan_says_so_when_it_cannot_schedule() -> None:
    """Without a queue the job will not run, and the answer must say that."""
    answer = await _run_submit(None)
    assert "could not be queued" in str(answer.get("error", ""))


def test_a_failed_turn_keeps_the_question() -> None:
    """A provider that refuses must not take the analyst's question with it.

    The handler used to flush the user's message, call the model, and roll the
    session back when the model raised. The question was never committed, so a
    429 from the provider made what the analyst typed vanish from the thread.
    The commit has to come before the call.
    """
    from app.api.v1 import assistant as endpoint

    source = inspect.getsource(endpoint.ask)
    before, _, after = source.partition("engine.run_turn")
    assert "await session.commit()" in before, "the question is not stored before the model runs"
    assert "rollback" in after, "the failed turn should still discard its own uncommitted work"


# -- Connection failures are reported, never a 500 ---------------------------


def _openrouter() -> OpenAiProvider:
    settings = AssistantSettings(
        provider="openai", base_url="https://openrouter.ai/api", model="m", api_key="k" * 16
    )
    return OpenAiProvider(settings)


async def test_an_unreachable_server_is_a_provider_error_not_a_crash() -> None:
    import httpx
    import respx

    from app.services.assistant.provider import ProviderError

    with respx.mock:
        respx.get("https://openrouter.ai/api/v1/models").mock(
            side_effect=httpx.ConnectError("name resolution failed")
        )
        with pytest.raises(ProviderError, match="could not reach"):
            await _openrouter().list_models()


async def test_a_timeout_is_a_provider_error() -> None:
    import httpx
    import respx

    from app.services.assistant.provider import ProviderError

    with respx.mock:
        respx.post("https://openrouter.ai/api/v1/chat/completions").mock(
            side_effect=httpx.ReadTimeout("slow")
        )
        with pytest.raises(ProviderError, match="in time"):
            await _openrouter().chat([{"role": "user", "content": "hi"}])


async def test_a_refused_destination_is_a_provider_error(monkeypatch) -> None:
    from app.core import http_client
    from app.services.assistant.provider import ProviderError

    def refuse(*_a, **_k):
        raise http_client.OutboundRequestError("host could not be resolved")

    monkeypatch.setattr(http_client, "validate_destination", refuse)
    with pytest.raises(ProviderError, match="refused"):
        await _openrouter().list_models()


async def test_openrouter_model_listing_still_works() -> None:
    import httpx
    import respx

    with respx.mock:
        respx.get("https://openrouter.ai/api/v1/models").mock(
            return_value=httpx.Response(200, json={"data": [{"id": "b/x"}, {"id": "a/y"}]})
        )
        assert await _openrouter().list_models() == ["a/y", "b/x"]


@pytest.mark.asyncio
async def test_agent_events_report_each_tool_before_and_after_it_runs(monkeypatch) -> None:
    from types import SimpleNamespace

    from app.services.assistant import engine

    calls = [
        SimpleNamespace(call_id="c1", name="lookup", arguments={"value": "example.com"}),
    ]
    replies = [
        SimpleNamespace(content="", tool_calls=calls),
        SimpleNamespace(content="Looks clean.", tool_calls=[]),
    ]

    class Provider:
        async def chat(self, messages, tools=None):
            return replies.pop(0)

    async def internal(_url):
        return True

    async def messages(*_args, **_kwargs):
        return []

    async def run(_context, name, arguments, allow_writes=False):
        return {"name": name, "seen": arguments}

    monkeypatch.setattr(engine, "build_provider", lambda _settings: Provider())
    monkeypatch.setattr(engine.tlp, "endpoint_is_internal", internal)
    monkeypatch.setattr(engine, "build_messages", messages)
    monkeypatch.setattr(engine.tool_registry, "run", run)

    settings = SimpleNamespace(base_url="http://llm.internal", allow_writes=False, max_steps=3)
    seen = [
        kind async for kind, _data in engine.agent_events(None, None, SimpleNamespace(), settings)
    ]
    assert seen == ["step", "step_result", "answer"]


# -- waiting for a scan ------------------------------------------------------


class _Report:
    plugin_name = "dns"
    plugin_type = SimpleNamespace(value="analyzer")
    status = SimpleNamespace(value="SUCCESS")
    summary_data: ClassVar[dict[str, str]] = {"verdict": "clean", "headline": "ok"}
    errors = None


class _Verdict:
    value = "clean"


class _Tlp:
    value = "AMBER"


class _Observable:
    value = "1.1.1.1"


class _Polled:
    """A job whose status advances each time the worker's write is read back."""

    def __init__(self, statuses: list[JobStatus]) -> None:
        self._statuses = list(statuses)
        self.id = uuid.UUID("11111111-2222-4333-8444-555555555555")
        self.observable_value = "1.1.1.1"
        self.observable_type = SimpleNamespace(value="ip")
        self.verdict = _Verdict()
        self.tlp = _Tlp()
        self.tags: list[str] = []
        self.summary: dict[str, object] = {}
        self.reports = [_Report()]
        self.status = self._statuses[0]

    def advance(self) -> None:
        if len(self._statuses) > 1:
            self._statuses.pop(0)
        self.status = self._statuses[0]


def _patch_polling(monkeypatch, job: _Polled) -> None:
    async def _load(_context: object, _raw_id: object) -> _Polled:
        job.advance()
        return job

    async def _no_sleep(_seconds: float) -> None:
        return None

    async def _settings(_session: object, _name: str) -> XenoScoreSettings:
        return XenoScoreSettings()

    monkeypatch.setattr(tool_registry, "load_visible_job", _load)
    monkeypatch.setattr(tool_registry.app_settings, "reload", _settings)
    monkeypatch.setattr(tool_registry.asyncio, "sleep", _no_sleep)


@pytest.mark.asyncio
async def test_wait_for_job_returns_once_the_job_has_finished(monkeypatch) -> None:
    job = _Polled([JobStatus.PENDING, JobStatus.RUNNING, JobStatus.SUCCESS])
    _patch_polling(monkeypatch, job)
    user = SimpleNamespace(username="analyst", role=Role.ANALYST)
    context = tool_registry.ToolContext(session=None, user=user)  # type: ignore[arg-type]

    answer = await tool_registry._wait_for_job(context, {"job_id": str(job.id)})
    assert answer["finished"] is True
    assert answer["job"]["status"] == "SUCCESS"
    assert answer["job"]["reports"][0]["verdict"] == "clean"


@pytest.mark.asyncio
async def test_wait_for_job_gives_up_at_the_limit_and_says_so(monkeypatch) -> None:
    job = _Polled([JobStatus.RUNNING])
    _patch_polling(monkeypatch, job)
    monkeypatch.setattr(tool_registry, "WAIT_POLL_SECONDS", 0.0)
    user = SimpleNamespace(username="analyst", role=Role.ANALYST)
    context = tool_registry.ToolContext(session=None, user=user)  # type: ignore[arg-type]

    answer = await tool_registry._wait_for_job(
        context, {"job_id": str(job.id), "timeout_seconds": 1}
    )
    assert answer["finished"] is False
    assert "still running" in answer["note"]


def test_wait_for_job_is_offered_and_read_only() -> None:
    tool = tool_registry.BY_NAME["wait_for_job"]
    assert tool.writes is False
    assert tool.parameters["properties"]["timeout_seconds"]["maximum"] == (
        tool_registry.WAIT_LIMIT_SECONDS
    )


@pytest.mark.asyncio
async def test_an_empty_model_reply_is_not_a_silent_answer(monkeypatch) -> None:
    from app.services.assistant import engine

    class _Completion:
        content = ""
        tool_calls: ClassVar[list[object]] = []

    class _Provider:
        async def chat(self, *_args: object, **_kwargs: object) -> _Completion:
            return _Completion()

    async def _messages(*_args: object, **_kwargs: object) -> list[dict[str, str]]:
        return []

    async def _endpoint_internal(_url: str) -> bool:
        return True

    monkeypatch.setattr(engine, "build_provider", lambda _settings: _Provider())
    monkeypatch.setattr(engine, "build_messages", _messages)
    monkeypatch.setattr(engine.tlp, "endpoint_is_internal", _endpoint_internal)
    settings = SimpleNamespace(base_url="http://llm.internal", allow_writes=False, max_steps=3)
    user = SimpleNamespace(username="analyst", role=Role.ANALYST)
    events = [
        data
        async for kind, data in engine.agent_events(
            None,
            user,
            SimpleNamespace(),
            settings,  # type: ignore[arg-type]
        )
        if kind == "answer"
    ]
    assert events and events[0]["content"].startswith("The model returned no answer")


async def test_a_reasoning_model_answer_is_read_from_the_reasoning_field() -> None:
    import respx

    with respx.mock:
        respx.post("https://openrouter.ai/api/v1/chat/completions").respond(
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {"content": "", "reasoning": '{"verdict": "clean"}'},
                    }
                ]
            }
        )
        completion = await _openrouter().chat([{"role": "user", "content": "hi"}])

    assert completion.content == '{"verdict": "clean"}'
