"""Plugin alerts: how a failure is read, and which sources are reported."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.services import plugin_alerts

SEEN = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)


def _plugin(
    name: str,
    *,
    enabled: bool = True,
    missing: list[str] | None = None,
    health_ok: bool | None = None,
    health_detail: str | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        name=name,
        label=name.title(),
        plugin_type="analyzer",
        enabled=enabled,
        missing_secrets=missing or [],
        health_ok=health_ok,
        health_detail=health_detail,
        health_checked_at=SEEN,
    )


def _patch_runs(monkeypatch: pytest.MonkeyPatch, runs: dict[str, dict]) -> None:
    async def fake(_session: object, names: set[str], _since: datetime) -> dict[str, dict]:
        return {name: run for name, run in runs.items() if name in names}

    monkeypatch.setattr(plugin_alerts, "_run_failures", fake)


async def _alerts(plugins: list[SimpleNamespace], days: int = 7) -> list[plugin_alerts.Alert]:
    return await plugin_alerts.alerts(None, plugins, days)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        ("Provider refused the request: 401 Unauthorized", "credentials"),
        ("HTTP 403 Forbidden", "credentials"),
        ("Invalid API key", "credentials"),
        ("missing credential: api_key", "credentials"),
        ("HTTP 429 Too Many Requests", "quota"),
        ("Daily quota exceeded for this API key", "quota"),
        ("The provider timed out after 30s.", "failing"),
        ("Internal error: KeyError", "failing"),
        (None, "failing"),
    ],
)
def test_a_failure_is_read_as_credentials_quota_or_plain_failure(
    error: str | None, kind: str
) -> None:
    assert plugin_alerts.classify(error) == kind


async def test_a_source_that_keeps_failing_is_reported_with_its_last_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job = uuid.uuid4()
    _patch_runs(
        monkeypatch,
        {
            "virustotal": {
                "failures": 4,
                "runs": 5,
                "jobs": 3,
                "last_seen": SEEN,
                "error": "401 Unauthorized",
                "job_id": job,
            }
        },
    )
    found = await _alerts([_plugin("virustotal")])
    assert [(a.plugin, a.kind, a.severity) for a in found] == [
        ("virustotal", "credentials", "critical")
    ]
    assert (found[0].failures, found[0].runs, found[0].jobs) == (4, 5, 3)
    assert found[0].last_error == "401 Unauthorized"
    assert found[0].last_job_id == job


async def test_a_source_nobody_enabled_is_never_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_runs(monkeypatch, {"shodan": {"failures": 2, "runs": 2, "jobs": 2, "last_seen": SEEN}})
    found = await _alerts([_plugin("shodan", enabled=False, missing=["api_key"])])
    assert found == []


async def test_an_enabled_source_without_its_credential_is_critical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_runs(monkeypatch, {})
    found = await _alerts([_plugin("greynoise", missing=["api_key"])])
    assert [(a.kind, a.severity) for a in found] == [("missing_credentials", "critical")]
    assert "api_key" in found[0].message


async def test_a_failed_probe_is_shown_only_when_no_real_run_explains_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plugin = _plugin("otx", health_ok=False, health_detail="HTTP 500")
    _patch_runs(monkeypatch, {})
    found = await _alerts([plugin])
    assert [(a.kind, a.last_error) for a in found] == [("health_probe", "HTTP 500")]

    _patch_runs(
        monkeypatch,
        {"otx": {"failures": 1, "runs": 1, "jobs": 1, "last_seen": SEEN, "error": "HTTP 500"}},
    )
    found = await _alerts([plugin])
    assert [a.kind for a in found] == ["failing"]


async def test_critical_alerts_come_before_warnings_and_newest_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    older = datetime(2026, 12, 7, 9, 0, tzinfo=UTC)
    _patch_runs(
        monkeypatch,
        {
            "a": {"failures": 1, "runs": 1, "jobs": 1, "last_seen": SEEN, "error": "timed out"},
            "b": {"failures": 1, "runs": 1, "jobs": 1, "last_seen": older, "error": "timed out"},
            "c": {"failures": 1, "runs": 1, "jobs": 1, "last_seen": older, "error": "403"},
        },
    )
    found = await _alerts([_plugin("a"), _plugin("b"), _plugin("c")])
    assert [a.plugin for a in found] == ["c", "a", "b"]


def test_a_long_error_is_clipped_and_flattened() -> None:
    clipped = plugin_alerts._clip("x" * 500 + "\n second line")
    assert clipped is not None
    assert len(clipped) == plugin_alerts.ERROR_LENGTH
    assert "\n" not in clipped
    assert plugin_alerts._clip("") is None
