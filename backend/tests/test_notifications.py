"""A finished job is announced once, to the right people, and never breaks the job."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from app.models.job import Job, JobStatus, ObservableType, Tlp, Verdict
from app.plugins import webhook
from app.services import app_settings, mailer, notifications
from app.services.settings_sections import NetworkSettings, NotificationsSettings, SmtpSettings


class _Store:
    def __init__(self) -> None:
        self.count = 0
        self.expiry: int | None = None

    async def incr(self, _name: str) -> int:
        self.count += 1
        return self.count

    async def expire(self, _name: str, time: int) -> None:
        self.expiry = time


def _job(**changes: Any) -> Job:
    values: dict[str, Any] = {
        "id": uuid.uuid4(),
        "status": JobStatus.SUCCESS,
        "verdict": Verdict.MALICIOUS,
        "tlp": Tlp.GREEN,
        "observable_value": "bad.example.com",
        "observable_type": ObservableType.DOMAIN,
        "requested_by_name": "alice",
        "finished_at": datetime.now(UTC),
    }
    return Job(**(values | changes))


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    box = SimpleNamespace(posts=[], mails=[], settings={}, down=False)
    box.settings = {
        "notifications": NotificationsSettings(
            enabled=True,
            webhook_enabled=True,
            webhook_url="https://hooks.example.com/x",
            webhook_signing_key="k" * 32,
            email_enabled=True,
            recipients=["soc@example.com"],
        ),
        "smtp": SmtpSettings(),
        "network": NetworkSettings(),
    }

    async def load(_session: Any, name: str) -> Any:
        return box.settings[name]

    async def post_signed(url: str, payload: dict[str, Any], **options: Any) -> Any:
        if box.down:
            raise OSError("connection refused")
        box.posts.append((url, payload, options))
        return SimpleNamespace(ok=True, status_code=200)

    async def send(_smtp: Any, recipients: list[str], subject: str, body: str, **_: Any) -> None:
        box.mails.append((recipients, subject, body))

    monkeypatch.setattr(app_settings, "load", load)
    monkeypatch.setattr(app_settings, "reload", load)
    monkeypatch.setattr(webhook, "post_signed", post_signed)
    monkeypatch.setattr(mailer, "send", send)
    return box


async def _finish(job: Job, store: Any = None) -> None:
    await notifications.job_finished(None, job, store=store)  # type: ignore[arg-type]


async def test_both_channels_carry_the_verdict_and_the_observable(sent: SimpleNamespace) -> None:
    await _finish(_job())
    (_, payload, options) = sent.posts[0]
    assert payload["observable"] == "bad.example.com"
    assert payload["verdict"] == "malicious"
    assert options["signing_key"] == "k" * 32
    assert sent.mails[0][0] == ["soc@example.com"]
    assert "bad.example.com" in sent.mails[0][1]


async def test_nothing_is_sent_below_the_floor(sent: SimpleNamespace) -> None:
    await _finish(_job(verdict=Verdict.SUSPICIOUS))
    assert not sent.posts
    assert not sent.mails


async def test_nothing_is_sent_when_switched_off(sent: SimpleNamespace) -> None:
    sent.settings["notifications"].enabled = False
    await _finish(_job())
    assert not sent.posts


async def test_a_killed_job_is_not_announced(sent: SimpleNamespace) -> None:
    await _finish(_job(status=JobStatus.KILLED))
    assert not sent.posts


async def test_a_red_observable_is_withheld(sent: SimpleNamespace) -> None:
    await _finish(_job(tlp=Tlp.RED))
    assert "bad.example.com" not in str(sent.posts)
    assert "bad.example.com" not in str(sent.mails)


async def test_one_channel_down_does_not_silence_the_other(sent: SimpleNamespace) -> None:
    sent.down = True
    await _finish(_job())
    assert len(sent.mails) == 1


async def test_the_hourly_limit_holds(sent: SimpleNamespace) -> None:
    sent.settings["notifications"].max_per_hour = 2
    store = _Store()
    for _ in range(4):
        await _finish(_job(), store)
    assert len(sent.posts) == 2
    assert store.expiry == 3600


async def test_a_settings_failure_never_reaches_the_job(
    sent: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*_args: Any) -> Any:
        raise RuntimeError("database gone")

    monkeypatch.setattr(app_settings, "reload", broken)
    await _finish(_job())
    assert not sent.posts
