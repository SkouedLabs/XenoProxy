"""A value that cannot be honoured stops the start, with the variable named."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from app.core import config
from app.core.config import ConfigurationError


@pytest.fixture(autouse=True)
def _uncached() -> Iterator[None]:
    config.get_settings.cache_clear()
    yield
    config.get_settings.cache_clear()


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("BACKEND_MASTER_KEY_FILE", "/nope"),
        ("BACKEND_SECRET_KEY_FILE", "/nope"),
        ("BACKEND_REDIS_PASSWORD_FILE", "/nope"),
        ("BACKEND_OIDC_CLIENT_SECRET_FILE", "/nope"),
        ("BACKEND_CUSTOM_CA_FILE", "/nope"),
        ("BACKEND_ANALYZER_MAX_CONCURRENCY", "many"),
        ("BACKEND_ANALYZER_MAX_CONCURRENCY", "-1"),
        ("BACKEND_TRUSTED_PROXY_COUNT", "-1"),
        ("BACKEND_ENVIRONMENT", "staging"),
        ("BACKEND_OIDC_ISSUER", "http://idp.example.com"),
    ],
)
def test_an_invalid_value_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.delenv(variable.removesuffix("_FILE"), raising=False)
    monkeypatch.setenv(variable, value)
    with pytest.raises(ConfigurationError, match=variable):
        config.get_settings()


def test_the_message_does_not_repeat_a_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BACKEND_MASTER_KEY", "do-not-print-me")
    monkeypatch.setenv("BACKEND_DB_PORT", "do-not-print-me-either")
    with pytest.raises(ConfigurationError) as caught:
        config.get_settings()
    assert "do-not-print-me" not in str(caught.value)


def test_an_empty_secret_file_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    empty = tmp_path / "key"
    empty.write_text("\n", encoding="utf-8")
    monkeypatch.delenv("BACKEND_MASTER_KEY")
    monkeypatch.setenv("BACKEND_MASTER_KEY_FILE", str(empty))
    with pytest.raises(ConfigurationError, match="empty file"):
        config.get_settings()


def test_single_sign_on_pinned_to_an_empty_issuer_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BACKEND_OIDC_ENABLED", "true")
    config.get_settings()
    config.get_settings.cache_clear()
    monkeypatch.setenv("BACKEND_OIDC_ISSUER", "")
    with pytest.raises(ConfigurationError, match="BACKEND_OIDC_ISSUER"):
        config.get_settings()


def test_a_deleted_bootstrap_password_file_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BACKEND_BOOTSTRAP_ADMIN_PASSWORD_FILE", "/nope")
    assert not config.get_settings().bootstrap_admin_password


@pytest.mark.parametrize("name", ["MASTER_KEY", "SECRET_KEY"])
def test_a_server_without_a_key_is_refused(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(f"BACKEND_{name}", "")
    with pytest.raises(ConfigurationError, match=name):
        config.get_settings().require_server_secrets()
