"""Common passwords are refused, including a common word dressed with digits."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.core.config import ConfigurationError
from app.core.errors import ValidationFailedError
from app.services import auth
from app.services.password_policy import assert_acceptable


@pytest.mark.parametrize(
    "password",
    [
        "password1234",
        "password123456",
        "Password123456!",
        "passwordpassword",
        "administrator123",
        "motdepasse123",
        "qwertyuiop12",
        "123456789012",
    ],
)
def test_a_common_password_is_refused(password: str) -> None:
    with pytest.raises(ValidationFailedError):
        assert_acceptable(password)


@pytest.mark.parametrize(
    "password",
    ["correct horse battery staple zebra", "quiet river " * 7, "Un été à Besançon, près du pont"],
)
def test_a_long_passphrase_is_accepted(password: str) -> None:
    assert_acceptable(password)


class _EmptyDatabase:
    async def execute(self, _statement: Any) -> Any:
        return SimpleNamespace(scalar_one_or_none=lambda: None)


@pytest.mark.parametrize("password", ["", "short", "password123456"])
async def test_the_first_start_refuses_a_missing_or_weak_password(
    monkeypatch: pytest.MonkeyPatch, password: str
) -> None:
    settings = SimpleNamespace(bootstrap_admin_username="admin", bootstrap_admin_password=password)
    monkeypatch.setattr(auth, "get_settings", lambda: settings)
    with pytest.raises(ConfigurationError) as caught:
        await auth.ensure_bootstrap_admin(_EmptyDatabase())  # type: ignore[arg-type]
    assert not password or password not in str(caught.value)


async def test_the_reset_command_applies_the_policy() -> None:
    with pytest.raises(ValidationFailedError):
        await auth.reset_bootstrap_admin(_EmptyDatabase(), "short")  # type: ignore[arg-type]
