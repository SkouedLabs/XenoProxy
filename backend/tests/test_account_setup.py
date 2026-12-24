"""An account still being set up reaches nothing but its own setup."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.api import deps
from app.core.errors import ForbiddenError
from app.models.user import Role, User
from app.services import auth, legal, mfa, settings_store


async def _no(*_args: Any) -> bool:
    return False


async def _yes(*_args: Any) -> bool:
    return True


@pytest.mark.parametrize("permission", ["jobs:read", "analyzers:read", "keys:manage"])
async def test_an_initial_password_blocks_every_permission(
    permission: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mfa, "enrolment_pending", _no)
    monkeypatch.setattr(legal, "pending_for", _no)
    user = SimpleNamespace(role=Role.ADMIN, must_change_password=True)
    with pytest.raises(ForbiddenError) as raised:
        await deps.require(permission)(user, object(), None)  # type: ignore[arg-type]
    assert raised.value.code == "PASSWORD_CHANGE_REQUIRED"


async def test_a_missing_second_factor_blocks_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mfa, "enrolment_pending", _yes)
    monkeypatch.setattr(legal, "pending_for", _no)
    user = SimpleNamespace(role=Role.ADMIN, must_change_password=False)
    with pytest.raises(ForbiddenError) as raised:
        await deps.require("jobs:read")(user, object(), None)  # type: ignore[arg-type]
    assert raised.value.code == "MFA_ENROLMENT_REQUIRED"


async def test_the_first_administrator_must_change_the_generated_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings_store, "get", _no)
    monkeypatch.setattr(
        auth,
        "get_settings",
        lambda: SimpleNamespace(
            bootstrap_admin_username="admin", bootstrap_admin_password="generated-passphrase-1"
        ),
    )
    added: list[User] = []

    class _Session:
        async def execute(self, _statement: Any) -> Any:
            return SimpleNamespace(scalar_one_or_none=lambda: None)

        def add(self, item: User) -> None:
            added.append(item)

        async def flush(self) -> None:
            return None

    await auth.ensure_bootstrap_admin(_Session())  # type: ignore[arg-type]
    assert added[0].must_change_password is True


@pytest.mark.parametrize("same_name", [True, False], ids=["same-name", "renamed"])
async def test_a_later_start_ignores_the_bootstrap_account(
    same_name: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        auth,
        "get_settings",
        lambda: SimpleNamespace(
            bootstrap_admin_username="admin", bootstrap_admin_password="another-passphrase-2"
        ),
    )
    administrator = User(username="admin" if same_name else "alice", role=Role.ADMIN)
    administrator.password_hash = "unchanged"

    class _Session:
        async def execute(self, statement: Any) -> Any:
            by_role = "users.role =" in str(statement)
            found = administrator if by_role or same_name else None
            return SimpleNamespace(scalar_one_or_none=lambda: found)

        def add(self, _item: User) -> None:
            pytest.fail("a second administrator was created")

    await auth.ensure_bootstrap_admin(_Session())  # type: ignore[arg-type]
    assert administrator.password_hash == "unchanged"
