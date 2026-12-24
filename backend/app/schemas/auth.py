"""Authentication schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, Field

from app.models.user import AuthSource, Role
from app.schemas.common import StrictModel

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


class LoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class PreferencesUpdate(StrictModel):
    """An analyst's own defaults for the scan page."""

    default_playbook: str | None = Field(default=None, max_length=128)


class PasswordChangeRequest(StrictModel):
    current_password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=MAX_PASSWORD_LENGTH)


class NewSignIn(BaseModel):
    """A recent sign-in to the account from an address or a browser not seen before."""

    id: int
    occurred_at: datetime
    ip_address: str | None
    user_agent: str | None


class CurrentUser(BaseModel):
    id: uuid.UUID
    username: str
    email: str | None
    display_name: str | None
    role: Role
    auth_source: AuthSource
    must_change_password: bool
    mfa_enabled: bool
    mfa_required: bool
    mfa_requirement_reason: str | None
    groups: list[str]
    permissions: list[str]
    default_playbook: str | None = None
    # True while the sign-in legal notice must be accepted before anything else.
    legal_notice_pending: bool = False
    # Both are null for an API key, which has no session to lose.
    session_expires_at: datetime | None = None
    session_idle_seconds: int | None = None
    new_sign_in: NewSignIn | None = None


class LoginResult(BaseModel):
    """Outcome of the first sign-in step.

    When the account has an authenticator, no session is opened: the caller must
    post the challenge token back with a code.
    """

    mfa_required: bool
    challenge_token: str | None
    user: CurrentUser | None


class MfaLoginRequest(StrictModel):
    challenge_token: str = Field(min_length=1, max_length=2048)
    code: str = Field(min_length=6, max_length=32)


class AuthMethods(BaseModel):
    """What the sign-in page should offer."""

    local_enabled: bool
    oidc_enabled: bool
    oidc_label: str = "Single sign-on"
    proxy_enabled: bool
    # Public submission is on and open to this caller's address.
    public_submission: bool = False


class ApiKeyCreate(StrictModel):
    name: str = Field(min_length=1, max_length=128)
    days_valid: int = Field(default=365, ge=1, le=365)
    # Omitted, the key gets the everyday scopes and no administrative one.
    scopes: list[Annotated[str, Field(max_length=64)]] | None = Field(
        default=None, min_length=1, max_length=32
    )


class ApiKeyOut(BaseModel):
    id: uuid.UUID
    name: str
    prefix: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked: bool
    scopes: list[str]


class ApiKeyCreated(ApiKeyOut):
    """Returned once on creation; the token is never retrievable again."""

    token: str


class ConfirmRequest(StrictModel):
    """Either one: the account's password, or a code from its authenticator."""

    password: str | None = Field(default=None, min_length=1, max_length=MAX_PASSWORD_LENGTH)
    code: str | None = Field(default=None, min_length=6, max_length=32)


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    current: bool
