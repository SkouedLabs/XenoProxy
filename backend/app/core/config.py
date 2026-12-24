"""Single source of configuration for the backend, loaded from the environment."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ConfigurationError(RuntimeError):
    """The environment asks for something the application cannot honour."""


def _read_secret_file(variable: str, path: str) -> str:
    candidate = Path(path)
    if not candidate.is_file():
        raise ValueError(f"{variable} names a file that does not exist: {path}")
    try:
        value = candidate.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"{variable} names a file that cannot be read: {path}") from exc
    if not value:
        raise ValueError(f"{variable} names an empty file: {path}")
    return value


class Settings(BaseSettings):
    """Backend settings. Every value comes from a BACKEND_ prefixed variable."""

    model_config = SettingsConfigDict(
        env_prefix="BACKEND_", extra="ignore", hide_input_in_errors=True
    )

    environment: Literal["development", "production"] = "production"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    public_url: str = "http://localhost:8099"
    docs_enabled: bool = True

    db_host: str = "database"
    db_port: int = Field(5432, ge=1, le=65535)
    db_name: str = "xenoproxy"
    db_user: str = "xenoproxy_app"
    db_password: str = ""
    db_password_file: str | None = None
    # Set, the connection uses TLS and verifies the server against this bundle.
    db_ssl_ca_file: str | None = None
    # The account the application runs as, created by the `migrate` command. Only
    # that command reads these two.
    db_runtime_user: str = ""
    db_runtime_password: str = ""
    db_runtime_password_file: str | None = None

    redis_host: str = "queue"
    redis_port: int = Field(6379, ge=1, le=65535)
    redis_db: int = Field(0, ge=0)
    redis_password: str = ""
    redis_password_file: str | None = None

    secret_key: str = ""
    secret_key_file: str | None = None
    master_key: str = ""
    master_key_file: str | None = None

    # Pinnable so a deployment can decide the two-factor policy without the
    # interface, which an account that still owes an enrolment cannot reach.
    require_mfa_for_all: bool = False
    require_mfa_for_admins: bool = True

    session_idle_minutes: int = Field(60, ge=1)
    session_absolute_hours: int = Field(8, ge=1)

    bootstrap_admin_username: str = "admin"
    # Generated into the secrets volume on first boot and read through the
    # *_FILE variant, so no credential sits in docker-compose.yml or in an
    # environment variable that `docker inspect` would show. An explicit value
    # wins, which is how an operator chooses their own.
    bootstrap_admin_password: str = ""
    bootstrap_admin_password_file: str | None = None

    trusted_proxy_count: int = Field(1, ge=0)
    proxy_auth_enabled: bool = False
    proxy_auth_user_header: str = "X-Remote-User"
    proxy_auth_email_header: str = "X-Remote-Email"
    proxy_auth_groups_header: str = "X-Remote-Groups"

    oidc_enabled: bool = False
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str = ""
    oidc_client_secret_file: str | None = None
    oidc_scopes: str = "openid profile email"
    oidc_admin_group: str = "xenoproxy-admins"
    oidc_auto_provision: bool = True

    # Unset means the settings page decides; `LdapSettings` holds the defaults
    # and the rules, so both sources are validated the same way.
    ldap_enabled: bool | None = None
    ldap_label: str | None = None
    ldap_server_url: str | None = None
    ldap_start_tls: bool | None = None
    ldap_timeout: int | None = None
    ldap_bind_dn: str | None = None
    ldap_bind_password: str | None = None
    ldap_bind_password_file: str | None = None
    ldap_user_base_dn: str | None = None
    ldap_user_filter: str | None = None
    ldap_username_attr: str | None = None
    ldap_display_name_attr: str | None = None
    ldap_email_attr: str | None = None
    ldap_group_mode: str | None = None
    ldap_group_base_dn: str | None = None
    ldap_group_filter: str | None = None
    ldap_group_name_attr: str | None = None
    ldap_admin_group: str | None = None
    ldap_auto_provision: bool | None = None

    # Analyzer plugins are loaded from this directory, which is a mounted volume.
    # A plugin runs with the backend's privileges, so installing one is an
    # administrator action; set plugins_enabled to false to forbid it entirely.
    plugins_enabled: bool = True
    plugins_dir: str = "/app/plugins"
    # Samples an analyst submitted. Separate from the plugins volume: one
    # holds code the backend imports, the other holds bytes it must never
    # execute, and they should not share a mount.
    uploads_dir: str = "/app/uploads"
    plugins_upload_enabled: bool = True
    # YARA rulesets for the local scanner. `custom/` holds rules the operator
    # drops in (mount a host folder here to manage them in place); `sources/`
    # holds public rulesets pulled from the interface. The API reads this
    # directory, only the worker writes to it.
    yara_rules_dir: str = "/app/yara_rules"
    # Imported reference lists (Tranco, NSRL) and their import folder.
    score_lists_dir: str = "/app/score_lists"
    yara_pull_enabled: bool = True
    # Password breach check. Off by default: it sends the first 5 hex characters of a
    # SHA-1 hash to api.pwnedpasswords.com (k-anonymity). The password itself never leaves.
    hibp_passwords_enabled: bool = False
    # Local sanctions designations for crypto addresses (plain lists or OFAC SDN XML).
    crypto_intel_dir: str = "/app/crypto_intel"

    analyzer_default_timeout_seconds: int = Field(60, ge=1)
    analyzer_max_concurrency: int = Field(8, ge=1)
    allow_private_targets: bool = False

    outbound_proxy_url: str | None = None
    custom_ca_file: str | None = None

    # Browser screenshots. Off unless the deployment runs the screenshot service;
    # the token is the shared secret between the worker and that service.
    capture_enabled: bool = False
    capture_service_url: str = "http://screenshot:8080"
    capture_token: str = ""
    capture_token_file: str | None = None

    cors_origins: str = ""
    max_body_bytes: int = Field(2097152, ge=1)
    max_upload_bytes: int = Field(20 * 1024 * 1024, ge=1)

    @field_validator("public_url")
    @classmethod
    def _strip_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("oidc_issuer")
    @classmethod
    def _https_issuer(cls, value: str | None) -> str | None:
        # The same rule as the settings page: keys fetched over plain HTTP
        # authenticate nobody.
        if value and not value.strip().startswith("https://"):
            raise ValueError("the issuer must be an https:// address")
        return value

    @field_validator("db_ssl_ca_file", "custom_ca_file")
    @classmethod
    def _existing_file(cls, value: str | None) -> str | None:
        if value and not Path(value).is_file():
            raise ValueError(f"this file does not exist: {value}")
        return value

    @model_validator(mode="after")
    def _load_secret_files(self) -> Settings:
        pairs = (
            ("db_password", "db_password_file"),
            ("db_runtime_password", "db_runtime_password_file"),
            ("secret_key", "secret_key_file"),
            ("master_key", "master_key_file"),
            ("bootstrap_admin_password", "bootstrap_admin_password_file"),
            ("redis_password", "redis_password_file"),
            ("oidc_client_secret", "oidc_client_secret_file"),
            ("ldap_bind_password", "ldap_bind_password_file"),
            ("capture_token", "capture_token_file"),
        )
        for field, file_field in pairs:
            path = getattr(self, file_field)
            if path and not getattr(self, field):
                # Operators are told to delete this one after the first sign-in.
                if field == "bootstrap_admin_password" and not Path(path).is_file():
                    continue
                variable = f"BACKEND_{file_field.upper()}"
                object.__setattr__(self, field, _read_secret_file(variable, path))
        return self

    @model_validator(mode="after")
    def _complete_oidc(self) -> Settings:
        """Refuse single sign-on switched on here with a part pinned to nothing.

        A part that is not set here at all may still come from the settings page.
        """
        if not self.oidc_enabled:
            return self
        for name in ("oidc_issuer", "oidc_client_id", "oidc_client_secret"):
            if self.managed_by_environment(name) and not getattr(self, name):
                raise ValueError(
                    f"BACKEND_OIDC_ENABLED is true but BACKEND_{name.upper()} is empty"
                )
        return self

    @model_validator(mode="after")
    def _complete_ldap(self) -> Settings:
        """Hold the directory variables to the rules of the settings page."""
        from app.services.settings_sections import LdapSettings

        pinned = {
            field: value
            for field in LdapSettings.model_fields
            if (value := getattr(self, f"ldap_{field}")) is not None
        }
        # Encryption depends on both, so one source has to decide them together.
        if "start_tls" in pinned and "server_url" not in pinned:
            raise ValueError("BACKEND_LDAP_START_TLS needs BACKEND_LDAP_SERVER_URL beside it")
        if pinned.get("enabled"):
            for field in ("server_url", "user_base_dn"):
                if pinned.get(field) == "":
                    raise ValueError(
                        f"BACKEND_LDAP_ENABLED is true but BACKEND_LDAP_{field.upper()} is empty"
                    )
        try:
            LdapSettings.model_validate(pinned)
        except ValidationError as exc:
            # The rejected input may be the bind password: only the reason is kept.
            raise ValueError(
                "; ".join(
                    f"BACKEND_LDAP_{str((*error['loc'], 'server_url')[0]).upper()}: "
                    f"{error['msg'].removeprefix('Value error, ')}"
                    for error in exc.errors(include_input=False, include_url=False)
                )
            ) from None
        return self

    def require_server_secrets(self) -> None:
        """Refuse to serve without the keys that sign and seal.

        An empty key is still a valid HMAC key, one that anybody can use. The
        one-shot commands run without them, so this is not a field constraint.
        """
        for name in ("secret_key", "master_key"):
            if not getattr(self, name):
                variable = f"BACKEND_{name.upper()}"
                raise ConfigurationError(f"set {variable} or {variable}_FILE")

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+asyncpg://{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )

    @property
    def redis_url(self) -> str:
        credentials = f":{self.redis_password}@" if self.redis_password else ""
        return f"redis://{credentials}{self.redis_host}:{self.redis_port}/{self.redis_db}"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    def managed_by_environment(self, name: str) -> bool:
        """Report whether an admin-editable setting is pinned by the environment."""
        key = f"BACKEND_{name.upper()}"
        return key in os.environ or f"{key}_FILE" in os.environ


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    try:
        return Settings()
    except ValidationError as exc:
        problems = []
        for error in exc.errors(include_input=False, include_url=False, include_context=False):
            name = "_".join(str(part) for part in error["loc"]).upper()
            message = error["msg"].removeprefix("Value error, ")
            problems.append(f"BACKEND_{name}: {message}" if name else message)
        raise ConfigurationError("; ".join(problems)) from None
