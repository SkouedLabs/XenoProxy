"""Every setting is documented, and setting it in `.env` has an effect."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from app.core.config import Settings

ROOT = Path(__file__).resolve().parents[2]

# Wiring between the containers: docker-compose.yml fixes it, `.env` does not change it.
FIXED_BY_COMPOSE = {
    "environment",
    "docs_enabled",
    "db_host",
    "db_port",
    "db_name",
    "db_user",
    "db_password",
    "db_ssl_ca_file",
    "db_runtime_user",
    "db_runtime_password",
    "redis_host",
    "redis_port",
    "redis_db",
    "redis_password",
    "secret_key",
    "master_key",
    "plugins_dir",
    "uploads_dir",
    "yara_rules_dir",
    "score_lists_dir",
    "crypto_intel_dir",
    "capture_service_url",
    "capture_token",
}
# Reaches the container from another name, so that one variable serves two services.
RENAMED = {
    "bootstrap_admin_username": "XENOPROXY_ADMIN_USERNAME",
    "bootstrap_admin_password": "XENOPROXY_ADMIN_PASSWORD",
    "capture_enabled": "XENOPROXY_CAPTURES",
}
# Settings the worker reads as well as the API.
SHARED_WITH_THE_WORKER = {
    "log_level",
    "public_url",
    "allow_private_targets",
    "analyzer_max_concurrency",
    "analyzer_default_timeout_seconds",
    "plugins_enabled",
    "yara_pull_enabled",
    "outbound_proxy_url",
    "custom_ca_file",
    "max_upload_bytes",
}

NAMES = [name for name in Settings.model_fields if not name.endswith("_file")]
FILE_NAMES = [name for name in Settings.model_fields if name.endswith("_file")]


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _variable(name: str) -> str:
    return RENAMED.get(name, f"BACKEND_{name.upper()}")


def _service_environment(service: str) -> dict[str, str | None]:
    compose = yaml.safe_load(_read("docker-compose.yml"))
    return dict(compose["services"][service]["environment"])


def _follows_dotenv(environment: dict[str, str | None], name: str) -> bool:
    key = f"BACKEND_{name.upper()}"
    if key not in environment:
        return False
    value = environment[key]
    return value is None or f"${{{_variable(name)}:-" in value


@pytest.mark.parametrize("document", [".env.example", "docs/configuration.md"])
def test_every_setting_is_documented(document: str) -> None:
    text = _read(document)
    missing = [
        _variable(name)
        for name in NAMES + FILE_NAMES
        if not re.search(rf"\b{_variable(name)}\b", text)
    ]
    assert missing == []


@pytest.mark.parametrize("document", [".env.example", "docs/configuration.md"])
def test_no_unknown_setting_is_documented(document: str) -> None:
    known = {f"BACKEND_{name.upper()}" for name in Settings.model_fields}
    assert set(re.findall(r"\bBACKEND_[A-Z0-9_]*[A-Z0-9]\b", _read(document))) - known == set()


def test_operator_settings_reach_the_api() -> None:
    environment = _service_environment("api")
    # A secret an operator provides is passed as a file, never as a value.
    operator = [
        f"{name}_file" if name in {"oidc_client_secret", "ldap_bind_password"} else name
        for name in NAMES
        if name not in FIXED_BY_COMPOSE
    ]
    operator += ["custom_ca_file", "bootstrap_admin_password_file"]
    assert [name for name in operator if not _follows_dotenv(environment, name)] == []


def test_shared_settings_reach_the_worker() -> None:
    environment = _service_environment("worker")
    assert [n for n in SHARED_WITH_THE_WORKER if not _follows_dotenv(environment, n)] == []


def test_copying_the_example_pins_nothing() -> None:
    active = re.findall(r"(?m)^([A-Z0-9_]+)=", _read(".env.example"))
    assert active == ["XENOPROXY_VERSION"]


def test_every_setting_is_read_somewhere() -> None:
    sources = "\n".join(
        path.read_text(encoding="utf-8")
        for path in [*(ROOT / "backend/app").rglob("*.py"), ROOT / "backend/entrypoint.py"]
    )
    unread = [
        name
        for name in NAMES
        if not re.search(rf"\.{name}\b|[\"']{name}[\"']", sources)
        and name not in {"db_runtime_password"}
    ]
    assert unread == []
