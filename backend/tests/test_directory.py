"""The directory connection is encrypted, verified, and configurable from the environment."""

from __future__ import annotations

import ssl
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from socket import create_server
from types import SimpleNamespace
from typing import Any

import ldap3
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ldap3.core.exceptions import LDAPException
from pydantic import ValidationError

from app.core import config, http_client
from app.core.config import ConfigurationError
from app.core.errors import ValidationFailedError
from app.services import auth, directory, settings_probe
from app.services.directory import DirectoryError
from app.services.settings_sections import LdapSettings, NetworkSettings


@pytest.fixture(autouse=True)
def _uncached() -> Iterator[None]:
    config.get_settings.cache_clear()
    yield
    config.get_settings.cache_clear()


def _self_signed(name: str, folder: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = folder / f"{name}.crt", folder / f"{name}.key"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file, key_file


@pytest.fixture(name="endpoint")
def _endpoint(tmp_path: Path) -> Iterator[Any]:
    """A TLS listener named `localhost`: enough to see whether a peer is accepted."""
    cert_file, key_file = _self_signed("localhost", tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    listener = create_server(("127.0.0.1", 0))
    kept: list[Any] = []

    def serve() -> None:
        while True:
            try:
                raw, _ = listener.accept()
            except OSError:
                return
            try:
                kept.append(context.wrap_socket(raw, server_side=True))
            except OSError:
                raw.close()

    threading.Thread(target=serve, daemon=True).start()
    yield SimpleNamespace(port=listener.getsockname()[1], ca=cert_file.read_text())
    listener.close()
    for connection in kept:
        connection.close()


def _open(url: str, ca_bundle: str) -> None:
    settings = LdapSettings(server_url=url, user_base_dn="dc=example,dc=com", timeout=5)
    connection = ldap3.Connection(directory._server(settings, ca_bundle))
    connection.open(read_server_info=False)
    connection.strategy.close()


def test_a_directory_with_a_trusted_certificate_is_reached(endpoint: Any) -> None:
    _open(f"ldaps://localhost:{endpoint.port}", endpoint.ca)


def test_a_directory_with_an_unknown_authority_is_refused(endpoint: Any, tmp_path: Path) -> None:
    other = _self_signed("other", tmp_path)[0].read_text()
    for bundle in ("", other):
        with pytest.raises(LDAPException, match="certificate verify failed"):
            _open(f"ldaps://localhost:{endpoint.port}", bundle)


def test_a_certificate_for_another_name_is_refused(endpoint: Any) -> None:
    with pytest.raises(LDAPException, match="doesn't match"):
        _open(f"ldaps://127.0.0.1:{endpoint.port}", endpoint.ca)


def test_the_public_authorities_stay_trusted_beside_the_internal_one(endpoint: Any) -> None:
    system = ssl.create_default_context().get_ca_certs()
    if not system:
        pytest.skip("this image has no public authorities")
    settings = LdapSettings(server_url="ldaps://ldap.example.com")
    given = directory._server(settings, endpoint.ca).tls.ca_certs_data
    context = ssl.create_default_context(cadata=given)
    assert len(context.get_ca_certs()) == len(system) + 1


def test_plain_ldap_is_refused_where_the_connection_is_built() -> None:
    settings = SimpleNamespace(server_url="ldap://ldap.example.com", start_tls=False, timeout=5)
    with pytest.raises(DirectoryError, match="StartTLS"):
        directory._server(settings, "")
    settings.start_tls = True
    assert directory._server(settings, "").tls.validate == ssl.CERT_REQUIRED


def test_plain_ldap_is_refused_when_it_is_saved() -> None:
    with pytest.raises(ValidationError, match="StartTLS"):
        LdapSettings(server_url="ldap://ldap.example.com")
    assert LdapSettings(server_url="LDAPS://ldap.example.com").server_url
    assert LdapSettings(server_url="ldap://ldap.example.com", start_tls=True).start_tls


# -- Environment -----------------------------------------------------------------


def test_the_environment_authority_applies_until_the_section_names_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cert_file, _ = _self_signed("internal", tmp_path)
    monkeypatch.setenv("BACKEND_CUSTOM_CA_FILE", str(cert_file))
    assert http_client.trusted_authorities(NetworkSettings()) == cert_file.read_text()
    section = SimpleNamespace(ca_bundle="from the section")
    assert http_client.trusted_authorities(section) == "from the section"


@pytest.mark.parametrize(
    "values",
    [
        {"SERVER_URL": "http://ldap.example.com"},
        {"SERVER_URL": "ldap://ldap.example.com"},
        {"SERVER_URL": "ldap://ldap.example.com", "START_TLS": "false"},
        {"START_TLS": "true"},
        {"USER_FILTER": "(uid={username}"},
        {"GROUP_MODE": "nested"},
        {"TIMEOUT": "0"},
        {"ENABLED": "true", "SERVER_URL": ""},
        {"ENABLED": "true", "USER_BASE_DN": ""},
        {"BIND_PASSWORD_FILE": "/nope"},
    ],
)
def test_an_invalid_directory_variable_stops_the_start(
    monkeypatch: pytest.MonkeyPatch, values: dict[str, str]
) -> None:
    for name, value in values.items():
        monkeypatch.setenv(f"BACKEND_LDAP_{name}", value)
    with pytest.raises(ConfigurationError, match="BACKEND_LDAP_"):
        config.get_settings()


async def test_the_environment_wins_over_the_stored_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = tmp_path / "bind"
    secret.write_text("from-a-file\n", encoding="utf-8")
    monkeypatch.setenv("BACKEND_LDAP_SERVER_URL", "ldap://pinned.example.com")
    monkeypatch.setenv("BACKEND_LDAP_START_TLS", "true")
    monkeypatch.setenv("BACKEND_LDAP_BIND_PASSWORD_FILE", str(secret))
    monkeypatch.setenv("BACKEND_LDAP_AUTO_PROVISION", "false")
    stored = LdapSettings(server_url="ldaps://stored.example.com", user_base_dn="dc=stored")

    effective = settings_probe.with_environment("ldap", stored)

    assert effective.server_url == "ldap://pinned.example.com"
    assert effective.bind_password == "from-a-file"
    assert effective.auto_provision is False
    assert effective.user_base_dn == "dc=stored"
    pinned = settings_probe.environment_overrides()["ldap"]
    assert pinned == ["auto_provision", "bind_password", "server_url", "start_tls"]
    with pytest.raises(ValidationFailedError, match="server_url"):
        settings_probe.assert_not_managed("ldap", {"server_url": "ldaps://mine.example.com"})


def test_every_directory_field_can_be_pinned() -> None:
    assert set(settings_probe.ENVIRONMENT_PINS["ldap"]) == set(LdapSettings.model_fields)
    assert set(settings_probe.ENVIRONMENT_PINS["ldap"].values()) <= set(
        config.Settings.model_fields
    )


@pytest.mark.parametrize("automatic", [True, False])
async def test_automatic_account_creation_can_be_switched_off(
    monkeypatch: pytest.MonkeyPatch, automatic: bool
) -> None:
    sections = {
        "ldap": LdapSettings(
            enabled=True, server_url="ldaps://ldap.example.com", auto_provision=automatic
        ),
        "network": NetworkSettings(),
    }

    async def load(_session: Any, name: str) -> Any:
        return sections[name]

    async def profile(*_args: Any) -> dict[str, Any]:
        return {"username": "New.User", "email": "", "display_name": "", "groups": []}

    async def nobody(*_args: Any) -> None:
        return None

    created: list[Any] = []

    class NoAccount:
        async def execute(self, _statement: Any) -> Any:
            return SimpleNamespace(scalar_one_or_none=lambda: None)

        def add(self, user: Any) -> None:
            created.append(user)

        async def flush(self) -> None:
            return None

    async def resolve(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(
            role=auth.Role.ANALYST,
            matched_by_default=True,
            groups=[],
            unmatched=[],
            group_names=list,
        )

    monkeypatch.setattr(auth.app_settings, "load", load)
    monkeypatch.setattr(auth, "directory_authenticate", profile)
    monkeypatch.setattr(auth, "_user_by_identity", nobody)
    monkeypatch.setattr(auth.group_mapping, "resolve", resolve)

    user = await auth.authenticate_directory(NoAccount(), "New.User", "a password")  # type: ignore[arg-type]

    assert (user is not None) is automatic
    assert len(created) == (1 if automatic else 0)
