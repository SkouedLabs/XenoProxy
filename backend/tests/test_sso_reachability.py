"""Admin-configured infrastructure may be internal; observable scanning may not."""

from __future__ import annotations

import pytest

from app.core.http_client import OutboundRequestError, is_private_address, validate_destination
from app.services import oidc
from app.services.settings_sections import OidcSettings


def test_an_internal_identity_provider_is_reachable() -> None:
    validate_destination("https://192.168.10.20:8443/realms/main", allow_private=True)
    validate_destination("https://10.1.2.3/.well-known/openid-configuration", allow_private=True)


def test_the_default_policy_still_refuses_internal_addresses() -> None:
    with pytest.raises(OutboundRequestError):
        validate_destination("https://10.1.2.3/", allow_private=False)


@pytest.mark.parametrize(
    "url", ["http://169.254.169.254/latest/", "http://metadata.google.internal/"]
)
def test_cloud_metadata_stays_blocked_for_infrastructure(url: str) -> None:
    with pytest.raises(OutboundRequestError):
        validate_destination(url, allow_private=True)


def _config(**overrides: object) -> OidcSettings:
    base: dict[str, object] = {
        "enabled": True,
        "issuer": "https://idp.example.com",
        "client_id": "xenoproxy",
        "client_secret": "s3cret",
    }
    return OidcSettings.model_validate({**base, **overrides})


def test_the_button_is_offered_when_enabled_and_complete() -> None:
    assert oidc.is_available(_config())


@pytest.mark.parametrize(
    "overrides",
    [{"enabled": False}, {"issuer": ""}, {"client_id": ""}, {"client_secret": ""}],
)
def test_the_button_is_hidden_when_disabled_or_incomplete(overrides: dict[str, object]) -> None:
    assert not oidc.is_available(_config(**overrides))


@pytest.mark.parametrize(
    "url",
    [
        "https://[::ffff:169.254.169.254]/",
        "https://[::ffff:a9fe:a9fe]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[2002:a9fe:a9fe::]/",
        "https://[fd00:0ec2:0:0:0:0:0:254]/",
        "https://169.254.170.2/v2/credentials",
        "https://[fe80::1]/",
    ],
)
def test_no_other_spelling_reaches_the_metadata_services(url: str) -> None:
    with pytest.raises(OutboundRequestError, match="metadata"):
        validate_destination(url, allow_private=True)


@pytest.mark.parametrize(
    "address", ["100.64.0.1", "100.127.255.254", "::ffff:100.64.0.1", "64:ff9b::a00:1"]
)
def test_shared_and_embedded_private_addresses_are_not_scanned(address: str) -> None:
    assert is_private_address(address)


@pytest.mark.parametrize("address", ["100.63.255.255", "100.128.0.1", "::ffff:8.8.8.8"])
def test_neighbouring_public_addresses_stay_scannable(address: str) -> None:
    assert not is_private_address(address)
