"""Each service gets the secrets it reads, and no other."""

from __future__ import annotations

import contextlib
import datetime as dt
import ssl
import stat
from pathlib import Path

import pytest
from cryptography import x509

from app.core import secret_volumes
from app.core.secret_volumes import Volumes, initialise, issue_certificate

NOW = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)


@pytest.fixture
def owners(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    seen: dict[str, int] = {}
    monkeypatch.setattr(
        secret_volumes.os, "chown", lambda path, uid, _gid: seen.__setitem__(str(path), uid)
    )
    return seen


@pytest.fixture
def volumes(tmp_path: Path) -> Volumes:
    return Volumes(vault=tmp_path / "vault", outputs=tmp_path / "out", data=tmp_path / "srv")


def names(volumes: Volumes, service: str) -> set[str]:
    return {path.name for path in (volumes.outputs / service).iterdir()}


def test_each_service_only_gets_its_own_files(volumes: Volumes, owners: dict[str, int]) -> None:
    initialise(volumes, NOW)
    assert names(volumes, "database") == {
        "db_password.postgres",
        "db_server.crt",
        "db_server.key",
        "pg_hba.conf",
    }
    assert names(volumes, "queue") == {"redis.conf", "redis_password.queue"}
    assert names(volumes, "screenshot") == {"capture_token.screenshot"}
    assert names(volumes, "migrate") == {"db_password", "db_runtime_password", "db_ca.crt"}
    assert names(volumes, "backend") == {
        "admin_password",
        "capture_token",
        "db_ca.crt",
        "db_runtime_password",
        "master_key",
        "redis_password",
        "secret_key",
    }


def test_files_are_private_to_the_account_that_reads_them(
    volumes: Volumes, owners: dict[str, int]
) -> None:
    initialise(volumes, NOW)
    for path in volumes.outputs.rglob("*"):
        if path.is_file():
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
    uid = {Path(name).name.strip("."): value for name, value in owners.items()}
    assert uid["db_server.key.new"] == 70
    assert uid["redis.conf.new"] == 999
    assert uid["capture_token.screenshot.new"] == 1000
    assert uid["master_key.new"] == 10001


def test_a_second_run_changes_no_secret(volumes: Volumes, owners: dict[str, int]) -> None:
    initialise(volumes, NOW)
    before = {p.name: p.read_bytes() for p in volumes.vault.iterdir()}
    initialise(volumes, NOW + dt.timedelta(days=30))
    assert {p.name: p.read_bytes() for p in volumes.vault.iterdir()} == before


def test_a_vault_from_an_earlier_release_keeps_its_values(
    volumes: Volumes, owners: dict[str, int]
) -> None:
    volumes.vault.mkdir()
    (volumes.vault / "master_key").write_text("existing\n")
    (volumes.vault / "db_password.postgres").write_text("derived")
    (volumes.vault / "company-ca.pem").write_text("added by the operator")
    initialise(volumes, NOW)
    backend = volumes.outputs / "backend"
    assert (backend / "master_key").read_text() == "existing"
    assert (backend / "company-ca.pem").exists()
    assert not (backend / "db_password.postgres").exists()
    assert (volumes.vault / "db_password.postgres").exists()


def test_an_expiring_certificate_is_renewed_and_the_previous_ca_still_trusted(
    volumes: Volumes, owners: dict[str, int]
) -> None:
    initialise(volumes, NOW)
    previous = (volumes.vault / "db_ca.crt").read_bytes()
    initialise(volumes, NOW + dt.timedelta(days=3400))
    bundle = x509.load_pem_x509_certificates((volumes.vault / "db_ca.crt").read_bytes())
    assert len(bundle) == 2
    assert bundle[1] == x509.load_pem_x509_certificate(previous)


def _handshake(tmp_path: Path, host: str) -> None:
    ca, certificate, key = issue_certificate("database", dt.datetime.now(dt.UTC))
    (tmp_path / "crt").write_text(certificate)
    (tmp_path / "key").write_text(key)
    server_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_context.load_cert_chain(tmp_path / "crt", tmp_path / "key")
    a, b, c, d = (ssl.MemoryBIO() for _ in range(4))
    client = ssl.create_default_context(cadata=ca).wrap_bio(a, b, server_hostname=host)
    server = server_context.wrap_bio(c, d, server_side=True)
    for _ in range(4):
        for side, outgoing, incoming in ((client, b, c), (server, d, a)):
            with contextlib.suppress(ssl.SSLWantReadError):
                side.do_handshake()
            incoming.write(outgoing.read())
    assert client.version() == "TLSv1.3"


def test_the_certificate_passes_strict_verification(tmp_path: Path) -> None:
    _handshake(tmp_path, "database")


def test_the_certificate_is_refused_for_another_host(tmp_path: Path) -> None:
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(tmp_path, "elsewhere")


def test_the_network_line_of_pg_hba_requires_tls() -> None:
    lines = [line.split() for line in secret_volumes.PG_HBA.splitlines()]
    assert all(line[-1] == "scram-sha-256" for line in lines)
    assert [line[0] for line in lines if line[0] == "host" and "/" in line[3]] == ["host", "host"]
    assert ["hostssl", "all", "all", "all", "scram-sha-256"] in lines
