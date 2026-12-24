"""First-boot secrets: generated once in a vault, then copied to one volume per service.

Runs as the one-shot `secrets-init` service. The vault is mounted by that service
only; each other service mounts a volume that holds nothing but the files it reads,
so the database container never sees the key that seals what it stores.
"""

from __future__ import annotations

import base64
import datetime as dt
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BACKEND_UID = 10001
# The accounts the official Alpine images run as.
POSTGRES_UID = 70
REDIS_UID = 999
CAPTURE_UID = 1000

DATABASE_HOST = "database"
CERTIFICATE_LIFETIME = dt.timedelta(days=3650)
CERTIFICATE_RENEWAL = dt.timedelta(days=365)

GENERATORS: dict[str, Callable[[], str]] = {
    "admin_password": lambda: secrets.token_urlsafe(18),
    "db_password": lambda: secrets.token_urlsafe(32),
    "db_runtime_password": lambda: secrets.token_urlsafe(32),
    "secret_key": lambda: secrets.token_urlsafe(48),
    "master_key": lambda: base64.b64encode(secrets.token_bytes(32)).decode(),
    "redis_password": lambda: secrets.token_urlsafe(32),
    "capture_token": lambda: secrets.token_urlsafe(32),
}

BACKEND_FILES = (
    "admin_password",
    "db_runtime_password",
    "secret_key",
    "master_key",
    "redis_password",
    "capture_token",
)

# Never handed to the backend: the owner's credential, the server's key, and the
# per-service copies that a vault written by an earlier release still contains.
_VAULT_ONLY = frozenset(
    {
        "db_password",
        "db_server.key",
        "db_server.crt",
        "db_password.postgres",
        "capture_token.screenshot",
        "redis.conf",
        "redis_password.queue",
    }
)

REDIS_CONF = """save ""
appendonly no
maxmemory 256mb
maxmemory-policy allkeys-lru
protected-mode no
requirepass {password}
"""

# Clients on the network must use TLS; the loopback lines serve the health check
# and the backup command, which run inside the database container.
PG_HBA = """local   all all              scram-sha-256
host    all all 127.0.0.1/32 scram-sha-256
host    all all ::1/128      scram-sha-256
hostssl all all all          scram-sha-256
"""


@dataclass(frozen=True)
class Volumes:
    vault: Path
    outputs: Path
    data: Path


def _write(path: Path, content: str, uid: int) -> None:
    """Write a 0600 file owned by `uid`, never readable by another account on the way."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.new")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    os.chown(temporary, uid, uid)
    temporary.replace(path)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip() if path.exists() else ""


def _generate(vault: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, generate in GENERATORS.items():
        value = _read(vault / name)
        if not value:
            value = generate()
            _write(vault / name, value, 0)
            print(f"generated {name}", flush=True)
        values[name] = value
    return values


def issue_certificate(host: str, now: dt.datetime) -> tuple[str, str, str]:
    """Return a CA certificate, a server certificate for `host` and its key, as PEM.

    The CA key signs once and is dropped, so nobody can later issue a second
    certificate that the backend would trust.
    """
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "XenoProxy database CA")])
    ca_identifier = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())

    def builder(subject: x509.Name, key: ec.EllipticCurvePrivateKey) -> x509.CertificateBuilder:
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(now + CERTIFICATE_LIFETIME)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_identifier),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
        )

    def usage(*, signs_certificates: bool) -> x509.KeyUsage:
        return x509.KeyUsage(
            digital_signature=not signs_certificates,
            key_cert_sign=signs_certificates,
            crl_sign=signs_certificates,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        )

    ca = (
        builder(ca_name, ca_key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage(signs_certificates=True), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server = (
        builder(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]), server_key)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage(signs_certificates=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    return (
        ca.public_bytes(pem).decode(),
        server.public_bytes(pem).decode(),
        server_key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode(),
    )


def _ensure_certificate(vault: Path, now: dt.datetime) -> None:
    names = ("db_ca.crt", "db_server.crt", "db_server.key")
    if all(_read(vault / name) for name in names):
        current = x509.load_pem_x509_certificate((vault / "db_server.crt").read_bytes())
        if current.not_valid_after_utc - now > CERTIFICATE_RENEWAL:
            return
    ca, server, key = issue_certificate(DATABASE_HOST, now)
    previous = _read(vault / "db_ca.crt")
    if previous:
        # The database keeps serving the previous certificate until it restarts,
        # so the backend has to trust both in between.
        newest_first = x509.load_pem_x509_certificates(previous.encode())
        ca += newest_first[0].public_bytes(serialization.Encoding.PEM).decode()
    for name, content in zip(names, (ca, server, key), strict=True):
        _write(vault / name, content, 0)
    print("generated the database certificate", flush=True)


def _hand_out(volumes: Volumes, values: dict[str, str]) -> None:
    vault, out = volumes.vault, volumes.outputs
    ca = _read(vault / "db_ca.crt") + "\n"

    for name in BACKEND_FILES:
        _write(out / "backend" / name, values[name], BACKEND_UID)
    _write(out / "backend" / "db_ca.crt", ca, BACKEND_UID)
    # A file the operator added to the vault, such as an internal CA bundle.
    for path in vault.iterdir():
        known = path.name in GENERATORS or path.name in _VAULT_ONLY or path.name == "db_ca.crt"
        if path.is_file() and not known and not path.name.startswith("."):
            _write(out / "backend" / path.name, path.read_text(encoding="utf-8"), BACKEND_UID)

    migrate = out / "migrate"
    _write(migrate / "db_password", values["db_password"], BACKEND_UID)
    _write(migrate / "db_runtime_password", values["db_runtime_password"], BACKEND_UID)
    _write(migrate / "db_ca.crt", ca, BACKEND_UID)

    database = out / "database"
    _write(database / "db_password.postgres", values["db_password"], POSTGRES_UID)
    _write(database / "db_server.crt", _read(vault / "db_server.crt") + "\n", POSTGRES_UID)
    _write(database / "db_server.key", _read(vault / "db_server.key") + "\n", POSTGRES_UID)
    _write(database / "pg_hba.conf", PG_HBA, POSTGRES_UID)

    # The queue reads its password from a file rather than from its command
    # line, so the value never appears in the process table.
    queue = out / "queue"
    _write(queue / "redis.conf", REDIS_CONF.format(password=values["redis_password"]), REDIS_UID)
    _write(queue / "redis_password.queue", values["redis_password"], REDIS_UID)

    _write(out / "screenshot" / "capture_token.screenshot", values["capture_token"], CAPTURE_UID)


def _own_data_volumes(data: Path) -> None:
    """Give the backend the volumes the engine creates owned by root."""
    for name in (
        "plugins",
        "uploads",
        "yara_rules",
        "yara_rules/custom",
        "score_lists",
        "score_lists/import",
    ):
        path = data / name
        path.mkdir(parents=True, exist_ok=True)
        os.chown(path, BACKEND_UID, BACKEND_UID)
        path.chmod(0o750)


def initialise(volumes: Volumes, now: dt.datetime | None = None) -> None:
    volumes.vault.mkdir(parents=True, exist_ok=True)
    values = _generate(volumes.vault)
    _ensure_certificate(volumes.vault, now or dt.datetime.now(dt.UTC))
    _hand_out(volumes, values)
    _own_data_volumes(volumes.data)
    # Last, because it takes away root's own access on an engine that drops
    # DAC_OVERRIDE for files of another account.
    volumes.vault.chmod(0o700)
    print("secrets ready", flush=True)
