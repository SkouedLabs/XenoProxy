"""Encrypt a backup stream for a public key whose private half stays offline.

    python -m app.core.backup_seal keygen             # two lines: private, public
    python -m app.core.backup_seal seal <public key>  # stdin -> stdout
    python -m app.core.backup_seal open               # stdin: private key line, then the file

The host that writes backups holds the public key only, so stealing the host, or
the backups, does not open them.

A dump does not fit in memory in general, so the file is a sequence of records,
each one sealed on its own with HPKE (RFC 9180: ML-KEM-768 + X25519, AES-256-GCM).
Every record is bound to the file, to its position and to being the last one or
not: a file with records removed, moved, or taken from another backup is refused.
"""

from __future__ import annotations

import base64
import binascii
import secrets
import sys
from collections.abc import Iterator
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

MAGIC = b"XENOPROXY-BACKUP-1\n"
CHUNK = 16 * 1024 * 1024
_STREAM_ID = 16
_SEED = 64
_MLKEM_PUBLIC = 1184
_X25519 = 32

_suite = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


class BackupError(RuntimeError):
    """Raised when a key or an encrypted backup cannot be used."""


def generate_keys() -> tuple[str, str]:
    """Return a new (private, public) pair, both base64."""
    mlkem = MLKEM768PrivateKey.generate()
    x25519 = X25519PrivateKey.generate()
    private = mlkem.private_bytes_raw() + x25519.private_bytes_raw()
    public = mlkem.public_key().public_bytes_raw() + x25519.public_key().public_bytes_raw()
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


def _decode(value: str, size: int, kind: str) -> bytes:
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError) as error:
        raise BackupError(f"This is not a backup {kind} key.") from error
    if len(raw) != size:
        raise BackupError(f"This is not a backup {kind} key.")
    return raw


def _info(stream_id: bytes, index: int, *, last: bool) -> bytes:
    return MAGIC + stream_id + index.to_bytes(8, "big") + (b"\x01" if last else b"\x00")


def _read(source: BinaryIO, size: int) -> bytes:
    """Read exactly `size` bytes, or fewer at the end; a pipe returns short reads."""
    parts = bytearray()
    while len(parts) < size and (part := source.read(size - len(parts))):
        parts += part
    return bytes(parts)


def seal(source: BinaryIO, public_key: str) -> Iterator[bytes]:
    """Yield the encrypted form of `source`."""
    raw = _decode(public_key, _MLKEM_PUBLIC + _X25519, "public")
    recipient = hpke.MLKEM768X25519PublicKey(
        MLKEM768PublicKey.from_public_bytes(raw[:_MLKEM_PUBLIC]),
        X25519PublicKey.from_public_bytes(raw[_MLKEM_PUBLIC:]),
    )
    stream_id = secrets.token_bytes(_STREAM_ID)
    yield MAGIC + stream_id
    index = 0
    chunk = _read(source, CHUNK)
    while True:
        following = _read(source, CHUNK)
        info = _info(stream_id, index, last=not following)
        record = _suite.encrypt(chunk, recipient, info=info)
        yield len(record).to_bytes(4, "big") + record
        if not following:
            return
        chunk = following
        index += 1


def unseal(source: BinaryIO, private_key: str) -> Iterator[bytes]:
    """Yield the clear content; each part is authenticated before it is yielded."""
    raw = _decode(private_key, _SEED + _X25519, "private")
    key = hpke.MLKEM768X25519PrivateKey(
        MLKEM768PrivateKey.from_seed_bytes(raw[:_SEED]),
        X25519PrivateKey.from_private_bytes(raw[_SEED:]),
    )
    if _read(source, len(MAGIC)) != MAGIC:
        raise BackupError("This is not an encrypted XenoProxy backup.")
    stream_id = _read(source, _STREAM_ID)
    index = 0
    header = _read(source, 4)
    while True:
        size = int.from_bytes(header, "big")
        if len(header) != 4 or size > CHUNK + 4096:
            raise BackupError("The backup is damaged or incomplete.")
        record = _read(source, size)
        header = _read(source, 4)
        try:
            yield _suite.decrypt(record, key, info=_info(stream_id, index, last=not header))
        except (InvalidTag, ValueError) as error:
            raise BackupError("Wrong key, or the backup is damaged or incomplete.") from error
        if not header:
            return
        index += 1


def main(arguments: list[str]) -> int:
    source, target = sys.stdin.buffer, sys.stdout.buffer
    try:
        match arguments:
            case ["keygen"]:
                print("\n".join(generate_keys()))
            case ["seal", public_key]:
                for part in seal(source, public_key):
                    target.write(part)
            case ["open"]:
                for part in unseal(source, source.readline(1024).decode("ascii", "replace")):
                    target.write(part)
            case _:
                print(__doc__, file=sys.stderr)
                return 2
        target.flush()
    except BackupError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
