"""An encrypted backup opens with its private key, whole and unaltered, or not at all."""

from __future__ import annotations

import io

import pytest

from app.core import backup_seal
from app.core.backup_seal import BackupError, generate_keys, seal, unseal

PRIVATE, PUBLIC = generate_keys()


@pytest.fixture(autouse=True)
def small_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(backup_seal, "CHUNK", 10)


def sealed(content: bytes) -> list[bytes]:
    return list(seal(io.BytesIO(content), PUBLIC))


def opened(parts: list[bytes], key: str = PRIVATE) -> bytes:
    return b"".join(unseal(io.BytesIO(b"".join(parts)), key))


@pytest.mark.parametrize("size", [0, 1, 10, 11, 20, 35])
def test_round_trip(size: int) -> None:
    content = bytes(range(size))
    assert opened(sealed(content)) == content


def test_content_is_not_readable() -> None:
    assert b"alice" not in b"".join(sealed(b"alice@example.com"))


def test_another_key_is_refused() -> None:
    with pytest.raises(BackupError):
        opened(sealed(b"content"), generate_keys()[0])


def test_removed_moved_or_foreign_records_are_refused() -> None:
    header, first, second, third = sealed(b"a" * 30)
    other = sealed(b"b" * 30)
    for parts in (
        [header],
        [header, first, second],
        [header, second, first, third],
        [header, first, other[2], third],
        [header, first, second, third[:-1]],
        [header, first, second, third, b"x"],
        [b"PGDMP", first],
    ):
        with pytest.raises(BackupError):
            opened(parts)


@pytest.mark.parametrize("key", ["", "not base64!", "AAAA"])
def test_an_invalid_key_is_refused(key: str) -> None:
    with pytest.raises(BackupError):
        list(seal(io.BytesIO(b"x"), key))
    with pytest.raises(BackupError):
        opened(sealed(b"x"), key)
