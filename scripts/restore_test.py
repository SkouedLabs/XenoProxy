"""Restore the most recent dump into a scratch database and verify it.

A backup that has never been restored is not a backup. This proves the newest
dump can be read back, then drops the scratch database.

    python scripts/restore_test.py --key PATH   # private key of the backups

The key is only needed for an encrypted backup.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess  # noqa: S404 - this is a developer tool, not the running service
import sys
from pathlib import Path

from backup import sealer

ROOT = Path(__file__).resolve().parent.parent
BACKUPS = ROOT / "backups"
SCRATCH_DB = "xenoproxy_restore_test"
COMPOSE = ["docker", "compose"]
PASSWORD_FILE = "/run/secrets/db_password.postgres"


def compose(*arguments: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [*COMPOSE, *arguments], cwd=ROOT, input=stdin, capture_output=True, check=False
    )


def psql(database: str, statement: str) -> subprocess.CompletedProcess[bytes]:
    inner = (
        f'PGPASSWORD="$(cat {PASSWORD_FILE})" '
        f"psql -U xenoproxy_app -d {database} -v ON_ERROR_STOP=1 -tAc '{statement}'"
    )
    return compose("exec", "-T", "database", "sh", "-c", inner)


def restore(source: Path, key: Path | None) -> tuple[int, str]:
    """Load `source` into the scratch database, decrypting it on the way."""
    load = [
        *(*COMPOSE, "exec", "-T", "database", "sh", "-c"),
        (
            f'PGPASSWORD="$(cat {PASSWORD_FILE})" '
            f"pg_restore -U xenoproxy_app -d {SCRATCH_DB} "
            "--no-owner --no-privileges --exit-on-error"
        ),
    ]
    if key is None:
        with source.open("rb") as content:
            result = subprocess.run(load, cwd=ROOT, stdin=content, stderr=subprocess.PIPE, check=False)
        return result.returncode, result.stderr.decode(errors="replace")

    reader = subprocess.Popen(sealer("open"), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert reader.stdin is not None and reader.stdout is not None
    loader = subprocess.Popen(load, cwd=ROOT, stdin=reader.stdout, stderr=subprocess.PIPE)
    reader.stdout.close()
    try:
        # The key goes first on the same stream: it never appears in a command line.
        reader.stdin.write(key.read_bytes().strip() + b"\n")
        with source.open("rb") as content:
            shutil.copyfileobj(content, reader.stdin)
        reader.stdin.close()
    except OSError:
        pass  # The reader stopped early; its exit code and message say why.
    message = loader.communicate()[1].decode(errors="replace")
    return reader.wait() or loader.returncode, message


def drop_scratch() -> None:
    psql("postgres", f"DROP DATABASE IF EXISTS {SCRATCH_DB}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Restore the newest backup and verify it.")
    parser.add_argument("--key", type=Path, metavar="PATH", help="private key of the backups")
    key = parser.parse_args().key

    found = [*BACKUPS.glob("*.dump"), *BACKUPS.glob("*.dump.enc")]
    dumps = sorted(found, key=lambda path: path.stat().st_mtime, reverse=True)
    if not dumps:
        print("No dump found in ./backups. Create one first:", file=sys.stderr)
        print("  python scripts/backup.py", file=sys.stderr)
        return 1

    latest = dumps[0]
    encrypted = latest.suffix == ".enc"
    if encrypted and key is None:
        print(f"{latest.name} is encrypted: pass its private key with --key PATH.", file=sys.stderr)
        return 1
    print(f"Restoring {latest.name} into {SCRATCH_DB}")

    drop_scratch()
    created = psql("postgres", f"CREATE DATABASE {SCRATCH_DB}")
    if created.returncode != 0:
        print(created.stderr.decode(errors="replace"), file=sys.stderr)
        return 1

    try:
        code, message = restore(latest, key if encrypted else None)
        if code != 0:
            print(message, file=sys.stderr)
            print("Restore FAILED.", file=sys.stderr)
            return 1

        counted = psql(
            SCRATCH_DB,
            "SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM plugin_reports), "
            "(SELECT count(*) FROM audit_events)",
        )
        if counted.returncode != 0:
            print(counted.stderr.decode(errors="replace"), file=sys.stderr)
            return 1
        rows = counted.stdout.decode(errors="replace").strip()
        print(f"Restore succeeded. jobs/reports/audit rows: {rows}")
        print(
            "Note: analyzer credentials in a restored dump are unreadable "
            "without the master key, so back that key up separately."
        )
        return 0
    finally:
        drop_scratch()


if __name__ == "__main__":
    sys.exit(main())
