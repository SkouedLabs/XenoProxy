"""Dump the database into ./backups, encrypted.

    python scripts/backup.py --new-key PATH   # once: create the key pair
    python scripts/backup.py                  # encrypted dump
    python scripts/backup.py --plaintext      # clear dump, for a local copy only

The public key stays in ./backups/recipient.pub and only encrypts. The private key
goes to PATH and is the only way to read a backup: keep it off this machine.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess  # noqa: S404 - this is a developer tool, not the running service
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKUPS = ROOT / "backups"
RECIPIENT = BACKUPS / "recipient.pub"
PASSWORD_FILE = "/run/secrets/db_password.postgres"


def sealer(*arguments: str) -> list[str]:
    """Command running AES-256-GCM encryption in the backend image, without network."""
    configuration = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    )
    image = json.loads(configuration.stdout)["services"]["api"]["image"]
    return [
        *("docker", "run", "--rm", "-i", "--network", "none", "--read-only"),
        *("--cap-drop", "ALL", "--security-opt", "no-new-privileges"),
        *("--entrypoint", "python", image, "-m", "app.core.backup_seal", *arguments),
    ]


def create_key(path: Path) -> int:
    if RECIPIENT.exists():
        print(f"{RECIPIENT.relative_to(ROOT)} already exists.", file=sys.stderr)
        print("Move it away to start using another key pair.", file=sys.stderr)
        return 1
    if path.resolve().is_relative_to(ROOT):
        print("Write the private key outside the project directory.", file=sys.stderr)
        return 1
    result = subprocess.run(sealer("keygen"), capture_output=True, check=False)
    if result.returncode != 0:
        print(result.stderr.decode(errors="replace"), file=sys.stderr)
        return 1
    private, public = result.stdout.decode().split()
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as target:
        target.write(private + "\n")
    BACKUPS.mkdir(exist_ok=True)
    RECIPIENT.write_text(public + "\n", encoding="ascii")
    print(f"Private key written to {path}")
    print("Move it off this machine, with a second copy: without it no backup can be read.")
    return 0


def dump(*, plaintext: bool) -> int:
    if not plaintext and not RECIPIENT.exists():
        print("No backup key yet, nothing was written. Create one first:", file=sys.stderr)
        print("  python scripts/backup.py --new-key PATH", file=sys.stderr)
        return 1

    BACKUPS.mkdir(exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = BACKUPS / f"xenoproxy-{stamp}.dump{'' if plaintext else '.enc'}"
    partial = target.with_name(target.name + ".partial")
    command = [
        *("docker", "compose", "exec", "-T", "database", "sh", "-c"),
        (
            f'PGPASSWORD="$(cat {PASSWORD_FILE})" '
            "pg_dump -U xenoproxy_app -d xenoproxy --format=custom"
        ),
    ]
    try:
        with partial.open("wb") as output:
            if plaintext:
                codes = [subprocess.run(command, cwd=ROOT, stdout=output, check=False).returncode]
            else:
                seal = sealer("seal", RECIPIENT.read_text(encoding="ascii").strip())
                source = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE)
                sealed = subprocess.run(seal, stdin=source.stdout, stdout=output, check=False)
                assert source.stdout is not None
                source.stdout.close()
                codes = [source.wait(), sealed.returncode]
        if any(codes):
            print("Backup FAILED, no file was kept.", file=sys.stderr)
            return 1
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)

    print(f"Wrote {target.relative_to(ROOT)} ({target.stat().st_size // 1024} KiB)")
    if plaintext:
        print("This file is NOT encrypted: accounts, observables and results are readable in it.")
    print("Copy it off this machine, and back up the master key separately.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Dump the database into ./backups, encrypted.")
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--new-key", type=Path, metavar="PATH", help="create the key pair")
    choice.add_argument("--plaintext", action="store_true", help="write a clear dump")
    options = parser.parse_args()
    if options.new_key:
        return create_key(options.new_key)
    return dump(plaintext=options.plaintext)


if __name__ == "__main__":
    sys.exit(main())
