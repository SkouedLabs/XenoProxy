"""Container entrypoint.

Waits for the database, then replaces this process with the API server or the
worker, or runs one administrative command and exits. Nothing is spawned as a
child process: `os.execv` replaces the image of the current process, so the
container keeps a single PID and no shell is needed.
"""

from __future__ import annotations

import os
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from alembic.config import Config

    from app.core.schema_state import SchemaState

_VENV_BIN = "/opt/venv/bin"


def _wait_for_database(attempts: int = 60, delay: float = 1.0) -> None:
    """Block until the database accepts a connection, so first boot is ordered."""
    import asyncio

    from sqlalchemy import text

    from app.core.db import dispose_engine, get_engine

    last_error: list[str] = []

    async def probe() -> bool:
        try:
            async with get_engine().connect() as connection:
                await connection.execute(text("SELECT 1"))
            return True
        except Exception as exc:
            last_error.clear()
            last_error.append(f"{type(exc).__name__}: {exc}")
            return False

    async def loop() -> None:
        for attempt in range(1, attempts + 1):
            if await probe():
                await dispose_engine()
                return
            await dispose_engine()
            if attempt == attempts:
                reason = last_error[0] if last_error else "no diagnostic available"
                print(
                    f"database did not become reachable in time ({reason})",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            await asyncio.sleep(delay)

    asyncio.run(loop())


def _alembic_config() -> Config:
    from alembic.config import Config

    config = Config("/app/alembic.ini")
    config.set_main_option("script_location", "/app/migrations")
    return config


def _migrate() -> None:
    from alembic import command

    command.upgrade(_alembic_config(), "head")


def _provision_runtime_role() -> None:
    """Create the account the API and the worker connect with, when one is configured."""
    import asyncio

    from app.core.config import get_settings
    from app.core.db import dispose_engine, get_engine
    from app.core.db_roles import provision_runtime_role

    settings = get_settings()
    if not settings.db_runtime_user:
        return

    async def run() -> None:
        async with get_engine().begin() as connection:
            await provision_runtime_role(
                connection, settings.db_runtime_user, settings.db_runtime_password
            )
        await dispose_engine()

    try:
        asyncio.run(run())
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc
    print(f"database role '{settings.db_runtime_user}' is ready")


def _read_state() -> SchemaState:
    import asyncio

    from app.core.db import dispose_engine, get_engine
    from app.core.schema_state import read_schema_state

    async def run() -> SchemaState:
        async with get_engine().connect() as connection:
            state = await read_schema_state(connection, _alembic_config())
        await dispose_engine()
        return state

    return asyncio.run(run())


def _wait_for_schema(role: str, attempts: int = 60, delay: float = 2.0) -> None:
    """Hold the server back until the `migrate` service has brought the schema up to date."""
    import time

    for attempt in range(1, attempts + 1):
        state = _read_state()
        if state.status == "current":
            return
        if state.status == "ahead":
            print(
                "the database was migrated by a newer release than this image; "
                "start that release, or restore a backup taken before it",
                file=sys.stderr,
            )
            raise SystemExit(1)
        if state.owned and role == "api":
            # A compose file from before the `migrate` service: only the API
            # migrates, so concurrent workers never race on it.
            print(
                "migrating with the role the API runs as; add the `migrate` service from the "
                "current docker-compose.yml to run with a restricted one",
                file=sys.stderr,
            )
            _migrate()
            return
        if attempt < attempts:
            time.sleep(delay)
    print(
        "the database schema is not up to date; run: docker compose run --rm migrate",
        file=sys.stderr,
    )
    raise SystemExit(1)


def _check_configuration(role: str) -> None:
    """Stop before anything starts when the environment holds a value that cannot be honoured."""
    from app.core.config import ConfigurationError, get_settings

    try:
        settings = get_settings()
        if role in {"api", "worker"}:
            settings.require_server_secrets()
    except ConfigurationError as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def _init_secrets() -> None:
    from pathlib import Path

    from app.core.secret_volumes import Volumes, initialise

    initialise(Volumes(vault=Path("/vault"), outputs=Path("/out"), data=Path("/srv")))


def _reset_admin(arguments: list[str]) -> None:
    """Reset the first administrator so the configured credential works again."""
    import argparse
    import asyncio
    from pathlib import Path

    from app.core.errors import AppError

    parser = argparse.ArgumentParser(
        prog="reset-admin",
        description="Reset the first administrator. Without an option, the configured "
        "password is applied again.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--password-stdin", action="store_true", help="read it from stdin")
    source.add_argument("--password-file", type=Path, help="read it from this file")
    options, unexpected = parser.parse_known_args(arguments)
    if unexpected:
        # Not echoed back: it is most likely a password.
        parser.error(
            "unexpected argument. A password on the command line is visible to every "
            "process of the host: use --password-stdin or --password-file."
        )

    password: str | None = None
    if options.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    elif options.password_file:
        password = options.password_file.read_text(encoding="utf-8").strip()
    if password == "":
        parser.error("the password read is empty")

    from app.core.db import dispose_engine, get_session_factory
    from app.services.auth import reset_bootstrap_admin

    async def run() -> None:
        factory = get_session_factory()
        async with factory() as session:
            try:
                outcome = await reset_bootstrap_admin(session, password)
            except (ValueError, AppError) as exc:
                print(str(exc), file=sys.stderr)
                raise SystemExit(2) from exc
            await session.commit()
        await dispose_engine()
        print(
            f"The password of '{outcome.username}' has been reset. "
            f"{outcome.sessions_revoked} session(s) and "
            f"{outcome.api_keys_revoked} API key(s) were revoked."
        )
        if outcome.mfa_cleared:
            print("The two-factor enrolment and its recovery codes were removed.")
        if outcome.password_change_required:
            print("A password change is required at the next sign-in.")

    asyncio.run(run())


def _prune_plugins() -> None:
    """Delete stored configuration for plugins that no longer exist.

    Removing a plugin from a release leaves its configuration and its sealed
    credentials in the database. Startup only reports them, because a plugin
    that is merely failing to import would otherwise silently lose its keys.
    This command is the deliberate cleanup.
    """
    import asyncio

    from app.core.db import dispose_engine, get_session_factory
    from app.plugins import load_all
    from app.repositories import plugin_configs

    async def run() -> None:
        known = set(load_all())
        factory = get_session_factory()
        async with factory() as session:
            removed = await plugin_configs.prune(session, known)
            await session.commit()
        await dispose_engine()
        if removed:
            print("Removed the configuration and credentials of: " + ", ".join(sorted(removed)))
        else:
            print("Nothing to remove: every stored configuration matches a known plugin.")

    asyncio.run(run())


def _admin_password() -> None:
    """Print the first administrator's credential, once.

    The password is generated into the secrets volume on first boot, so it is
    never written in docker-compose.yml and never travels in an environment
    variable that `docker inspect` would show.
    """
    from app.core.config import get_settings

    settings = get_settings()
    if not settings.bootstrap_admin_password:
        print(
            "No bootstrap password is configured. Set XENOPROXY_ADMIN_PASSWORD, or let the "
            "stack generate one by starting it once.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    print(f"username: {settings.bootstrap_admin_username}")
    print(f"password: {settings.bootstrap_admin_password}")


def main() -> None:
    role = sys.argv[1] if len(sys.argv) > 1 else "api"

    if role == "admin-password":
        _admin_password()
        return

    if role == "init-secrets":
        _init_secrets()
        return

    if role in {"api", "worker", "migrate", "reset-admin", "prune-plugins"}:
        _check_configuration(role)
        _wait_for_database()

    if role == "reset-admin":
        _reset_admin(sys.argv[2:])
        return

    if role == "prune-plugins":
        _prune_plugins()
        return

    if role == "api":
        _wait_for_schema(role)
        os.execv(
            f"{_VENV_BIN}/uvicorn",
            [
                "uvicorn",
                "app.main:app",
                "--host",
                "0.0.0.0",  # noqa: S104 - published only to the proxy network
                "--port",
                "8000",
                "--proxy-headers",
                "--forwarded-allow-ips",
                "*",
                "--no-server-header",
                "--log-config",
                "app/core/log_config.json",
                # The application logs each request itself, without the query string.
                "--no-access-log",
                "--timeout-keep-alive",
                "20",
            ],
        )

    if role == "worker":
        _wait_for_schema(role)
        os.execv(
            f"{_VENV_BIN}/arq",
            [
                "arq",
                "app.worker.WorkerSettings",
                "--custom-log-dict",
                "app.core.logging.LOG_CONFIG",
            ],
        )

    if role == "migrate":
        _migrate()
        _provision_runtime_role()
        return

    print(
        f"unknown command: {role} (expected api, worker, migrate, init-secrets, reset-admin, "
        "admin-password or prune-plugins)",
        file=sys.stderr,
    )
    raise SystemExit(2)


if __name__ == "__main__":
    main()
