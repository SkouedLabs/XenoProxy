"""The database account the API and the worker use: data only, no schema, no rewriting history.

The role that owns the schema runs the migrations and nothing else. PostgreSQL does
not let the role that created a cluster give up its superuser right, so the running
application gets an account of its own instead of a reduced owner.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

STATEMENT_TIMEOUT = "30s"

# What the runtime role may not do to a table, beyond the read and write it has on all.
RESTRICTED_TABLES = {
    "audit_events": "UPDATE, DELETE",
    "audit_head": "DELETE",
    "alembic_version": "INSERT, UPDATE, DELETE",
}


async def _quote(connection: AsyncConnection, kind: str, value: str) -> str:
    """Quote through the server: a role statement takes no bound parameter."""
    result = await connection.execute(text(f"SELECT quote_{kind}(:value)"), {"value": value})
    return str(result.scalar_one())


async def _run(connection: AsyncConnection, statement: str) -> None:
    await connection.exec_driver_sql(statement)


async def provision_runtime_role(connection: AsyncConnection, name: str, password: str) -> None:
    """Create or realign the runtime role. Safe to run after every migration."""
    if not password:
        raise ValueError("the runtime database role needs a password")
    owner = (await connection.execute(text("SELECT current_user"))).scalar_one()
    if name == owner:
        raise ValueError("the runtime database role must not be the role that owns the schema")

    superuser = (
        await connection.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user"))
    ).scalar_one()
    role = await _quote(connection, "ident", name)
    secret = await _quote(connection, "literal", password)
    if superuser:
        # The server logs the text of a statement that fails or runs long, and
        # this text holds the password.
        await _run(connection, "SET LOCAL log_min_error_statement = 'panic'")
        await _run(connection, "SET LOCAL log_min_duration_statement = -1")
        await _run(connection, "SET LOCAL log_statement = 'none'")

    exists = (
        await connection.execute(
            text("SELECT count(*) FROM pg_roles WHERE rolname = :name"), {"name": name}
        )
    ).scalar_one()
    if not exists:
        await _run(connection, f"CREATE ROLE {role}")
    await _run(connection, f"ALTER ROLE {role} LOGIN NOCREATEDB NOCREATEROLE PASSWORD {secret}")
    if superuser:
        await _run(connection, f"ALTER ROLE {role} NOSUPERUSER NOREPLICATION NOBYPASSRLS")
    await _run(connection, f"ALTER ROLE {role} SET statement_timeout = '{STATEMENT_TIMEOUT}'")

    database = (await connection.execute(text("SELECT current_database()"))).scalar_one()
    database = await _quote(connection, "ident", database)
    everything = "ALL TABLES IN SCHEMA public"
    for statement in (
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        f"GRANT CONNECT ON DATABASE {database} TO {role}",
        f"GRANT USAGE ON SCHEMA public TO {role}",
        f"REVOKE ALL ON {everything} FROM {role}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON {everything} TO {role}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}",
        *(f"REVOKE {rights} ON {table} FROM {role}" for table, rights in RESTRICTED_TABLES.items()),
    ):
        await _run(connection, statement)
