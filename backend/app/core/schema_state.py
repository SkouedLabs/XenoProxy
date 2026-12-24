"""Where the database stands against the migrations this image carries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, text
from sqlalchemy.ext.asyncio import AsyncConnection


@dataclass(frozen=True)
class SchemaState:
    status: Literal["current", "behind", "ahead"]
    # True when the connected role could run the migrations itself.
    owned: bool


def _owns_schema(connection: Connection) -> bool:
    owner = connection.execute(
        text(
            "SELECT pg_has_role(current_user, tableowner, 'USAGE') FROM pg_tables "
            "WHERE schemaname = 'public' AND tablename = 'alembic_version'"
        )
    ).scalar_one_or_none()
    if owner is None:
        owner = connection.execute(
            text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")
        ).scalar_one()
    return bool(owner)


async def read_schema_state(connection: AsyncConnection, config: Config) -> SchemaState:
    scripts = ScriptDirectory.from_config(config)
    known = {revision.revision for revision in scripts.walk_revisions()}

    def read(sync: Connection) -> SchemaState:
        applied = set(MigrationContext.configure(sync).get_current_heads())
        status: Literal["current", "behind", "ahead"] = "behind"
        if applied == set(scripts.get_heads()):
            status = "current"
        elif applied - known:
            status = "ahead"
        return SchemaState(status=status, owned=_owns_schema(sync))

    return await connection.run_sync(read)
