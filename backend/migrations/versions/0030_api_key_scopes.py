"""API keys: give the keys created before scopes were enforced the everyday set.

Those keys all carry the same two scopes, which nothing checked. Enforcing them
as stored would break scripts that tag or export jobs. No administrative scope
is granted: an administrator creates a new key that names it.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0030
Revises: 0029
"""

from __future__ import annotations

from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE api_keys SET scopes = ARRAY['analyzers:read', 'jobs:export', 'jobs:read', "
        "'jobs:tag', 'jobs:write', 'playbooks:read']::varchar[] "
        "WHERE scopes = ARRAY['jobs:read', 'jobs:write']::varchar[]"
    )


def downgrade() -> None:
    """Nothing to undo: the previous version ignores the scopes."""
