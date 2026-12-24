"""Federated accounts: remember the issuer and subject they belong to.

Guarded like every revision after the baseline; see `app.core.schema_guards`.

Revision ID: 0029
Revises: 0028
"""

from __future__ import annotations

import sqlalchemy as sa

from app.core import schema_guards as guards

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    guards.add_column("users", sa.Column("external_issuer", sa.String(512)))
    guards.add_column("users", sa.Column("external_subject", sa.String(512)))
    guards.create_index(
        "uq_users_external_identity", "users", ["external_issuer", "external_subject"], unique=True
    )


def downgrade() -> None:
    guards.drop_index("uq_users_external_identity", "users")
    guards.drop_column("users", "external_subject")
    guards.drop_column("users", "external_issuer")
