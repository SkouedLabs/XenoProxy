"""Investigations: private to their owner until shared.

Until this revision a case took the groups of whoever opened it, so nobody chose them.
They are cleared here; people added by name keep their access.

Revision ID: 0033
Revises: 0032
"""

from __future__ import annotations

from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE investigations SET visible_to_group_ids = '{}'")


def downgrade() -> None:
    """The groups were never recorded anywhere else: there is nothing to put back."""
