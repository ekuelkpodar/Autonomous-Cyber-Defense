"""What-if runs a plan's author cites.

A person who drafts a plan can name recorded simulation runs as context. The list is part of what a
reviewer approves. It is a statement by the author: no run creates, changes or approves a plan, and
the policy decision does not read it. No new table: like supporting evidence, the ids are checked
against the tenant's own rows when the plan is drafted.

Revision ID: 0021
Revises: 0020
"""
from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE action_plans ADD COLUMN simulation_run_ids jsonb NOT NULL DEFAULT '[]'::jsonb")


def downgrade() -> None:
    op.execute("ALTER TABLE action_plans DROP COLUMN simulation_run_ids")
