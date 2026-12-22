"""Indexes for the "requested" edges of the graph (owner decision of 2026-12-22 to widen the AI part of the graph).

The projection asks, for an agent and a tool version or a destination, whether a decision was ever requested and
when first. These indexes answer that with one probe per pair instead of a read of every decision.

Revision ID: 0034
Revises: 0033
"""
from alembic import op

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX ai_decisions_agent_tool ON ai_decisions (agent_id, tool_ref, tool_version, decided_at) WHERE agent_id IS NOT NULL")
    op.execute("CREATE INDEX ai_decisions_agent_destination ON ai_decisions (agent_id, destination_ref, decided_at) "
               "WHERE agent_id IS NOT NULL AND destination_ref IS NOT NULL")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ai_decisions_agent_destination")
    op.execute("DROP INDEX IF EXISTS ai_decisions_agent_tool")
