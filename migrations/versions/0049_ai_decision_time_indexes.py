"""Indexes for reading decisions by time and by agent.

Measured with a million decisions in one tenant: a window of decisions was read by scanning the table (rule evaluation
0.31 s for a day's decisions), and each agent's first decision by grouping all of them (0.7 s). With these indexes the
day's decisions are 11 ms and the first decisions are read by stepping through the second index.

Revision ID: 0049
Revises: 0048
"""
from alembic import op

revision = "0049"
down_revision = "0048"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX ai_decisions_time ON ai_decisions (tenant_id, decided_at) INCLUDE (agent_ref, outcome)")
    op.execute("CREATE INDEX ai_decisions_agent_ref_time ON ai_decisions (tenant_id, agent_ref, decided_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ai_decisions_agent_ref_time")
    op.execute("DROP INDEX IF EXISTS ai_decisions_time")
