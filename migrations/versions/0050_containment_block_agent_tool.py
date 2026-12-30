"""A third local containment: blocking one tool for one agent for a lease (directive of 2026-12-29, section 24).

Narrower than pausing the agent: only the agent's requests that name this tool are denied by this service while the
row is applied and its lease has not ended. Other agents keep the tool; the tool's record is not changed.

Revision ID: 0050
Revises: 0049
"""
from alembic import op

revision = "0050"
down_revision = "0049"
branch_labels = None
depends_on = None

ACTIONS = "'pause_agent', 'suspend_delegation'"


def upgrade() -> None:
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_action_check")
    op.execute(f"ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_action_check CHECK (action IN ({ACTIONS}, 'block_agent_tool'))")
    op.execute("ALTER TABLE ai_containments ADD COLUMN tool_ref text")
    op.execute("""ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_tool_check
                  CHECK ((action = 'block_agent_tool') = (tool_ref IS NOT NULL))""")
    op.execute("""CREATE INDEX ai_containments_agent_tool ON ai_containments (agent_id, tool_ref, status, expires_at)
                  WHERE action = 'block_agent_tool'""")


def downgrade() -> None:
    op.execute("ALTER TABLE ai_containments NO FORCE ROW LEVEL SECURITY")
    op.execute("DELETE FROM ai_containments WHERE action = 'block_agent_tool'")
    op.execute("ALTER TABLE ai_containments FORCE ROW LEVEL SECURITY")
    op.execute("DROP INDEX ai_containments_agent_tool")
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_tool_check")
    op.execute("ALTER TABLE ai_containments DROP COLUMN tool_ref")
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_action_check")
    op.execute(f"ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_action_check CHECK (action IN ({ACTIONS}))")
