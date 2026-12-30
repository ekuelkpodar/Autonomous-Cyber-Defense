"""A fourth local containment: routing one agent's requests to manual review for a lease (directive of 2026-12-29, section 24).

Softer than a pause: while the row is applied and its lease has not ended, a request of the agent that this service
would allow is held for a second person instead (the existing review of one identical request). What would be denied
stays denied. No column is added.

Revision ID: 0051
Revises: 0050
"""
from alembic import op

revision = "0051"
down_revision = "0050"
branch_labels = None
depends_on = None

ACTIONS = "'pause_agent', 'suspend_delegation', 'block_agent_tool'"


def upgrade() -> None:
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_action_check")
    op.execute(f"ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_action_check CHECK (action IN ({ACTIONS}, 'route_to_manual_review'))")


def downgrade() -> None:
    op.execute("ALTER TABLE ai_containments NO FORCE ROW LEVEL SECURITY")
    op.execute("DELETE FROM ai_containments WHERE action = 'route_to_manual_review'")
    op.execute("ALTER TABLE ai_containments FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_action_check")
    op.execute(f"ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_action_check CHECK (action IN ({ACTIONS}))")
