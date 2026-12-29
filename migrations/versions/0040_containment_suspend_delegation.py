"""A second local containment: suspending one delegation for a lease (directive of 2026-12-29, section 24).

Narrower than pausing the agent: only requests made under that delegation, or under one derived from it, are denied
by this service while the row is applied and its lease has not ended. The delegation's own record is not changed.

Revision ID: 0040
Revises: 0039
"""
from alembic import op

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_action_check")
    op.execute("ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_action_check CHECK (action IN ('pause_agent', 'suspend_delegation'))")
    op.execute("ALTER TABLE ai_containments ADD COLUMN delegation_id uuid REFERENCES ai_delegations(id) ON DELETE CASCADE")
    op.execute("ALTER TABLE ai_containments ADD COLUMN delegation_ref text")
    op.execute("""ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_delegation_check
                  CHECK ((action = 'suspend_delegation') = (delegation_id IS NOT NULL AND delegation_ref IS NOT NULL))""")
    op.execute("CREATE INDEX ai_containments_delegation ON ai_containments (delegation_id, status, expires_at)")


def downgrade() -> None:
    op.execute("ALTER TABLE ai_containments NO FORCE ROW LEVEL SECURITY")
    op.execute("DELETE FROM ai_containments WHERE action = 'suspend_delegation'")
    op.execute("ALTER TABLE ai_containments FORCE ROW LEVEL SECURITY")
    op.execute("DROP INDEX ai_containments_delegation")
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_delegation_check")
    op.execute("ALTER TABLE ai_containments DROP COLUMN delegation_ref")
    op.execute("ALTER TABLE ai_containments DROP COLUMN delegation_id")
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT ai_containments_action_check")
    op.execute("ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_action_check CHECK (action IN ('pause_agent'))")
