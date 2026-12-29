"""A rate limit on a delegation: at most N allowed requests in any 60 seconds (directive of 2026-12-29, section 13).

Optional and off unless a delegation states one. Judged from this service's own stored decisions, so it limits
requests sent to this service and nothing else.

Revision ID: 0041
Revises: 0040
"""
from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE ai_delegations ADD COLUMN max_calls_per_minute integer CHECK (max_calls_per_minute BETWEEN 1 AND 600)")
    op.execute("CREATE INDEX ai_decisions_delegation_time ON ai_decisions (tenant_id, delegation_ref, decided_at DESC)")


def downgrade() -> None:
    op.execute("DROP INDEX ai_decisions_delegation_time")
    op.execute("ALTER TABLE ai_delegations DROP COLUMN max_calls_per_minute")
