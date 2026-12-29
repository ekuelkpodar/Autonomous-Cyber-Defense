"""Index for finding the pending review of a request that is asked again.

Revision ID: 0047
Revises: 0046
"""
from alembic import op

revision = "0047"
down_revision = "0046"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX ai_reviews_pending_digest ON ai_reviews (tenant_id, request_digest) WHERE status = 'pending'")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ai_reviews_pending_digest")
