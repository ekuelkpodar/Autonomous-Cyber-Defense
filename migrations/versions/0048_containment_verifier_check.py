"""The person who verifies a containment is not the one who applied it: enforced by the table as well.

The service already refuses it (`own_action`). The constraint is a second guard, next to the one that keeps the
authorizer apart from the proposer, so that a later code path cannot store such a row.

Revision ID: 0048
Revises: 0047
"""
from alembic import op

revision = "0048"
down_revision = "0047"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""ALTER TABLE ai_containments ADD CONSTRAINT ai_containments_verifier_did_not_apply
                  CHECK (verified_by IS NULL OR applied_by IS NULL OR verified_by <> applied_by)""")


def downgrade() -> None:
    op.execute("ALTER TABLE ai_containments DROP CONSTRAINT IF EXISTS ai_containments_verifier_did_not_apply")
