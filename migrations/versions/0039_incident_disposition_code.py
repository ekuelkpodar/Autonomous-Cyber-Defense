"""A coded disposition on an incident (directive of 2026-12-29, section 23).

The free-text disposition stays. The code is one of a fixed list and is required when an incident that holds an AI
containment is closed, so that "closed" always says why. Nothing sets it automatically.

Revision ID: 0039
Revises: 0038
"""
from alembic import op

revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""ALTER TABLE incidents ADD COLUMN disposition_code text CHECK (disposition_code IN
        ('confirmed_policy_violation', 'authorized_activity', 'false_positive', 'insufficient_evidence', 'duplicate', 'exercise'))""")


def downgrade() -> None:
    op.execute("ALTER TABLE incidents DROP COLUMN disposition_code")
