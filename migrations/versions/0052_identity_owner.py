"""An owner for an identity, as the inventory states it (capability 044, non-human identity).

One nullable text column. The owner is the tenant's statement in its inventory, like an asset's owner: it is not
checked against any directory. Existing rows keep no owner, which the inventory view reports as "none stated".

Revision ID: 0052
Revises: 0051
"""
from alembic import op

revision = "0052"
down_revision = "0051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE identities ADD COLUMN owner text")


def downgrade() -> None:
    op.execute("ALTER TABLE identities DROP COLUMN owner")
