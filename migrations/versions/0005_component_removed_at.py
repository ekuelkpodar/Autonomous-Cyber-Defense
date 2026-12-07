"""Components can be marked as no longer present (an SBOM replaces the previous one for its asset)
without deleting rows that findings and alerts still reference."""
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE software_components ADD COLUMN removed_at timestamptz")


def downgrade() -> None:
    op.execute("ALTER TABLE software_components DROP COLUMN removed_at")
