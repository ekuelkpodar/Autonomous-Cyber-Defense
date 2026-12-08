"""Hashes an SBOM states for a component, and a lookup by package URL.

The hashes are what the document claims; the platform never holds the artifact, so they are kept
to compare one statement with another (a later SBOM, another asset), not as verified facts.

Revision ID: 0015
Revises: 0014
"""
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE software_components ADD COLUMN hashes jsonb NOT NULL DEFAULT '{}'::jsonb")
    op.execute("CREATE INDEX software_components_tenant_purl ON software_components (tenant_id, purl) "
               "WHERE purl IS NOT NULL AND removed_at IS NULL")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS software_components_tenant_purl")
    op.execute("ALTER TABLE software_components DROP COLUMN IF EXISTS hashes")
