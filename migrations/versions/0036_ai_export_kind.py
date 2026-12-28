"""Exports of AI records (owner decision of 2026-12-29): a third kind of export bundle.

No new table: an AI export is a row of ``exports`` like an incident bundle or a compliance export, so it has the same
manifest, signature, download route and tenant-set retention.

Revision ID: 0036
Revises: 0035
"""
from alembic import op

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE exports DROP CONSTRAINT exports_kind_check")
    op.execute("ALTER TABLE exports ADD CONSTRAINT exports_kind_check CHECK (kind IN ('incident','compliance','ai'))")
    op.execute("CREATE INDEX exports_tenant_kind_created ON exports (tenant_id, kind, created_at DESC)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS exports_tenant_kind_created")
    # The owner is under row security too (FORCE), so it is lifted for this one statement. The files of the removed
    # rows stay on disk for the operator to remove.
    op.execute("ALTER TABLE exports NO FORCE ROW LEVEL SECURITY")
    op.execute("DELETE FROM exports WHERE kind = 'ai'")
    op.execute("ALTER TABLE exports FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE exports DROP CONSTRAINT exports_kind_check")
    op.execute("ALTER TABLE exports ADD CONSTRAINT exports_kind_check CHECK (kind IN ('incident','compliance'))")
