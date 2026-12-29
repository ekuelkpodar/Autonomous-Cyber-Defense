"""A tenant's own statements that one AI risk category relates to one framework record (directive of 2026-12-29, section 6).

Append-only: a proposal, its review by another person, and a withdrawal are rows. The present state of a mapping is
its newest row, derived on read. Nothing in detection, decisions or scoring reads this table.

Revision ID: 0042
Revises: 0041
"""
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_category_mappings (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      seq bigint GENERATED ALWAYS AS IDENTITY,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      category_id text NOT NULL CHECK (length(category_id) BETWEEN 1 AND 20),
      framework text NOT NULL CHECK (length(framework) BETWEEN 1 AND 100),
      item text NOT NULL CHECK (length(item) BETWEEN 1 AND 100),
      item_title text NOT NULL CHECK (length(item_title) BETWEEN 1 AND 300),
      event text NOT NULL CHECK (event IN ('proposed','accepted','rejected','withdrawn')),
      reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
      registry_version text NOT NULL,
      catalog_version text NOT NULL,
      list_version text NOT NULL,
      actor_id uuid NOT NULL,
      at timestamptz NOT NULL DEFAULT clock_timestamp())""")
    op.execute("ALTER TABLE ai_category_mappings ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_category_mappings FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON ai_category_mappings USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT ON ai_category_mappings TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_category_mappings_key ON ai_category_mappings (tenant_id, category_id, framework, item, seq DESC)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_category_mappings")
