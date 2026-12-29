"""A tenant's own statement about one AI risk category: who owns it, how they rate what remains, or that it does not apply.

Append-only; the newest row of a category is its present statement. One person's statement, shown next to the
platform's derived states and changing none of them.

Revision ID: 0046
Revises: 0045
"""
from alembic import op

revision = "0046"
down_revision = "0045"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_category_statements (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      seq bigint GENERATED ALWAYS AS IDENTITY,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      category_id text NOT NULL CHECK (length(category_id) BETWEEN 1 AND 20),
      owner text CHECK (length(owner) BETWEEN 1 AND 200),
      residual_risk text NOT NULL CHECK (residual_risk IN ('not_assessed','low','medium','high')),
      not_applicable boolean NOT NULL DEFAULT false,
      reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
      registry_version text NOT NULL,
      actor_id uuid NOT NULL,
      at timestamptz NOT NULL DEFAULT clock_timestamp())""")
    op.execute("ALTER TABLE ai_category_statements ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_category_statements FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON ai_category_statements USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT ON ai_category_statements TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_category_statements_key ON ai_category_statements (tenant_id, category_id, seq DESC)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_category_statements")
