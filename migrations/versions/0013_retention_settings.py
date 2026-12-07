"""Per-tenant retention periods. A missing row, or a NULL period, means "keep": nothing is deleted
until a tenant administrator sets a period. Lower bounds are enforced here as well as in the API,
so a typo cannot turn into a near-immediate deletion.

Revision ID: 0013
Revises: 0012
"""
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE retention_settings (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
  events_days integer CHECK (events_days IS NULL OR events_days BETWEEN 30 AND 3650),
  exports_days integer CHECK (exports_days IS NULL OR exports_days BETWEEN 30 AND 3650),
  quarantine_resolved_days integer CHECK (quarantine_resolved_days IS NULL OR quarantine_resolved_days BETWEEN 7 AND 3650),
  updated_by uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1)""")
    op.execute("ALTER TABLE retention_settings ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE retention_settings FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON retention_settings USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON retention_settings TO {APP_ROLE}")
    # Finding what is due for deletion must not scan the table.
    op.execute("CREATE INDEX quarantine_resolved_updated ON quarantine (tenant_id, updated_at) WHERE resolved")
    op.execute("CREATE INDEX exports_tenant_created ON exports (tenant_id, created_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS exports_tenant_created")
    op.execute("DROP INDEX IF EXISTS quarantine_resolved_updated")
    op.execute("DROP TABLE IF EXISTS retention_settings CASCADE")
