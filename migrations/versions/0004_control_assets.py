"""Which assets a control applies to. Lets reviewed control status feed the risk score's control gap."""
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE control_assets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,
  provenance jsonb NOT NULL DEFAULT '{}'::jsonb,
  control_id uuid NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  assigned_by uuid,
  UNIQUE (tenant_id, control_id, asset_id))""")
    op.execute("ALTER TABLE control_assets ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE control_assets FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON control_assets USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON control_assets TO {APP_ROLE}")
    op.execute("CREATE INDEX ON control_assets (tenant_id, asset_id)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS control_assets CASCADE")
