"""Component baselines per asset (capability 025) and firewall rule exports with approval (capability 017).

All three tables are append-only. A baseline is the component list of an asset as a person approved it; the newest
one is the asset's baseline. A firewall export holds the allow-listed fields of an operator-supplied rule list; an
approval is another person's record about one export. Drift and difference are derived on read and never stored.

Revision ID: 0057
Revises: 0056
"""
from alembic import op

revision = "0057"
down_revision = "0056"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("asset_baselines", "firewall_exports", "firewall_approvals")


def upgrade() -> None:
    op.execute("""CREATE TABLE asset_baselines (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      asset_id uuid NOT NULL REFERENCES assets(id),
      components jsonb NOT NULL,
      component_count integer NOT NULL,
      note text CHECK (note IS NULL OR char_length(note) <= 1000),
      approved_by uuid NOT NULL)""")
    op.execute("CREATE INDEX asset_baselines_asset ON asset_baselines (asset_id, created_at DESC)")
    op.execute("""CREATE TABLE firewall_exports (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      asset_id uuid NOT NULL REFERENCES assets(id),
      file_sha256 text NOT NULL CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
      rules jsonb NOT NULL,
      rule_count integer NOT NULL,
      parser_version text NOT NULL,
      imported_by uuid NOT NULL)""")
    op.execute("CREATE INDEX firewall_exports_asset ON firewall_exports (asset_id, created_at DESC)")
    op.execute("""CREATE TABLE firewall_approvals (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      export_id uuid NOT NULL REFERENCES firewall_exports(id),
      approved_by uuid NOT NULL,
      UNIQUE (tenant_id, export_id))""")
    op.execute("CREATE INDEX firewall_approvals_export ON firewall_approvals (export_id)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    for t in ("firewall_approvals", "firewall_exports", "asset_baselines"):
        op.execute(f"DROP TABLE IF EXISTS {t}")
