"""Cloud resource identifiers read from operator-supplied export files.

``ai_cloud_imports``: one row per imported export file: which provider and format, the file's digest, when the
operator says the export was taken, and how many entries were recorded, rejected or skipped. Append-only for the
application role.

``ai_cloud_resources``: one row per resource identifier, with the account it belongs to, its type, its region and
the value of the one tag the operator named as the owner tag. No other tag, no configuration and no property of
a resource is stored. A row is never deleted when a later export lacks it: whether it is in the newest export of
its account is derived on read.

Revision ID: 0028
Revises: 0027
"""
from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def _protect(table: str, grants: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON {table} USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT {grants} ON {table} TO {APP_ROLE}")


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_cloud_imports (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      seq bigint GENERATED ALWAYS AS IDENTITY,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      provider text NOT NULL CHECK (provider IN ('aws','azure','gcp')),
      format text NOT NULL,
      reader_version text NOT NULL,
      file_sha256 text NOT NULL CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
      exported_at timestamptz NOT NULL,
      data_label text NOT NULL CHECK (data_label IN ('synthetic','imported')),
      owner_tag text,
      recorded integer NOT NULL,
      rejected integer NOT NULL,
      skipped integer NOT NULL,
      accounts jsonb NOT NULL DEFAULT '[]'::jsonb,
      imported_by uuid)""")
    _protect("ai_cloud_imports", "SELECT, INSERT")
    op.execute("CREATE INDEX ai_cloud_imports_recent ON ai_cloud_imports (tenant_id, seq DESC)")

    op.execute("""CREATE TABLE ai_cloud_resources (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      version integer NOT NULL DEFAULT 1,
      provider text NOT NULL CHECK (provider IN ('aws','azure','gcp')),
      account_ref text NOT NULL CHECK (length(account_ref) <= 200),
      resource_id text NOT NULL CHECK (length(resource_id) BETWEEN 1 AND 2048),
      resource_id_sha256 text NOT NULL,
      resource_type text NOT NULL CHECK (length(resource_type) BETWEEN 1 AND 300),
      region text CHECK (length(region) <= 100),
      owner text CHECK (length(owner) <= 200),
      data_label text NOT NULL CHECK (data_label IN ('synthetic','imported')),
      first_import_id uuid NOT NULL REFERENCES ai_cloud_imports(id),
      last_import_id uuid NOT NULL REFERENCES ai_cloud_imports(id),
      first_exported_at timestamptz NOT NULL,
      last_exported_at timestamptz NOT NULL,
      UNIQUE (tenant_id, provider, resource_id_sha256))""")
    _protect("ai_cloud_resources", "SELECT, INSERT, UPDATE")
    op.execute("CREATE INDEX ai_cloud_resources_first_import_id ON ai_cloud_resources (first_import_id)")
    op.execute("CREATE INDEX ai_cloud_resources_last_import_id ON ai_cloud_resources (last_import_id)")
    op.execute("CREATE INDEX ai_cloud_resources_account ON ai_cloud_resources (tenant_id, provider, account_ref, resource_type)")
    op.execute("CREATE INDEX ai_cloud_resources_created ON ai_cloud_resources (tenant_id, created_at DESC, id DESC)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_cloud_resources")
    op.execute("DROP TABLE IF EXISTS ai_cloud_imports")
