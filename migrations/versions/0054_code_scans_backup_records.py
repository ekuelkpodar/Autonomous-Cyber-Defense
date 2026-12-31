"""Imported static-analysis results (capability 031) and backup records (capability 078).

All three tables are append-only. A code scan import keeps the digest of the operator's file and counts; its findings are
rows of that import and are never updated: what is "current" for a repository and tool is the newest import, derived on
read. A backup record is one person's statement about a backup of one business service.

Revision ID: 0054
Revises: 0053
"""
from alembic import op

revision = "0054"
down_revision = "0053"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("code_scan_imports", "code_findings", "backup_records")


def upgrade() -> None:
    op.execute("""CREATE TABLE code_scan_imports (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      repository text NOT NULL CHECK (char_length(repository) BETWEEN 1 AND 200),
      commit_ref text CHECK (commit_ref IS NULL OR char_length(commit_ref) BETWEEN 1 AND 100),
      tool text NOT NULL CHECK (char_length(tool) BETWEEN 1 AND 200),
      tool_version text,
      file_sha256 text NOT NULL CHECK (file_sha256 ~ '^[0-9a-f]{64}$'),
      classification text NOT NULL CHECK (classification IN ('synthetic', 'imported')),
      parser_version text NOT NULL,
      results_total integer NOT NULL, stored integer NOT NULL, skipped integer NOT NULL, rejected integer NOT NULL,
      imported_by uuid NOT NULL,
      UNIQUE (tenant_id, repository, tool, file_sha256))""")
    op.execute("CREATE INDEX code_scan_imports_latest ON code_scan_imports (tenant_id, repository, tool, created_at DESC)")
    op.execute("""CREATE TABLE code_findings (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      import_id uuid NOT NULL REFERENCES code_scan_imports(id),
      rule_id text NOT NULL CHECK (char_length(rule_id) BETWEEN 1 AND 200),
      level text NOT NULL CHECK (level IN ('error', 'warning', 'note', 'none')),
      path text NOT NULL CHECK (char_length(path) BETWEEN 1 AND 1000),
      line integer CHECK (line IS NULL OR line >= 1),
      suppressed boolean NOT NULL DEFAULT false)""")
    op.execute("CREATE INDEX code_findings_import ON code_findings (import_id, rule_id, path, line)")
    op.execute("""CREATE TABLE backup_records (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      service_id uuid NOT NULL REFERENCES business_services(id),
      taken_at timestamptz NOT NULL,
      label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 200),
      declared_sha256 text CHECK (declared_sha256 IS NULL OR declared_sha256 ~ '^[0-9a-f]{64}$'),
      size_bytes bigint CHECK (size_bytes IS NULL OR size_bytes >= 0),
      encrypted boolean,
      location_kind text NOT NULL CHECK (location_kind IN ('same_site', 'other_site', 'offline', 'not_stated')),
      recorded_by uuid NOT NULL)""")
    op.execute("CREATE INDEX backup_records_service ON backup_records (service_id, taken_at DESC, created_at DESC)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS backup_records")
    op.execute("DROP TABLE IF EXISTS code_findings")
    op.execute("DROP TABLE IF EXISTS code_scan_imports")
