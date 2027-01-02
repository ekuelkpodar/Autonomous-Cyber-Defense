"""Device compliance exports (023), lab assessment reports (032, 086) and vendor file classifications (013).

All six tables are append-only and hold allow-listed fields of operator-supplied documents. "Current" is derived on
read (the newest export or assessment); nothing is overwritten.

Revision ID: 0058
Revises: 0057
"""
from alembic import op

revision = "0058"
down_revision = "0057"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("device_compliance_imports", "device_compliance_records", "lab_assessments", "lab_assessment_findings",
                 "file_classification_imports", "file_classifications")
_HEAD = """id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),"""
_FILE = "file_sha256 text NOT NULL CHECK (file_sha256 ~ '^[0-9a-f]{64}$'), parser_version text NOT NULL, imported_by uuid NOT NULL"


def upgrade() -> None:
    op.execute(f"""CREATE TABLE device_compliance_imports ({_HEAD}
      source text NOT NULL CHECK (char_length(source) BETWEEN 1 AND 100),
      exported_at timestamptz NOT NULL, device_count integer NOT NULL, {_FILE})""")
    op.execute("CREATE INDEX device_compliance_imports_newest ON device_compliance_imports (tenant_id, exported_at DESC)")
    op.execute(f"""CREATE TABLE device_compliance_records ({_HEAD}
      import_id uuid NOT NULL REFERENCES device_compliance_imports(id),
      device_ref text NOT NULL CHECK (char_length(device_ref) BETWEEN 1 AND 200),
      platform text NOT NULL CHECK (platform IN ('ios', 'android', 'other')),
      os_version text CHECK (os_version IS NULL OR char_length(os_version) BETWEEN 1 AND 50),
      compliant boolean NOT NULL, encrypted boolean, passcode_set boolean, last_check_in timestamptz)""")
    op.execute("CREATE INDEX device_compliance_records_import ON device_compliance_records (import_id, compliant)")
    op.execute(f"""CREATE TABLE lab_assessments ({_HEAD}
      asset_id uuid NOT NULL REFERENCES assets(id),
      kind text NOT NULL CHECK (kind IN ('dast', 'penetration_test', 'other')),
      tool text NOT NULL CHECK (char_length(tool) BETWEEN 1 AND 100),
      target_environment text NOT NULL CHECK (target_environment IN ('lab', 'test', 'staging')),
      authorization_reference text NOT NULL CHECK (char_length(authorization_reference) BETWEEN 1 AND 200),
      assessed_at timestamptz NOT NULL, finding_count integer NOT NULL, {_FILE})""")
    op.execute("CREATE INDEX lab_assessments_asset ON lab_assessments (asset_id, assessed_at DESC)")
    op.execute(f"""CREATE TABLE lab_assessment_findings ({_HEAD}
      assessment_id uuid NOT NULL REFERENCES lab_assessments(id),
      finding_ref text NOT NULL CHECK (char_length(finding_ref) BETWEEN 1 AND 200),
      category text NOT NULL CHECK (char_length(category) BETWEEN 1 AND 100),
      severity text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
      location text CHECK (location IS NULL OR char_length(location) BETWEEN 1 AND 300))""")
    op.execute("CREATE INDEX lab_assessment_findings_assessment ON lab_assessment_findings (assessment_id)")
    op.execute(f"""CREATE TABLE file_classification_imports ({_HEAD}
      vendor text NOT NULL CHECK (char_length(vendor) BETWEEN 1 AND 100),
      exported_at timestamptz NOT NULL, classification_count integer NOT NULL, {_FILE})""")
    op.execute("CREATE INDEX file_classification_imports_newest ON file_classification_imports (tenant_id, vendor, exported_at DESC)")
    op.execute(f"""CREATE TABLE file_classifications ({_HEAD}
      import_id uuid NOT NULL REFERENCES file_classification_imports(id),
      sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{{64}}$'),
      verdict text NOT NULL CHECK (verdict IN ('malicious', 'suspicious', 'clean', 'unknown')),
      family text CHECK (family IS NULL OR char_length(family) BETWEEN 1 AND 100))""")
    op.execute("CREATE INDEX file_classifications_import ON file_classifications (import_id, verdict)")
    op.execute("CREATE INDEX file_classifications_digest ON file_classifications (tenant_id, sha256)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    for t in reversed(TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {t}")
